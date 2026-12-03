use lakers::*;
use lakers_crypto::{default_crypto, CryptoTrait};
use log::trace;
use pyo3::exceptions::PyDeprecationWarning;
use pyo3::{prelude::*, types::PyBytes};

use super::{ErrExt as _, StateMismatch};

/// An implementation of the LAKE protocol for the responder side.
#[pyclass(name = "LakeResponder")]
pub struct PyLakeResponder {
    r: Vec<u8>,
    cred_r: Credential,
    start: Option<ResponderStart>,
    processing_m1: Option<ProcessingM1>,
    wait_m3: Option<WaitM3>,
    processing_m3: Option<ProcessingM3>,
    processed_m3: Option<ProcessedM3>,
    completed: Option<Completed>,
}

/// Summary of a [`PyLakeResponder`]'s state.
///
/// This is sorted along the typical (and, really, only) sequence of operations so that if the
/// expected state is greater than the current state, the user forgot to do something, whereas the
/// other way round, the user already did something and can't do that again.
#[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum PyLakeResponderSummary {
    Start,
    ProcessingM1,
    WaitM3,
    ProcessingM3,
    ProcessedM3,
    Completed,
    /// This is the last item because there is always something that happened before this and that
    /// broke things.
    Invalid,
}

#[pymethods]
impl PyLakeResponder {
    #[new]
    #[pyo3(signature = (cred_r, r=None))]
    fn new(py: Python<'_>, cred_r: super::AutoCredential, r: Option<Vec<u8>>) -> PyResult<Self> {
        trace!("Initializing LakeResponder");
        let (y, g_y) = default_crypto().p256_generate_key_pair();
        // Mirror the Rust API: PSK has no static responder DH key, so `r=None` selects PSK.
        let r = r.unwrap_or_default();

        let cred_r = match parse_responder_identity(&r) {
            Ok(ResponderIdentity::StatStat { .. }) => {
                super::parse_credential(LAKEMethod::StatStat, cred_r)
            }
            Ok(ResponderIdentity::Psk) => super::parse_credential(LAKEMethod::PSK, cred_r),
            Ok(ResponderIdentity::SigSig { .. }) => Err(LAKEError::UnsupportedMethod),
            Err(err) => Err(err),
        }
        .with_cause(py, "Failed to ingest CRED_R")?;

        Ok(Self {
            r,
            cred_r,
            start: Some(ResponderStart { y, g_y }),
            processing_m1: None,
            wait_m3: None,
            processing_m3: None,
            processed_m3: None,
            completed: None,
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "<lakers.LakeResponder at {:p} in state {:?}>",
            self,
            self.summarize()
        )
    }

    /// Processes an incoming message 1.
    ///
    /// It produces the ``C_I`` and any additional EAD data.
    fn process_message_1<'a>(
        &mut self,
        py: Python<'a>,
        message_1: Vec<u8>,
    ) -> PyResult<(Bound<'a, PyBytes>, EadItems)> {
        let message_1 = LakeMessageBuffer::new_from_slice(message_1.as_slice())
            .with_cause(py, "Message 1 too long")?;
        let (state, c_i, ead_1) =
            r_process_message_1(&self.take_start()?, &mut default_crypto(), &message_1)?;
        self.processing_m1 = Some(state);
        let c_i = PyBytes::new(py, c_i.as_slice());

        Ok((c_i, ead_1))
    }

    /// Generates message 2.
    ///
    /// Input influences whether the credential is sent by value or reference, which credential is
    /// sent, and whether any optional EAD data is to be sent.
    #[pyo3(signature = (cred_transfer, c_r=None, ead_2=EadItems::new()))]
    fn prepare_message_2<'a>(
        &mut self,
        py: Python<'a>,
        cred_transfer: CredentialTransfer,
        c_r: Option<Vec<u8>>,
        ead_2: EadItems,
    ) -> PyResult<Bound<'a, PyBytes>> {
        let c_r = match c_r {
            Some(c_r) => ConnId::from_slice(c_r.as_slice())
                .with_cause(py, "Connection identifier C_R out of range")?,
            None => generate_connection_identifier_cbor(&mut default_crypto()),
        };
        let ead_2 = ead_2.try_into()?;
        let processing_m1 = self.as_ref_processing_m1()?;
        let (state, message_2) = match processing_m1.method {
            LAKEMethod::StatStat => {
                let r: BytesP256ElemLen = self
                    .r
                    .as_slice()
                    .try_into()
                    .map_err(|_| LAKEError::ParsingError)?;
                r_prepare_message_2(
                    processing_m1,
                    &mut default_crypto(),
                    // FIXME: take as reference rather than cloning
                    self.cred_r.clone(),
                    PrepareMessage2Details::StatStat {
                        r: &r,
                        cred_transfer,
                    },
                    c_r,
                    &ead_2,
                )?
            }
            LAKEMethod::PSK => r_prepare_message_2(
                processing_m1,
                &mut default_crypto(),
                // FIXME: take as reference rather than cloning
                self.cred_r.clone(),
                PrepareMessage2Details::Psk,
                c_r,
                &ead_2,
            )?,
            _ => return Err(LAKEError::UnsupportedMethod.into()),
        };
        self.wait_m3 = Some(state);
        Ok(PyBytes::new(py, message_2.as_slice()))
    }

    /// Processes message 3.
    ///
    /// This produces the initiator's ``ID_CRED_I`` and maybe additional EAD data sent by the
    /// initiator, but does not verify them yet: They are only verified when the application
    /// provides the expanded credential ``CRED_I`` (typically based on the information in
    /// ``ID_CRED_I``) in :meth:`verify_message_3()`.
    pub fn parse_message_3<'a>(
        &mut self,
        py: Python<'a>,
        message_3: Vec<u8>,
    ) -> PyResult<(Bound<'a, PyBytes>, EadItems)> {
        let message_3 = LakeMessageBuffer::new_from_slice(message_3.as_slice())
            .with_cause(py, "Message 3 too long")?;
        let (state, id_cred_i, ead_3) =
            r_parse_message_3(&mut self.take_wait_m3()?, &mut default_crypto(), &message_3)?;
        self.processing_m3 = Some(state);
        Ok((PyBytes::new(py, id_cred_i.bytes.as_slice()), ead_3))
    }

    /// Verifies the previously inserted message 3.
    ///
    /// Verification is based on the ``CRED_I`` (as looked up by its ``ID_CRED_I`` from the
    /// preceeding :meth:`parse_message_3()` output).
    pub fn verify_message_3<'a>(
        &mut self,
        py: Python<'a>,
        valid_cred_i: super::AutoCredential,
    ) -> PyResult<Bound<'a, PyBytes>> {
        // Message 3 parsing has already established which method is in use, so reuse that to
        // parse the initiator credential with the correct CCS vs symmetric-CCS parser.
        let method = match &self.as_ref_processing_m3()?.method_specifics {
            ProcessingM3MethodSpecifics::StatStat { .. } => LAKEMethod::StatStat,
            ProcessingM3MethodSpecifics::Psk { .. } => LAKEMethod::PSK,
            ProcessingM3MethodSpecifics::SigSig { .. } => {
                return Err(LAKEError::UnsupportedMethod.into())
            }
        };
        let valid_cred_i = super::parse_credential(method, valid_cred_i)
            .with_cause(py, "Failed to ingest CRED_I")?;
        let (state, prk_out) = r_verify_message_3(
            &mut self.take_processing_m3()?,
            &mut default_crypto(),
            valid_cred_i,
        )?;
        self.processed_m3 = Some(state);
        Ok(PyBytes::new(py, prk_out.as_slice()))
    }

    /// Generates a message 4.
    ///
    /// This may contain additional EAD data.
    ///
    /// After generating this message, the protocol has completed.
    #[pyo3(signature = (ead_4=EadItems::new()))]
    fn prepare_message_4<'a>(
        &mut self,
        py: Python<'a>,
        ead_4: EadItems,
    ) -> PyResult<Bound<'a, PyBytes>> {
        let ead_4 = ead_4.try_into()?;
        let (state, message_4) =
            r_prepare_message_4(&self.take_processed_m3()?, &mut default_crypto(), &ead_4)?;
        self.completed = Some(state);
        Ok(PyBytes::new(py, message_4.as_slice()))
    }

    /// Declares the protocol to have completed without any message 4.
    ///
    /// Key material may be exported from this point, and is used to confirm key agreement to the
    /// initiator by using it to protect any next protocol.
    pub fn completed_without_message_4<'a>(&mut self) -> PyResult<()> {
        let state = r_complete_without_message_4(&self.take_processed_m3()?)?;
        self.completed = Some(state);
        Ok(())
    }

    /// Exports key material.
    pub fn lake_exporter<'a>(
        &mut self,
        py: Python<'a>,
        label: u8,
        context: Vec<u8>,
        length: usize,
    ) -> PyResult<Bound<'a, PyBytes>> {
        let completed = self.as_mut_completed()?;
        PyBytes::new_with(py, length, |output| {
            Ok(lake_exporter(
                completed,
                &mut default_crypto(),
                label,
                context.as_slice(),
                output,
            ))
        })
    }

    /// Performs the key update procedure, enabling the production of new key material.
    pub fn lake_key_update<'a>(
        &mut self,
        py: Python<'a>,
        context: Vec<u8>,
    ) -> PyResult<Bound<'a, PyBytes>> {
        let res = lake_key_update(
            self.as_mut_completed()?,
            &mut default_crypto(),
            context.as_slice(),
        );
        Ok(PyBytes::new(py, &res[..SHA256_DIGEST_LEN]))
    }

    pub fn edhoc_exporter<'a>(
        &mut self,
        py: Python<'a>,
        label: u8,
        context: Vec<u8>,
        length: usize,
    ) -> PyResult<Bound<'a, PyBytes>> {
        PyErr::warn(
            py,
            &py.get_type::<PyDeprecationWarning>(),
            c"edhoc_exporter is deprecated, use lake_exporter",
            1,
        )?;
        self.lake_exporter(py, label, context, length)
    }

    pub fn edhoc_key_update<'a>(
        &mut self,
        py: Python<'a>,
        context: Vec<u8>,
    ) -> PyResult<Bound<'a, PyBytes>> {
        PyErr::warn(
            py,
            &py.get_type::<PyDeprecationWarning>(),
            c"edhoc_key_update is deprecated, use lake_key_update",
            1,
        )?;
        self.lake_key_update(py, context)
    }
}

/// Tools for generating useful and readable reprs and errors.
///
/// See [`StateMismatch`] for some more context.
impl PyLakeResponder {
    fn summarize(&self) -> PyLakeResponderSummary {
        let start = self.start.is_some();
        let processing_m1 = self.processing_m1.is_some();
        let wait_m3 = self.wait_m3.is_some();
        let processing_m3 = self.processing_m3.is_some();
        let processed_m3 = self.processed_m3.is_some();
        let completed = self.completed.is_some();
        match (
            start,
            processing_m1,
            wait_m3,
            processing_m3,
            processed_m3,
            completed,
        ) {
            (true, false, false, false, false, false) => PyLakeResponderSummary::Start,
            (false, true, false, false, false, false) => PyLakeResponderSummary::ProcessingM1,
            (false, false, true, false, false, false) => PyLakeResponderSummary::WaitM3,
            (false, false, false, true, false, false) => PyLakeResponderSummary::ProcessingM3,
            (false, false, false, false, true, false) => PyLakeResponderSummary::ProcessedM3,
            (false, false, false, false, false, true) => PyLakeResponderSummary::Completed,
            _ => PyLakeResponderSummary::Invalid,
        }
    }

    // FIXME: Those should be generated, or the PyLakeResponder type changed to something more
    // annotated-enum-ish

    fn take_start(&mut self) -> Result<ResponderStart, StateMismatch<PyLakeResponderSummary>> {
        let summary = self.summarize();
        match self.start.take() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(PyLakeResponderSummary::Start, summary)),
        }
    }

    fn as_ref_processing_m1(&self) -> Result<&ProcessingM1, StateMismatch<PyLakeResponderSummary>> {
        let summary = self.summarize();
        match self.processing_m1.as_ref() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(
                PyLakeResponderSummary::ProcessingM1,
                summary,
            )),
        }
    }

    fn take_wait_m3(&mut self) -> Result<WaitM3, StateMismatch<PyLakeResponderSummary>> {
        let summary = self.summarize();
        match self.wait_m3.take() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(PyLakeResponderSummary::WaitM3, summary)),
        }
    }

    fn take_processing_m3(
        &mut self,
    ) -> Result<ProcessingM3, StateMismatch<PyLakeResponderSummary>> {
        let summary = self.summarize();
        match self.processing_m3.take() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(
                PyLakeResponderSummary::ProcessingM3,
                summary,
            )),
        }
    }

    fn as_ref_processing_m3(&self) -> Result<&ProcessingM3, StateMismatch<PyLakeResponderSummary>> {
        // This is needed alongside `take_processing_m3()`: some callers must inspect the
        // negotiated method in `processing_m3` to choose how to parse credentials before the
        // state is consumed by the actual verification step.
        let summary = self.summarize();
        match self.processing_m3.as_ref() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(
                PyLakeResponderSummary::ProcessingM3,
                summary,
            )),
        }
    }

    fn take_processed_m3(&mut self) -> Result<ProcessedM3, StateMismatch<PyLakeResponderSummary>> {
        let summary = self.summarize();
        match self.processed_m3.take() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(
                PyLakeResponderSummary::ProcessedM3,
                summary,
            )),
        }
    }

    fn as_mut_completed(
        &mut self,
    ) -> Result<&mut Completed, StateMismatch<PyLakeResponderSummary>> {
        let summary = self.summarize();
        match self.completed.as_mut() {
            Some(o) => Ok(o),
            None => Err(StateMismatch::new(
                PyLakeResponderSummary::Completed,
                summary,
            )),
        }
    }
}

fn parse_responder_identity(
    r: &[u8],
) -> Result<ResponderIdentity<crypto::SignSecretKeyOf<lakers_crypto::Crypto>>, LAKEError> {
    if r.is_empty() {
        Ok(ResponderIdentity::Psk)
    } else {
        // A present `r` means the Python caller wants the stat-stat responder identity.
        let identity: BytesP256ElemLen = r.try_into().map_err(|_| LAKEError::ParsingError)?;
        Ok(ResponderIdentity::StatStat { r: identity })
    }
}
