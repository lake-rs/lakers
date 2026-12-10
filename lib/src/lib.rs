//! Implementation of [LAKE] (Lightweight Authenticated Key Exchange, RFC9528), a lightweight authenticated key
//! exchange for the Internet of Things.
//!
//! The crate provides a high-level interface through the [LakeInitiator] and the [LakeResponder]
//! structs. Both these wrap the lower level [State] struct that is mainly used through internal
//! functions in the `lake` module. This separation is relevant because the lower level tools are
//! subject of ongoing formal verification, whereas the high-level interfaces aim for good
//! usability.
//!
//! Both [LakeInitiator] and [LakeResponder] are used in a type stated way. Following the LAKE
//! protocol, they generate (or process) messages, progressively provide more information about
//! their peer, and on eventually devolve into an [LakeInitiatorDone] and [LakeResponderDone],
//! respectively, through which the LAKE key material can be obtained.
//!
//! [LAKE]: https://datatracker.ietf.org/doc/html/rfc9528
#![cfg_attr(not(test), no_std)]

use defmt_or_log::trace;
use lakers_shared::crypto::{
    get_random_byte, p256_ecdh, p256_generate_key_pair, supported_suites, Cal, SignSecretKeyOf,
    TryCryptoRng,
};
#[cfg(not(hax))]
pub use lakers_shared::Crypto as CryptoTrait;
pub use lakers_shared::*;

mod lake;
pub use lake::*;
#[cfg(not(hax))]
mod deprecated;
#[cfg(not(hax))]
pub use deprecated::*;

/// Starting point for performing LAKE in the role of the Initiator.
pub struct LakeInitiator<Crypto: Cal> {
    state: InitiatorStart,                // opaque state
    i: Option<InitiatorIdentity<Crypto>>, // static authentication identity of I when required by method
    cred_i: Option<Credential>,
    crypto: Crypto,
}

pub struct LakeInitiatorWaitM2<Crypto: Cal> {
    state: WaitM2, // opaque state
    i: Option<InitiatorIdentity<Crypto>>,
    cred_i: Option<Credential>,
    crypto: Crypto,
}

pub struct LakeInitiatorProcessingM2<Crypto: Cal> {
    state: ProcessingM2, // opaque state
    i: Option<InitiatorIdentity<Crypto>>,
    cred_i: Option<Credential>,
    crypto: Crypto,
}

pub struct LakeInitiatorProcessedM2<Crypto: Cal> {
    state: ProcessedM2<Crypto>, // opaque state
    cred_i: Option<Credential>,
    crypto: Crypto,
}

pub struct LakeInitiatorWaitM4<Crypto: Cal> {
    state: WaitM4, // opaque state
    crypto: Crypto,
}

pub struct LakeInitiatorDone<Crypto: Cal> {
    state: Completed,
    crypto: Crypto,
}

/// Starting point for performing LAKE in the role of the Responder.
pub struct LakeResponder<Crypto: Cal> {
    state: ResponderStart,        // opaque state
    r: ResponderIdentity<Crypto>, // private authentication key of R when required by method
    cred_r: Credential,           // R's full credential
    crypto: Crypto,
}

pub struct LakeResponderProcessedM1<Crypto: Cal> {
    state: ProcessingM1,          // opaque state
    r: ResponderIdentity<Crypto>, // private authentication key of R when required by method
    cred_r: Credential,           // R's full credential
    crypto: Crypto,
}

pub struct LakeResponderWaitM3<Crypto: Cal> {
    state: WaitM3, // opaque state
    crypto: Crypto,
}

pub struct LakeResponderProcessingM3<Crypto: Cal> {
    state: ProcessingM3, // opaque state
    crypto: Crypto,
}

pub struct LakeResponderProcessedM3<Crypto: Cal> {
    state: ProcessedM3, // opaque state
    crypto: Crypto,
}

pub struct LakeResponderDone<Crypto: Cal> {
    state: Completed,
    crypto: Crypto,
}

pub enum ResponderIdentity<Crypto: Cal> {
    StaticDh { r: BytesP256ElemLen },
    Signature { r: SignSecretKeyOf<Crypto> },
    Psk,
}

pub enum InitiatorIdentity<Crypto: Cal> {
    StaticDh { i: BytesP256ElemLen },
    Signature { i: SignSecretKeyOf<Crypto> },
    Psk,
}

#[cfg(not(hax))]
impl<Crypto: Cal> core::fmt::Debug for ResponderIdentity<Crypto> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StaticDh { .. } => f.debug_struct("StaticDh").finish_non_exhaustive(),
            Self::Signature { .. } => f.debug_struct("Signature").finish_non_exhaustive(),
            Self::Psk => f.write_str("Psk"),
        }
    }
}

#[cfg(not(hax))]
impl<Crypto: Cal> core::fmt::Debug for InitiatorIdentity<Crypto> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StaticDh { .. } => f.debug_struct("StaticDh").finish_non_exhaustive(),
            Self::Signature { .. } => f.debug_struct("Signature").finish_non_exhaustive(),
            Self::Psk => f.write_str("Psk"),
        }
    }
}

#[cfg(not(hax))]
macro_rules! impl_debug {
    ($($name:ident),* $(,)?) => {
        $(
            impl<Crypto: Cal> core::fmt::Debug for $name<Crypto> {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.debug_struct(stringify!($name))
                        .field("state", &self.state)
                        .finish_non_exhaustive()
                }
            }
        )*
    };
}

#[cfg(not(hax))]
impl_debug!(
    LakeInitiator,
    LakeInitiatorWaitM2,
    LakeInitiatorProcessingM2,
    LakeInitiatorProcessedM2,
    LakeInitiatorWaitM4,
    LakeInitiatorDone,
    LakeResponder,
    LakeResponderProcessedM1,
    LakeResponderWaitM3,
    LakeResponderProcessingM3,
    LakeResponderProcessedM3,
    LakeResponderDone,
);

impl<Crypto: Cal> LakeResponder<Crypto> {
    pub fn new(
        mut crypto: Crypto,
        identity: ResponderIdentity<Crypto>,
        cred_r: Credential,
    ) -> Self {
        trace!("Initializing LakeResponder");
        let (y, g_y) = p256_generate_key_pair(&mut crypto);

        LakeResponder {
            state: ResponderStart { y, g_y },
            r: identity,
            cred_r,
            crypto,
        }
    }

    pub fn process_message_1(
        mut self,
        message_1: &BufferMessage1,
    ) -> Result<(LakeResponderProcessedM1<Crypto>, ConnId, EadItems), LAKEError> {
        trace!("Enter process_message_1");
        let (state, c_i, ead_1) = r_process_message_1(&self.state, &mut self.crypto, message_1)?;

        Ok((
            LakeResponderProcessedM1 {
                state,
                r: self.r,
                cred_r: self.cred_r,
                crypto: self.crypto,
            },
            c_i,
            ead_1,
        ))
    }
}

impl<Crypto: Cal> LakeResponderProcessedM1<Crypto> {
    pub fn prepare_message_2(
        mut self,
        cred_transfer: CredentialTransfer,
        c_r: Option<ConnId>,
        ead_2: &EadItems,
    ) -> Result<(LakeResponderWaitM3<Crypto>, BufferMessage2), LAKEError>
    where
        Crypto: TryCryptoRng,
    {
        trace!("Enter prepare_message_2");
        let c_r = match c_r {
            Some(c_r) => c_r,
            None => generate_connection_identifier_cbor(&mut self.crypto),
        };

        let method_details = match (self.state.method, &self.r) {
            (LAKEMethod::StatStat | LAKEMethod::SigStat, ResponderIdentity::StaticDh { r }) => {
                PrepareMessage2Details::StaticDh { r, cred_transfer }
            }
            (LAKEMethod::SigSig | LAKEMethod::StatSig, ResponderIdentity::Signature { r }) => {
                PrepareMessage2Details::Signature { r, cred_transfer }
            }
            (LAKEMethod::PSK, ResponderIdentity::Psk) => PrepareMessage2Details::Psk {},
            // FIXME: Distinguish `MissingIdentity` from `MethodIdentityMismatch` here;
            _ => return Err(LAKEError::MissingIdentity), // or UnsupportedMethod
        };

        match r_prepare_message_2(
            &self.state,
            &mut self.crypto,
            self.cred_r,
            method_details,
            c_r,
            ead_2,
        ) {
            Ok((state, message_2)) => Ok((
                LakeResponderWaitM3 {
                    state,
                    crypto: self.crypto,
                },
                message_2,
            )),
            Err(error) => Err(error),
        }
    }
}

impl<'a, Crypto: Cal> LakeResponderWaitM3<Crypto> {
    /// Parse message 3, recovering `ID_CRED_I` without any credential lookup.
    ///
    /// Not supported for the PSK method, where it fails with `UnsupportedMethod`: resolving
    /// `ID_CRED_PSK` requires a lookup against locally stored credentials, which this entry point
    /// has no way to perform. Use [`Self::parse_message_3_with_credential_lookup`] instead.
    pub fn parse_message_3(
        mut self,
        message_3: &'a BufferMessage3,
    ) -> Result<(LakeResponderProcessingM3<Crypto>, IdCred, EadItems), LAKEError> {
        trace!("Enter parse_message_3");
        match r_parse_message_3(&mut self.state, &mut self.crypto, message_3) {
            Ok((state, id_cred_i, ead_3)) => Ok((
                LakeResponderProcessingM3 {
                    state,
                    crypto: self.crypto,
                },
                id_cred_i,
                ead_3,
            )),
            Err(error) => Err(error),
        }
    }

    // Example of application of lookup
    // let cred_table = [cred_i_1.clone(), cred_i_2.clone()];
    // let (responder, id_cred_i, ead_3) =
    // responder_wait_m3.parse_message_3_with_credential_lookup(&message_3, |id| {
    // credential_lookup_or_fetch(&cred_table, id.clone())
    // })?;

    pub fn parse_message_3_with_credential_lookup<F>(
        mut self,
        message_3: &'a BufferMessage3,
        resolve_cred_i: F, // we pass a function to look up for the credential: credential_lookup_or_fetch
    ) -> Result<(LakeResponderProcessingM3<Crypto>, IdCred, EadItems), LAKEError>
    where
        F: Fn(&IdCred) -> Result<Credential, LAKEError>,
    {
        trace!("Enter parse_message_3_with_credential_lookup");
        match r_parse_message_3_with_cred_resolver(
            &mut self.state,
            &mut self.crypto,
            message_3,
            resolve_cred_i,
        ) {
            Ok((state, id_cred_i, ead_3)) => Ok((
                LakeResponderProcessingM3 {
                    state,
                    crypto: self.crypto,
                },
                id_cred_i,
                ead_3,
            )),
            Err(error) => Err(error),
        }
    }
}

impl<'a, Crypto: Cal> LakeResponderProcessingM3<Crypto> {
    pub fn verify_message_3(
        mut self,
        cred_i: Credential,
    ) -> Result<(LakeResponderProcessedM3<Crypto>, [u8; SHA256_DIGEST_LEN]), LAKEError> {
        trace!("Enter verify_message_3");
        match r_verify_message_3(&mut self.state, &mut self.crypto, cred_i) {
            Ok((state, prk_out)) => Ok((
                LakeResponderProcessedM3 {
                    state,
                    crypto: self.crypto,
                },
                prk_out,
            )),
            Err(error) => Err(error),
        }
    }
}

impl<Crypto: Cal> LakeResponderProcessedM3<Crypto> {
    pub fn prepare_message_4(
        mut self,
        ead_4: &EadItems,
    ) -> Result<(LakeResponderDone<Crypto>, BufferMessage4), LAKEError> {
        trace!("Enter prepare_message_4");
        match r_prepare_message_4(&self.state, &mut self.crypto, ead_4) {
            Ok((state, message_4)) => Ok((
                LakeResponderDone {
                    state,
                    crypto: self.crypto,
                },
                message_4,
            )),
            Err(error) => Err(error),
        }
    }

    pub fn completed_without_message_4(self) -> Result<LakeResponderDone<Crypto>, LAKEError> {
        trace!("Enter completed");
        match r_complete_without_message_4(&self.state) {
            Ok(state) => Ok(LakeResponderDone {
                state,
                crypto: self.crypto,
            }),
            Err(error) => Err(error),
        }
    }
}

impl<Crypto: Cal> LakeResponderDone<Crypto> {
    pub fn lake_exporter(&mut self, label: u8, context: &[u8], result: &mut [u8]) {
        lake_exporter(&self.state, &mut self.crypto, label, context, result);
    }

    pub fn lake_key_update(&mut self, context: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
        lake_key_update(&mut self.state, &mut self.crypto, context)
    }
}

impl<'a, Crypto: Cal> LakeInitiator<Crypto> {
    pub fn new(mut crypto: Crypto, method: LAKEMethod, selected_suite: LAKESuite) -> Self {
        trace!("Initializing LakeInitiator");
        let suites_i = prepare_suites_i(&supported_suites(), selected_suite.into()).unwrap();
        let (x, g_x) = p256_generate_key_pair(&mut crypto);

        LakeInitiator {
            state: InitiatorStart {
                x,
                g_x,
                method: method.into(),
                suites_i,
            },
            i: None,
            cred_i: None,
            crypto,
        }
    }

    pub fn set_identity(
        &mut self,
        identity: InitiatorIdentity<Crypto>,
        cred_i: Credential,
    ) -> Result<(), LAKEError> {
        if self.i.is_some() || self.cred_i.is_some() {
            return Err(LAKEError::IdentityAlreadySet);
        }
        self.i = Some(identity);
        self.cred_i = Some(cred_i);
        Ok(())
    }

    pub fn prepare_message_1(
        mut self,
        c_i: Option<ConnId>,
        ead_1: &EadItems,
    ) -> Result<(LakeInitiatorWaitM2<Crypto>, BufferMessage1), LAKEError>
    where
        Crypto: TryCryptoRng,
    {
        trace!("Enter prepare_message_1");
        let c_i = match c_i {
            Some(c_i) => c_i,
            None => generate_connection_identifier_cbor(&mut self.crypto),
        };

        match i_prepare_message_1(&self.state, &mut self.crypto, c_i, ead_1) {
            Ok((state, message_1)) => Ok((
                LakeInitiatorWaitM2 {
                    state,
                    i: self.i,
                    cred_i: self.cred_i,
                    crypto: self.crypto,
                },
                message_1,
            )),
            Err(error) => Err(error),
        }
    }

    pub fn compute_ephemeral_secret(&mut self, g_a: &BytesP256ElemLen) -> BytesP256ElemLen {
        p256_ecdh(&mut self.crypto, &self.state.x, g_a)
    }

    pub fn selected_cipher_suite(&self) -> u8 {
        self.state.suites_i[self.state.suites_i.len() - 1]
    }
}

impl<'a, Crypto: Cal> LakeInitiatorWaitM2<Crypto> {
    pub fn parse_message_2(
        mut self,
        message_2: &'a BufferMessage2,
    ) -> Result<(LakeInitiatorProcessingM2<Crypto>, ConnId, EadItems), LAKEError> {
        trace!("Enter parse_message_2");
        match i_parse_message_2(&self.state, &mut self.crypto, message_2) {
            Ok((state, c_r, _details, ead_2)) => Ok((
                LakeInitiatorProcessingM2 {
                    state,
                    i: self.i,
                    cred_i: self.cred_i,
                    crypto: self.crypto,
                },
                c_r,
                ead_2,
            )),
            Err(error) => Err(error),
        }
    }
}

impl<'a, Crypto: Cal> LakeInitiatorProcessingM2<Crypto> {
    pub fn set_identity(
        &mut self,
        identity: InitiatorIdentity<Crypto>,
        cred_i: Credential,
    ) -> Result<(), LAKEError> {
        if self.i.is_some() || self.cred_i.is_some() {
            return Err(LAKEError::IdentityAlreadySet);
        }
        self.i = Some(identity);
        self.cred_i = Some(cred_i);
        Ok(())
    }

    pub fn verify_message_2(
        mut self,
        cred_expected: Option<Credential>,
    ) -> Result<LakeInitiatorProcessedM2<Crypto>, LAKEError> {
        trace!("Enter verify_message_2");
        let i = self.i.ok_or(LAKEError::MissingIdentity)?;
        let valid_cred_r = match &self.state.method_specifics {
            ProcessingM2MethodSpecifics::StaticDh { id_cred_r, .. }
            | ProcessingM2MethodSpecifics::Signature { id_cred_r, .. } => {
                credential_check_or_fetch(cred_expected, id_cred_r.clone())?
            }
            ProcessingM2MethodSpecifics::Psk {} => {
                cred_expected.ok_or(LAKEError::MissingIdentity)?
            }
        };
        match i_verify_message_2(&self.state, &mut self.crypto, valid_cred_r, i) {
            Ok(state) => Ok(LakeInitiatorProcessedM2 {
                state,
                cred_i: self.cred_i,
                crypto: self.crypto,
            }),
            Err(error) => Err(error),
        }
    }
}

impl<'a, Crypto: Cal> LakeInitiatorProcessedM2<Crypto> {
    pub fn prepare_message_3(
        mut self,
        cred_transfer: CredentialTransfer,
        ead_3: &EadItems,
    ) -> Result<
        (
            LakeInitiatorWaitM4<Crypto>,
            BufferMessage3,
            [u8; SHA256_DIGEST_LEN],
        ),
        LAKEError,
    > {
        trace!("Enter prepare_message_3");
        let Some(cred_i) = self.cred_i else {
            return Err(LAKEError::MissingIdentity);
        };
        match i_prepare_message_3(
            &mut self.state,
            &mut self.crypto,
            cred_i,
            cred_transfer,
            ead_3,
        ) {
            Ok((state, message_3, prk_out)) => Ok((
                LakeInitiatorWaitM4 {
                    state,
                    crypto: self.crypto,
                },
                message_3,
                prk_out,
            )),
            Err(error) => Err(error),
        }
    }
}

impl<'a, Crypto: Cal> LakeInitiatorWaitM4<Crypto> {
    pub fn process_message_4(
        mut self,
        message_4: &'a BufferMessage4,
    ) -> Result<(LakeInitiatorDone<Crypto>, EadItems), LAKEError> {
        trace!("Enter parse_message_4");
        match i_process_message_4(&mut self.state, &mut self.crypto, message_4) {
            Ok((state, ead_4)) => Ok((
                LakeInitiatorDone {
                    state: state,
                    crypto: self.crypto,
                },
                ead_4,
            )),
            Err(error) => Err(error),
        }
    }

    pub fn completed_without_message_4(self) -> Result<LakeResponderDone<Crypto>, LAKEError> {
        trace!("Enter completed");
        match i_complete_without_message_4(&self.state) {
            Ok(state) => Ok(LakeResponderDone {
                state,
                crypto: self.crypto,
            }),
            Err(error) => Err(error),
        }
    }
}

impl<Crypto: Cal> LakeInitiatorDone<Crypto> {
    pub fn lake_exporter(&mut self, label: u8, context: &[u8], result: &mut [u8]) {
        lake_exporter(&self.state, &mut self.crypto, label, context, result);
    }

    pub fn lake_key_update(&mut self, context: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
        lake_key_update(&mut self.state, &mut self.crypto, context)
    }
}

pub fn generate_connection_identifier_cbor<Crypto: TryCryptoRng>(crypto: &mut Crypto) -> ConnId {
    let c_i = generate_connection_identifier(crypto);
    #[allow(deprecated)]
    ConnId::from_int_raw(if c_i >= 0 && c_i <= 23 {
        c_i as u8 // verbatim encoding of single byte integer
    } else if c_i < 0 && c_i >= -24 {
        // negative single byte integer encoding
        CBOR_NEG_INT_1BYTE_START - 1 + c_i.unsigned_abs()
    } else {
        0
    })
}

/// generates an identifier that can be serialized as a single CBOR integer, i.e. -24 <= x <= 23
pub fn generate_connection_identifier<Crypto: TryCryptoRng>(crypto: &mut Crypto) -> i8 {
    let mut conn_id = get_random_byte(crypto) as i8;
    while conn_id < -24 || conn_id > 23 {
        conn_id = get_random_byte(crypto) as i8;
    }
    conn_id
}

// Implements auth credential checking according to draft-tiloca-lake-implem-cons
pub fn credential_check_or_fetch(
    cred_expected: Option<Credential>,
    id_cred_received: IdCred,
) -> Result<Credential, LAKEError> {
    trace!("Enter credential_check_or_fetch");
    // Processing of auth credentials according to draft-tiloca-lake-implem-cons
    // Comments tagged with a number refer to steps in Section 4.3.1. of draft-tiloca-lake-implem-cons
    if let Some(cred_expected) = cred_expected {
        // 1. Does ID_CRED_X point to a stored authentication credential? YES
        // IMPL: compare cred_i_expected with id_cred
        //   IMPL: assume cred_i_expected is well formed
        let credentials_match = if id_cred_received.reference_only()? {
            id_cred_received.as_full_value() == cred_expected.by_kid()?.as_full_value()
        } else {
            id_cred_received.as_full_value() == cred_expected.by_value()?.as_full_value()
        };

        // 2. Is this authentication credential still valid?
        // IMPL,TODO: check cred_r_expected is still valid

        // Continue by considering CRED_X as the authentication credential of the other peer.
        // IMPL: ready to proceed, including process ead_2

        if credentials_match {
            Ok(cred_expected)
        } else {
            Err(LAKEError::UnexpectedCredential)
        }
    } else {
        // 1. Does ID_CRED_X point to a stored authentication credential? NO
        // IMPL: cred_i_expected provided by application is None
        //       id_cred must be a full credential
        // 3. Is the trust model Pre-knowledge-only? NO (hardcoded to NO for now)
        // 4. Is the trust model Pre-knowledge + TOFU? YES (hardcoded to YES for now)
        // 6. Validate CRED_X. Generally a CCS has to be validated only syntactically and semantically, unlike a certificate or a CWT.
        //    Is the validation successful?
        // 5. Is the authentication credential authorized for use in the context of this LAKE session?
        // IMPL,TODO: we just skip this step for now
        // 7. Store CRED_X as valid and trusted.
        //   Pair it with consistent credential identifiers, for each supported type of credential identifier.

        id_cred_received.get_ccs()
    }

    // 8. Is this authentication credential good to use in the context of this LAKE session?
    // IMPL,TODO: we just skip this step for now
}

/// Resolve an authentication credential from a local table of trusted credentials.
///
/// This is useful when receiving ID_CRED by reference (for example `kid`): each candidate
/// credential is converted to the matching ID_CRED form and compared against `id_cred_received`.
/// If no entry matches and `id_cred_received` carries a full CCS by value, that CCS is returned.
pub fn credential_lookup_or_fetch(
    credentials: &[Credential],
    id_cred_received: IdCred,
) -> Result<Credential, LAKEError> {
    for cred in credentials {
        let candidate = if id_cred_received.reference_only()? {
            cred.by_kid()
        } else {
            cred.by_value()
        };

        if let Ok(candidate) = candidate {
            if candidate.as_full_value() == id_cred_received.as_full_value() {
                return Ok(cred.clone());
            }
        }
    }

    id_cred_received.get_ccs()
}

#[cfg(test)]
mod test_vectors_common {
    use hexlit::hex;
    use lakers_shared::BufferMessage1;

    pub const CRED_I: &[u8] = &hex!("A2027734322D35302D33312D46462D45462D33372D33322D333908A101A5010202412B2001215820AC75E9ECE3E50BFC8ED60399889522405C47BF16DF96660A41298CB4307F7EB62258206E5DE611388A4B8A8211334AC7D37ECB52A387D257E6DB3C2A93DF21FF3AFFC8");
    pub const I: &[u8] = &hex!("fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b");
    pub const R: &[u8] = &hex!("72cc4761dbd4c78f758931aa589d348d1ef874a7e303ede2f140dcf3e6aa4aac");
    pub const _G_I_Y_COORD: &[u8] =
        &hex!("6e5de611388a4b8a8211334ac7d37ecb52a387d257e6db3c2a93df21ff3affc8"); // not used
    pub const CRED_R: &[u8] = &hex!("A2026008A101A5010202410A2001215820BBC34960526EA4D32E940CAD2A234148DDC21791A12AFBCBAC93622046DD44F02258204519E257236B2A0CE2023F0931F1F386CA7AFDA64FCDE0108C224C51EABF6072");

    pub const MESSAGE_1_TV_FIRST_TIME: BufferMessage1 = BufferMessage1::new_from_array(&hex!(
        "03065820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"
    ));
    pub const MESSAGE_1_TV: BufferMessage1 = BufferMessage1::new_from_array(&hex!(
        "0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b637"
    ));
}

#[cfg(test)]
mod test {
    use super::*;
    use hexlit::hex;
    use lakers_crypto::default_crypto;
    use test_vectors_common::*;
    const CRED_I_PSK: &[u8] =
        &hex!("A20269696E69746961746F7208A101A30104024110205050930FF462A77A3540CF546325DEA214");
    const CRED_R_PSK: &[u8] =
        &hex!("A20269726573706F6E64657208A101A30104024110205050930FF462A77A3540CF546325DEA214");
    const CRED_I_PSK_FORGED: &[u8] =
        &hex!("A20269696E69746961746F7208A101A301040241102050AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

    #[test]
    fn test_new_initiator() {
        let _initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatStat,
            LAKESuite::CipherSuite2,
        );
    }

    #[test]
    fn test_new_responder() {
        let _responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().expect("Wrong length of responder private key"),
            },
            Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap(),
        );
    }

    #[test]
    fn test_prepare_message_1() {
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatStat,
            LAKESuite::CipherSuite2,
        );

        let c_i = generate_connection_identifier_cbor(&mut default_crypto());
        let result = initiator.prepare_message_1(Some(c_i), &EadItems::new());
        assert!(result.is_ok());
    }

    #[test]
    fn test_process_message_1() {
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().expect("Wrong length of responder private key"),
            },
            Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap(),
        );

        // process message_1 first time, when unsupported suite is selected
        let error = responder.process_message_1(&MESSAGE_1_TV_FIRST_TIME);
        assert!(error.is_err());
        assert_eq!(error.unwrap_err(), LAKEError::UnsupportedCipherSuite);

        // We need to create a new responder -- no message is supposed to be processed twice by a
        // responder or initiator
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().expect("Wrong length of responder private key"),
            },
            Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap(),
        );

        // process message_1 second time
        let error = responder.process_message_1(&MESSAGE_1_TV);
        assert!(error.is_ok());
    }

    #[test]
    fn test_generate_connection_identifier() {
        let conn_id = generate_connection_identifier(&mut default_crypto());
        assert!(conn_id >= -24 && conn_id <= 23);
    }

    #[cfg(feature = "test-ead-none")]
    #[test]
    fn test_handshake() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();

        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatStat,
            LAKESuite::CipherSuite2,
        );

        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().expect("Wrong length of responder private key"),
            },
            cred_r.clone(),
        ); // has to select an identity before learning who is I

        // ---- begin initiator handling
        // if needed: prepare ead_1
        let (initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        // ---- end initiator handling

        // ---- begin responder handling
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        // if ead_1: process ead_1
        // if needed: prepare ead_2
        let (responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();
        // ---- end responder handling

        // ---- being initiator handling
        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        initiator
            .set_identity(
                InitiatorIdentity::StaticDh {
                    i: I.try_into().expect("Wrong length of initiator private key"),
                },
                cred_i.clone(),
            )
            .unwrap(); // exposing own identity only after validating cred_r
        let initiator = initiator.verify_message_2(Some(cred_r)).unwrap();

        // if needed: prepare ead_3
        let (initiator, message_3, i_prk_out) = initiator
            .prepare_message_3(CredentialTransfer::ByReference, &EadItems::new())
            .unwrap();
        // ---- end initiator handling

        // ---- begin responder handling
        let (responder, id_cred_i, _ead_3) = responder.parse_message_3(&message_3).unwrap();
        let valid_cred_i = credential_check_or_fetch(Some(cred_i), id_cred_i).unwrap();
        let (responder, r_prk_out) = responder.verify_message_3(valid_cred_i).unwrap();

        // Send message_4
        let (mut responder, message_4) = responder.prepare_message_4(&EadItems::new()).unwrap();
        // ---- end responder handling

        let (mut initiator, _ead_4) = initiator.process_message_4(&message_4).unwrap();
        // ---- end initiator handling

        // check that prk_out is equal at initiator and responder side
        assert_eq!(i_prk_out, r_prk_out);

        // derive OSCORE secret and salt at both sides and compare
        let mut i_oscore_secret = [0; 16];
        initiator.lake_exporter(0u8, &[], &mut i_oscore_secret); // label is 0
        let mut i_oscore_salt = [0; 8];
        initiator.lake_exporter(1u8, &[], &mut i_oscore_salt); // label is 1

        let mut r_oscore_secret = [0; 16];
        responder.lake_exporter(0u8, &[], &mut r_oscore_secret); // label is 0
        let mut r_oscore_salt = [0; 8];
        responder.lake_exporter(1u8, &[], &mut r_oscore_salt); // label is 1

        assert_eq!(i_oscore_secret, r_oscore_secret);
        assert_eq!(i_oscore_salt, r_oscore_salt);

        // test key update with context from draft-ietf-lake-traces
        let context = &[
            0xa0, 0x11, 0x58, 0xfd, 0xb8, 0x20, 0x89, 0x0c, 0xd6, 0xbe, 0x16, 0x96, 0x02, 0xb8,
            0xbc, 0xea,
        ];
        let i_prk_out_new = initiator.lake_key_update(context);
        let r_prk_out_new = responder.lake_key_update(context);

        assert_eq!(i_prk_out_new, r_prk_out_new);
    }

    #[cfg(feature = "test-ead-none")]
    #[test]
    fn test_handshake_psk() {
        let cred_i = Credential::parse_ccs_symmetric(CRED_I_PSK.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs_symmetric(CRED_R_PSK.try_into().unwrap()).unwrap();

        let initiator =
            LakeInitiator::new(default_crypto(), LAKEMethod::PSK, LAKESuite::CipherSuite2);

        let responder =
            LakeResponder::new(default_crypto(), ResponderIdentity::Psk, cred_r.clone());

        let (initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();

        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        let (responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        initiator
            .set_identity(InitiatorIdentity::Psk, cred_i.clone())
            .unwrap();
        let initiator = initiator.verify_message_2(Some(cred_r)).unwrap();

        let (initiator, message_3, i_prk_out) = initiator
            .prepare_message_3(CredentialTransfer::ByReference, &EadItems::new())
            .unwrap();

        let (responder, id_cred_i, _ead_3) = responder
            .parse_message_3_with_credential_lookup(&message_3, |id| {
                credential_check_or_fetch(Some(cred_i.clone()), id.clone())
            })
            .unwrap();
        assert!(id_cred_i.reference_only().unwrap());
        let (responder, r_prk_out) = responder.verify_message_3(cred_i.clone()).unwrap();

        let (mut responder, message_4) = responder.prepare_message_4(&EadItems::new()).unwrap();
        let (mut initiator, _ead_4) = initiator.process_message_4(&message_4).unwrap();

        assert_eq!(i_prk_out, r_prk_out);

        let mut i_oscore_secret = [0; 16];
        initiator.lake_exporter(0u8, &[], &mut i_oscore_secret);
        let mut i_oscore_salt = [0; 8];
        initiator.lake_exporter(1u8, &[], &mut i_oscore_salt);

        let mut r_oscore_secret = [0; 16];
        responder.lake_exporter(0u8, &[], &mut r_oscore_secret);
        let mut r_oscore_salt = [0; 8];
        responder.lake_exporter(1u8, &[], &mut r_oscore_salt);

        assert_eq!(i_oscore_secret, r_oscore_secret);
        assert_eq!(i_oscore_salt, r_oscore_salt);
    }

    #[test]
    fn test_forged_cred_i_psk_credential_lookup_or_fetch() {
        let cred_i = Credential::parse_ccs_symmetric(CRED_I_PSK.try_into().unwrap()).unwrap();

        let mut id_cred_attacker = IdCred::new();
        id_cred_attacker
            .bytes
            .extend_from_slice(&[CBOR_MAJOR_MAP + 1, KCCS_LABEL])
            .map_err(|_| LAKEError::CredentialTooLongError)
            .unwrap();
        id_cred_attacker
            .bytes
            .extend_from_slice(CRED_I_PSK_FORGED)
            .unwrap();

        let cred_fetch = credential_lookup_or_fetch(&[cred_i], id_cred_attacker);
        assert!(matches!(cred_fetch, Err(LAKEError::WrongCredentialType)))
    }

    #[test]
    fn test_forged_cred_i_psk_credential_check_or_fetch() {
        let cred_i = Credential::parse_ccs_symmetric(CRED_I_PSK.try_into().unwrap()).unwrap();

        let mut id_cred_attacker = IdCred::new();
        id_cred_attacker
            .bytes
            .extend_from_slice(&[CBOR_MAJOR_MAP + 1, KCCS_LABEL])
            .map_err(|_| LAKEError::CredentialTooLongError)
            .unwrap();
        id_cred_attacker
            .bytes
            .extend_from_slice(CRED_I_PSK_FORGED)
            .unwrap();

        let cred_fetch = credential_check_or_fetch(Some(cred_i), id_cred_attacker);
        assert!(matches!(cred_fetch, Err(LAKEError::UnexpectedCredential)))
    }

    #[test]
    fn test_forged_cred_i_psk_credential_check_or_fetch_none() {
        let mut id_cred_attacker = IdCred::new();
        id_cred_attacker
            .bytes
            .extend_from_slice(&[CBOR_MAJOR_MAP + 1, KCCS_LABEL])
            .map_err(|_| LAKEError::CredentialTooLongError)
            .unwrap();
        id_cred_attacker
            .bytes
            .extend_from_slice(CRED_I_PSK_FORGED)
            .unwrap();

        let cred_fetch = credential_check_or_fetch(None, id_cred_attacker);
        assert!(matches!(cred_fetch, Err(LAKEError::WrongCredentialType)))
    }

    #[test]
    fn test_parse_message_3_empty_returns_error() {
        let cred_r = Credential::parse_ccs_symmetric(CRED_R_PSK.try_into().unwrap()).unwrap();

        let initiator =
            LakeInitiator::new(default_crypto(), LAKEMethod::PSK, LAKESuite::CipherSuite2);
        let responder =
            LakeResponder::new(default_crypto(), ResponderIdentity::Psk, cred_r.clone());

        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        let (responder, _message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let empty_message_3 = BufferMessage3::new();
        let err = responder
            .parse_message_3_with_credential_lookup(&empty_message_3, |_| unreachable!())
            .unwrap_err();
        assert_eq!(err, LAKEError::ParsingError);
    }

    #[test]
    fn test_parse_message_3_statstat_truncated_returns_error() {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();

        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatStat,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().expect("Wrong length of responder private key"),
            },
            cred_r,
        );

        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        let (responder, _message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        // message_3 declares a 1-byte payload but carries none (#454)
        let truncated_message_3 = BufferMessage3::new_from_slice(&[0x41]).unwrap();
        let err = responder.parse_message_3(&truncated_message_3).unwrap_err();
        assert_eq!(err, LAKEError::ParsingError);
    }

    #[test]
    fn test_responder_sigsig_identity_with_statstat_is_missing_identity() {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let mut crypto_r = default_crypto();
        let r = crypto::import_signing_key(&mut crypto_r, LAKESuite::CipherSuite2, R).unwrap();

        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatStat,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(crypto_r, ResponderIdentity::Signature { r }, cred_r);

        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        let result =
            responder.prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new());
        assert_eq!(result.err(), Some(LAKEError::MissingIdentity));
    }

    #[test]
    fn test_initiator_sigsig_identity_with_statstat_is_missing_identity() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let mut crypto_i = default_crypto();
        let i = crypto::import_signing_key(&mut crypto_i, LAKESuite::CipherSuite2, I).unwrap();

        let initiator = LakeInitiator::new(crypto_i, LAKEMethod::StatStat, LAKESuite::CipherSuite2);
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().unwrap(),
            },
            cred_r.clone(),
        );

        let (initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        let (_responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();
        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        initiator
            .set_identity(InitiatorIdentity::Signature { i }, cred_i)
            .unwrap();
        let result = initiator.verify_message_2(Some(cred_r));
        assert_eq!(result.err(), Some(LAKEError::MissingIdentity));
    }

    #[test]
    fn test_identity_debug_hides_keys() {
        type TestCrypto = lakers_crypto::Crypto;
        let mut crypto = default_crypto();
        let key = [0xab; P256_ELEM_LEN];
        let mut signing_key =
            || crypto::import_signing_key(&mut crypto, LAKESuite::CipherSuite2, &key).unwrap();
        let r_stat = ResponderIdentity::<TestCrypto>::StaticDh { r: key };
        let r_sig = ResponderIdentity::<TestCrypto>::Signature { r: signing_key() };
        let i_stat = InitiatorIdentity::<TestCrypto>::StaticDh { i: key };
        let i_sig = InitiatorIdentity::<TestCrypto>::Signature { i: signing_key() };

        assert_eq!(format!("{r_stat:?}"), "StaticDh { .. }");
        assert_eq!(format!("{r_sig:?}"), "Signature { .. }");
        assert_eq!(format!("{i_stat:?}"), "StaticDh { .. }");
        assert_eq!(format!("{i_sig:?}"), "Signature { .. }");
    }
}

#[cfg(feature = "test-ead-none")]
#[cfg(test)]
mod test_sigsig {
    use super::*;
    use lakers_crypto::default_crypto;
    use test_vectors_common::*;

    type TestCrypto = lakers_crypto::Crypto;

    fn signing_key(crypto: &mut TestCrypto, key: &[u8]) -> SignSecretKeyOf<TestCrypto> {
        crypto::import_signing_key(crypto, LAKESuite::CipherSuite2, key).unwrap()
    }

    fn flip_last_bit(message: &LakeMessageBuffer) -> LakeMessageBuffer {
        let mut bytes = message.as_slice().to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        LakeMessageBuffer::new_from_slice(&bytes).unwrap()
    }

    fn sigsig_parties(
        r_key: &[u8],
    ) -> (
        LakeInitiatorWaitM2<TestCrypto>,
        LakeResponderProcessedM1<TestCrypto>,
        BufferMessage1,
    ) {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let mut crypto_r = default_crypto();
        let r = signing_key(&mut crypto_r, r_key);

        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::SigSig,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(crypto_r, ResponderIdentity::Signature { r }, cred_r);

        let (initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        (initiator, responder, message_1)
    }

    fn handshake(
        r_key: &[u8],
        i_key: &[u8],
        cred_transfer: CredentialTransfer,
    ) -> Result<(BytesHashLen, BytesHashLen), LAKEError> {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder, _message_1) = sigsig_parties(r_key);

        let (responder, message_2) =
            responder.prepare_message_2(cred_transfer, None, &EadItems::new())?;

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2)?;
        let i = signing_key(&mut initiator.crypto, i_key);
        initiator.set_identity(InitiatorIdentity::Signature { i }, cred_i.clone())?;
        let initiator = initiator.verify_message_2(Some(cred_r))?;
        let (initiator, message_3, i_prk_out) =
            initiator.prepare_message_3(cred_transfer, &EadItems::new())?;

        let (responder, id_cred_i, _ead_3) = responder.parse_message_3(&message_3)?;
        let valid_cred_i = credential_check_or_fetch(Some(cred_i), id_cred_i)?;
        let (responder, r_prk_out) = responder.verify_message_3(valid_cred_i)?;

        let (_responder, message_4) = responder.prepare_message_4(&EadItems::new())?;
        initiator.process_message_4(&message_4)?;

        Ok((i_prk_out, r_prk_out))
    }

    #[test]
    fn test_handshake_sigsig_by_reference() {
        let (i_prk_out, r_prk_out) = handshake(R, I, CredentialTransfer::ByReference).unwrap();
        assert_eq!(i_prk_out, r_prk_out);
    }

    #[test]
    fn test_handshake_sigsig_by_value() {
        let (i_prk_out, r_prk_out) = handshake(R, I, CredentialTransfer::ByValue).unwrap();
        assert_eq!(i_prk_out, r_prk_out);
    }

    #[test]
    fn test_sigsig_signature_2_from_wrong_key_is_rejected() {
        assert_eq!(
            handshake(I, I, CredentialTransfer::ByReference),
            Err(LAKEError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_sigsig_signature_3_from_wrong_key_is_rejected() {
        assert_eq!(
            handshake(R, R, CredentialTransfer::ByReference),
            Err(LAKEError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_sigsig_tampered_signature_2_is_rejected() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder, _message_1) = sigsig_parties(R);
        let (_responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let message_2 = flip_last_bit(&message_2);

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        let i = signing_key(&mut initiator.crypto, I);
        initiator
            .set_identity(InitiatorIdentity::Signature { i }, cred_i)
            .unwrap();
        assert_eq!(
            initiator.verify_message_2(Some(cred_r)).err(),
            Some(LAKEError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_sigsig_tampered_message_3_is_rejected() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder, _message_1) = sigsig_parties(R);
        let (responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        let i = signing_key(&mut initiator.crypto, I);
        initiator
            .set_identity(InitiatorIdentity::Signature { i }, cred_i)
            .unwrap();
        let initiator = initiator.verify_message_2(Some(cred_r)).unwrap();
        let (_initiator, message_3, _prk_out) = initiator
            .prepare_message_3(CredentialTransfer::ByReference, &EadItems::new())
            .unwrap();

        let message_3 = flip_last_bit(&message_3);

        assert_eq!(
            responder.parse_message_3(&message_3).err(),
            Some(LAKEError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_sigsig_wrong_cred_r_is_rejected() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let (initiator, responder, _message_1) = sigsig_parties(R);
        let (_responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        let i = signing_key(&mut initiator.crypto, I);
        initiator
            .set_identity(InitiatorIdentity::Signature { i }, cred_i.clone())
            .unwrap();
        assert_eq!(
            initiator.verify_message_2(Some(cred_i)).err(),
            Some(LAKEError::UnexpectedCredential)
        );
    }

    #[test]
    fn test_sigsig_wrong_cred_i_is_rejected() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder, _message_1) = sigsig_parties(R);
        let (responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        let i = signing_key(&mut initiator.crypto, I);
        initiator
            .set_identity(InitiatorIdentity::Signature { i }, cred_i)
            .unwrap();
        let initiator = initiator.verify_message_2(Some(cred_r.clone())).unwrap();
        let (_initiator, message_3, _prk_out) = initiator
            .prepare_message_3(CredentialTransfer::ByReference, &EadItems::new())
            .unwrap();

        let (responder, _id_cred_i, _ead_3) = responder.parse_message_3(&message_3).unwrap();
        assert_eq!(
            responder.verify_message_3(cred_r).err(),
            Some(LAKEError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_sigsig_method_with_statstat_responder_identity_is_missing_identity() {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::SigSig,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().unwrap(),
            },
            cred_r,
        );

        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        assert_eq!(
            responder
                .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
                .err(),
            Some(LAKEError::MissingIdentity)
        );
    }

    #[test]
    fn test_sigsig_method_with_statstat_initiator_identity_is_missing_identity() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder, _message_1) = sigsig_parties(R);
        let (_responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        initiator
            .set_identity(
                InitiatorIdentity::StaticDh {
                    i: I.try_into().unwrap(),
                },
                cred_i,
            )
            .unwrap();
        assert_eq!(
            initiator.verify_message_2(Some(cred_r)).err(),
            Some(LAKEError::MissingIdentity)
        );
    }
}

#[cfg(feature = "test-ead-none")]
#[cfg(test)]
mod test_sigstat {
    use super::*;
    use lakers_crypto::default_crypto;
    use test_vectors_common::*;

    type TestCrypto = lakers_crypto::Crypto;

    fn signing_key(crypto: &mut TestCrypto, key: &[u8]) -> SignSecretKeyOf<TestCrypto> {
        crypto::import_signing_key(crypto, LAKESuite::CipherSuite2, key).unwrap()
    }

    fn sigstat_parties(
        r_key: &[u8],
    ) -> (
        LakeInitiatorWaitM2<TestCrypto>,
        LakeResponderProcessedM1<TestCrypto>,
    ) {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::SigStat,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: r_key.try_into().unwrap(),
            },
            cred_r,
        );

        let (initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        (initiator, responder)
    }

    fn handshake(
        r_key: &[u8],
        i_key: &[u8],
        cred_transfer: CredentialTransfer,
    ) -> Result<(BytesHashLen, BytesHashLen), LAKEError> {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder) = sigstat_parties(r_key);

        let (responder, message_2) =
            responder.prepare_message_2(cred_transfer, None, &EadItems::new())?;

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2)?;
        let i = signing_key(&mut initiator.crypto, i_key);
        initiator.set_identity(InitiatorIdentity::Signature { i }, cred_i.clone())?;
        let initiator = initiator.verify_message_2(Some(cred_r))?;
        let (initiator, message_3, i_prk_out) =
            initiator.prepare_message_3(cred_transfer, &EadItems::new())?;

        let (responder, id_cred_i, _ead_3) = responder.parse_message_3(&message_3)?;
        let valid_cred_i = credential_check_or_fetch(Some(cred_i), id_cred_i)?;
        let (responder, r_prk_out) = responder.verify_message_3(valid_cred_i)?;

        let (_responder, message_4) = responder.prepare_message_4(&EadItems::new())?;
        initiator.process_message_4(&message_4)?;

        Ok((i_prk_out, r_prk_out))
    }

    #[test]
    fn test_handshake_sigstat_by_reference() {
        let (i_prk_out, r_prk_out) = handshake(R, I, CredentialTransfer::ByReference).unwrap();
        assert_eq!(i_prk_out, r_prk_out);
    }

    #[test]
    fn test_handshake_sigstat_by_value() {
        let (i_prk_out, r_prk_out) = handshake(R, I, CredentialTransfer::ByValue).unwrap();
        assert_eq!(i_prk_out, r_prk_out);
    }

    #[test]
    fn test_sigstat_message_1_carries_method_1() {
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::SigStat,
            LAKESuite::CipherSuite2,
        );
        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        assert_eq!(message_1.as_slice()[0], 1);
    }

    #[test]
    fn test_sigstat_mac_2_from_wrong_key_is_rejected() {
        assert_eq!(
            handshake(I, I, CredentialTransfer::ByReference),
            Err(LAKEError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_sigstat_signature_3_from_wrong_key_is_rejected() {
        assert_eq!(
            handshake(R, R, CredentialTransfer::ByReference),
            Err(LAKEError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_sigstat_method_with_signature_responder_identity_is_missing_identity() {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::SigStat,
            LAKESuite::CipherSuite2,
        );
        let mut crypto_r = default_crypto();
        let r = signing_key(&mut crypto_r, R);
        let responder = LakeResponder::new(crypto_r, ResponderIdentity::Signature { r }, cred_r);

        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        assert_eq!(
            responder
                .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
                .err(),
            Some(LAKEError::MissingIdentity)
        );
    }

    #[test]
    fn test_sigstat_method_with_static_dh_initiator_identity_is_missing_identity() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder) = sigstat_parties(R);
        let (_responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        initiator
            .set_identity(
                InitiatorIdentity::StaticDh {
                    i: I.try_into().unwrap(),
                },
                cred_i,
            )
            .unwrap();
        assert_eq!(
            initiator.verify_message_2(Some(cred_r)).err(),
            Some(LAKEError::MissingIdentity)
        );
    }
}

#[cfg(feature = "test-ead-none")]
#[cfg(test)]
mod test_statsig {
    use super::*;
    use lakers_crypto::default_crypto;
    use test_vectors_common::*;

    type TestCrypto = lakers_crypto::Crypto;

    fn signing_key(crypto: &mut TestCrypto, key: &[u8]) -> SignSecretKeyOf<TestCrypto> {
        crypto::import_signing_key(crypto, LAKESuite::CipherSuite2, key).unwrap()
    }

    fn statsig_parties(
        r_key: &[u8],
    ) -> (
        LakeInitiatorWaitM2<TestCrypto>,
        LakeResponderProcessedM1<TestCrypto>,
    ) {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let mut crypto_r = default_crypto();
        let r = signing_key(&mut crypto_r, r_key);
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatSig,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(crypto_r, ResponderIdentity::Signature { r }, cred_r);

        let (initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        (initiator, responder)
    }

    fn handshake(
        r_key: &[u8],
        i_key: &[u8],
        cred_transfer: CredentialTransfer,
    ) -> Result<(BytesHashLen, BytesHashLen), LAKEError> {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder) = statsig_parties(r_key);

        let (responder, message_2) =
            responder.prepare_message_2(cred_transfer, None, &EadItems::new())?;

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2)?;
        initiator.set_identity(
            InitiatorIdentity::StaticDh {
                i: i_key.try_into().unwrap(),
            },
            cred_i.clone(),
        )?;
        let initiator = initiator.verify_message_2(Some(cred_r))?;
        let (initiator, message_3, i_prk_out) =
            initiator.prepare_message_3(cred_transfer, &EadItems::new())?;

        let (responder, id_cred_i, _ead_3) = responder.parse_message_3(&message_3)?;
        let valid_cred_i = credential_check_or_fetch(Some(cred_i), id_cred_i)?;
        let (responder, r_prk_out) = responder.verify_message_3(valid_cred_i)?;

        let (_responder, message_4) = responder.prepare_message_4(&EadItems::new())?;
        initiator.process_message_4(&message_4)?;

        Ok((i_prk_out, r_prk_out))
    }

    #[test]
    fn test_handshake_statsig_by_reference() {
        let (i_prk_out, r_prk_out) = handshake(R, I, CredentialTransfer::ByReference).unwrap();
        assert_eq!(i_prk_out, r_prk_out);
    }

    #[test]
    fn test_handshake_statsig_by_value() {
        let (i_prk_out, r_prk_out) = handshake(R, I, CredentialTransfer::ByValue).unwrap();
        assert_eq!(i_prk_out, r_prk_out);
    }

    #[test]
    fn test_statsig_message_1_carries_method_2() {
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatSig,
            LAKESuite::CipherSuite2,
        );
        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        assert_eq!(message_1.as_slice()[0], 2);
    }

    #[test]
    fn test_statsig_signature_2_from_wrong_key_is_rejected() {
        assert_eq!(
            handshake(I, I, CredentialTransfer::ByReference),
            Err(LAKEError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_statsig_mac_3_from_wrong_key_is_rejected() {
        assert_eq!(
            handshake(R, R, CredentialTransfer::ByReference),
            Err(LAKEError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_statsig_method_with_static_dh_responder_identity_is_missing_identity() {
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatSig,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().unwrap(),
            },
            cred_r,
        );

        let (_initiator, message_1) = initiator.prepare_message_1(None, &EadItems::new()).unwrap();
        let (responder, _c_i, _ead_1) = responder.process_message_1(&message_1).unwrap();
        assert_eq!(
            responder
                .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
                .err(),
            Some(LAKEError::MissingIdentity)
        );
    }

    #[test]
    fn test_statsig_method_with_signature_initiator_identity_is_missing_identity() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();
        let (initiator, responder) = statsig_parties(R);
        let (_responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByReference, None, &EadItems::new())
            .unwrap();

        let (mut initiator, _c_r, _ead_2) = initiator.parse_message_2(&message_2).unwrap();
        let i = signing_key(&mut initiator.crypto, I);
        initiator
            .set_identity(InitiatorIdentity::Signature { i }, cred_i)
            .unwrap();
        assert_eq!(
            initiator.verify_message_2(Some(cred_r)).err(),
            Some(LAKEError::MissingIdentity)
        );
    }
}

#[cfg(feature = "test-ead-authz")]
#[cfg(test)]
mod test_authz {
    use super::*;
    use hexlit::hex;
    use lakers_crypto::default_crypto;
    use lakers_ead_authz::*;
    use test_vectors_common::*;

    // U
    const ID_U_TV: &[u8] = &hex!("a104412b");

    // V -- nothing to do, will reuse CRED_R from above to act as CRED_V

    // W
    pub const W_TV: &[u8] =
        &hex!("4E5E15AB35008C15B89E91F9F329164D4AACD53D9923672CE0019F9ACD98573F");
    const G_W_TV: &[u8] = &hex!("FFA4F102134029B3B156890B88C9D9619501196574174DCB68A07DB0588E4D41");
    const LOC_W_TV: &[u8] = &hex!("636F61703A2F2F656E726F6C6C6D656E742E736572766572");

    // TODO: have a setup_test function that prepares the common objects for the ead tests
    #[test]
    fn test_handshake_authz() {
        let cred_i = Credential::parse_ccs(CRED_I.try_into().unwrap()).unwrap();
        let cred_r = Credential::parse_ccs(CRED_R.try_into().unwrap()).unwrap();

        let mock_fetch_cred_i = |id_cred_i: IdCred| -> Result<Credential, LAKEError> {
            if id_cred_i.as_full_value() == cred_i.by_kid()?.as_full_value() {
                Ok(cred_i.clone())
            } else {
                Err(LAKEError::UnexpectedCredential)
            }
        };

        // ==== initialize lake ====
        let mut initiator = LakeInitiator::new(
            default_crypto(),
            LAKEMethod::StatStat,
            LAKESuite::CipherSuite2,
        );
        let responder = LakeResponder::new(
            default_crypto(),
            ResponderIdentity::StaticDh {
                r: R.try_into().expect("Wrong length of responder private key"),
            },
            cred_r.clone(),
        );

        // ==== initialize ead-authz ====
        let device = ZeroTouchDevice::new(
            ID_U_TV.try_into().unwrap(),
            G_W_TV.try_into().unwrap(),
            LOC_W_TV.try_into().unwrap(),
        );
        let authenticator = ZeroTouchAuthenticator::default();

        let single_byte_kid = cred_i.kid.as_ref().unwrap()[0]; // FIXME: add longer kid support in ACL
        let acl = LakeMessageBuffer::new_from_array(&[single_byte_kid]);
        let server = ZeroTouchServer::new(
            W_TV.try_into().unwrap(),
            CRED_R.try_into().unwrap(),
            Some(acl),
        );

        // ==== begin lake with ead-authz ====

        let (mut device, ead_item) = device.prepare_ead_1(
            &mut default_crypto(),
            initiator.compute_ephemeral_secret(&device.g_w),
            initiator.selected_cipher_suite(),
        );
        let mut ead_1 = EadItems::new();
        ead_1.try_push(ead_item).unwrap();
        let (initiator, message_1) = initiator.prepare_message_1(None, &ead_1).unwrap();
        device.set_h_message_1(initiator.state.h_message_1.clone());

        let (responder, _c_i, ead_1) = responder.process_message_1(&message_1).unwrap();
        let ead_2 = if let Some(ead_item) = ead_1.iter().next() {
            let (authenticator, _loc_w, voucher_request) =
                authenticator.process_ead_1(&ead_item, &message_1).unwrap();

            // the line below mocks a request to the server: let voucher_response = auth_client.post(loc_w, voucher_request)?
            let voucher_response = server
                .handle_voucher_request(&mut default_crypto(), &voucher_request)
                .unwrap();

            let res = authenticator.prepare_ead_2(&voucher_response);
            assert!(res.is_ok());
            let mut eads_2 = EadItems::new();
            eads_2
                .try_push(authenticator.prepare_ead_2(&voucher_response).unwrap())
                .unwrap();

            eads_2
        } else {
            EadItems::new()
        };
        let (responder, message_2) = responder
            .prepare_message_2(CredentialTransfer::ByValue, None, &ead_2)
            .unwrap();

        let (mut initiator, _c_r, ead_2) = initiator.parse_message_2(&message_2).unwrap();
        let result =
            device.process_ead_2(&mut default_crypto(), ead_2.iter().next().unwrap(), CRED_R);
        assert!(result.is_ok());
        initiator
            .set_identity(
                InitiatorIdentity::StaticDh {
                    i: I.try_into().expect("Wrong length of initiator private key"),
                },
                cred_i.clone(),
            )
            .unwrap();
        let initiator = initiator.verify_message_2(None).unwrap();

        let (initiator, message_3, i_prk_out) = initiator
            .prepare_message_3(CredentialTransfer::ByReference, &EadItems::new())
            .unwrap();
        let _initiator = initiator.completed_without_message_4();
        let (responder, id_cred_i, _ead_3) = responder.parse_message_3(&message_3).unwrap();
        let valid_cred_i = if id_cred_i.reference_only().unwrap() {
            mock_fetch_cred_i(id_cred_i).unwrap()
        } else {
            id_cred_i.get_ccs().unwrap()
        };
        let (responder, r_prk_out) = responder.verify_message_3(valid_cred_i).unwrap();

        let mut _responder = responder.completed_without_message_4();
        // check that prk_out is equal at initiator and responder side
        assert_eq!(i_prk_out, r_prk_out);
    }
}
