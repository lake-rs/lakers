//! Common data structures used by [lakers] and its dependent crates
//!
//! This crate is separate from lakers to avoid circular dependencies that would otherwise arise
//! from the pattern in which [lakers-ead] combined the main crate with variations of the
//! protocol's EAD handling. As its types will then likely move over into the main lakers crate, it
//! is recommended to use them through the public re-export there wherever possible.
//!
//! [lakers]: https://docs.rs/lakers/
//! [lakers-ead]: https://docs.rs/lakers-ead/latest/lakers_ead/
// NOTE: if there is no python-bindings feature, which will be the case for embedded builds,
//       then the crate will be no_std
#![cfg_attr(not(feature = "python-bindings"), no_std)]

pub use cbor_decoder::*;
pub use helpers::*;
pub use lake_parser::*;

use core::num::NonZeroI16;
use defmt_or_log::trace;

pub mod crypto;
pub use crypto::prepare_suites_i;
#[cfg(not(hax))]
pub use crypto::Crypto;

mod cred;
pub use cred::*;

mod buffer;
pub use buffer::*;

#[cfg(feature = "python-bindings")]
use pyo3::prelude::*;
mod psk;
pub use psk::*;
#[cfg(not(hax))]
mod deprecated;
#[cfg(not(hax))]
pub use deprecated::*;
#[cfg(feature = "python-bindings")]
mod python_bindings;

// When changing this, beware that it is re-implemented in cbindgen.toml
pub const MAX_MESSAGE_SIZE_LEN: usize = if cfg!(feature = "max_message_size_len_1024") {
    1024
} else if cfg!(feature = "max_message_size_len_512") {
    512
} else if cfg!(feature = "max_message_size_len_448") {
    448
} else if cfg!(feature = "max_message_size_len_384") {
    384
} else if cfg!(feature = "max_message_size_len_320") {
    320
} else if cfg!(feature = "max_message_size_len_256") {
    256
} else {
    // need 128 to handle EAD fields, and 192 for the EAD_1 voucher
    128 + 64
};

pub const ID_CRED_LEN: usize = 4;
pub const SUITES_LEN: usize = 9;
pub const SUPPORTED_SUITES_LEN: usize = 1;
pub const LAKE_METHOD: u8 = 3u8; // stat-stat is the only supported method
pub const P256_ELEM_LEN: usize = 32;
pub const SHA256_DIGEST_LEN: usize = 32;
pub const AES_CCM_KEY_LEN: usize = 16;
pub const AES_CCM_IV_LEN: usize = 13;
pub const AES_CCM_TAG_LEN: usize = 8;
pub const MAC_LENGTH: usize = 8; // used for EAD Zeroconf
pub const MAC_LENGTH_2: usize = MAC_LENGTH;
pub const MAC_LENGTH_3: usize = MAC_LENGTH_2;
pub const MAC_LENGTH_SIG: usize = SHA256_DIGEST_LEN;
/// Length of the longest signature of a supported suite, see [`LAKESuite::signature_length`]
pub const MAX_SIGNATURE_LEN: usize = 64;
pub const VOUCHER_LEN: usize = MAC_LENGTH;
pub const MAX_EAD_ITEMS: usize = 4;

// maximum supported length of connection identifier for R
//
// When changing this, beware that it is re-implemented in cbindgen.toml
pub const MAX_KDF_CONTEXT_LEN: usize = if cfg!(feature = "max_kdf_content_len_1024") {
    1024
} else if cfg!(feature = "max_kdf_content_len_512") {
    512
} else if cfg!(feature = "max_kdf_content_len_448") {
    448
} else if cfg!(feature = "max_kdf_content_len_384") {
    384
} else if cfg!(feature = "max_kdf_content_len_320") {
    320
} else {
    256
};
pub const MAX_KDF_LABEL_LEN: usize = 15; // for "KEYSTREAM_2"

// When changing this, beware that it is re-implemented in cbindgen.toml
pub const MAX_BUFFER_LEN: usize = if cfg!(feature = "max_buffer_len_1024") {
    1024
} else if cfg!(feature = "max_buffer_len_512") {
    512
} else if cfg!(feature = "max_buffer_len_448") {
    448
} else if cfg!(feature = "max_buffer_len_384") {
    384
} else {
    256 + 64
};
pub const CBOR_BYTE_STRING: u8 = 0x58u8;
pub const CBOR_BYTE_STRING_2BYTE_LEN: u8 = 0x59u8;
pub const CBOR_TEXT_STRING: u8 = 0x78u8;
pub const CBOR_UINT_1BYTE: u8 = 0x18u8;
pub const CBOR_NEG_INT_1BYTE_START: u8 = 0x20u8;
pub const CBOR_NEG_INT_1BYTE_END: u8 = 0x37u8;
pub const CBOR_UINT_1BYTE_START: u8 = 0x0u8;
pub const CBOR_UINT_1BYTE_END: u8 = 0x17u8;
const CBOR_MAJOR_UNSIGNED: u8 = 0 << 5;
const CBOR_MAJOR_NEGATIVE: u8 = 1 << 5;
const CBOR_MAJOR_TAG: u8 = 6 << 5;
const CBOR_MAJOR_FLOATSIMPLE: u8 = 7 << 5;
pub const CBOR_MAJOR_TEXT_STRING: u8 = 0x60u8;
pub const CBOR_MAJOR_BYTE_STRING: u8 = 0x40u8;
pub const CBOR_MAJOR_BYTE_STRING_MAX: u8 = 0x57u8;
pub const CBOR_MAJOR_ARRAY: u8 = 0x80u8;
pub const CBOR_MAJOR_ARRAY_MAX: u8 = 0x97u8;
pub const CBOR_MAJOR_MAP: u8 = 0xA0;
pub const MAX_INFO_LEN: usize = 2 + SHA256_DIGEST_LEN + // 32-byte digest as bstr
    1 + MAX_KDF_LABEL_LEN +     // label <24 bytes as tstr
    3 + MAX_KDF_CONTEXT_LEN +   // context as bstr, up to a 3-byte header
    1; // length as u8
       // The PSK is the IKM of an HKDF-SHA-256 extract, whose output is a 256-bit PRK, so entropy beyond
       // 32 bytes cannot be carried into the key schedule and a longer PSK buys no additional security.
pub const MAX_PSK_LEN: usize = 32; // arbitrary chosen number
pub const MIN_PSK_LEN: usize = 16; // Each external PSK MUST be derived from at least 128 bits of entropy, and MUST be at least 128 bits long
pub const KCCS_LABEL: u8 = 14;
#[deprecated(note = "Typo for KCCS_LABEL")]
pub const KCSS_LABEL: u8 = KCCS_LABEL;
pub const KID_LABEL: u8 = 4;

pub const ENC_STRUCTURE_LEN: usize = 8 + 5 + SHA256_DIGEST_LEN; // 8 for ENCRYPT0
pub const ENC_STRUCTURE_PSK_LEN: usize = 1 + 1 + 8 + 1 + EXTERNAL_AAD_PSK_LEN; //
pub const EXTERNAL_AAD_PSK_LEN: usize = 1 + 1 + 2 + 32 + 2 + 38 + 2 + 38 + 1;
pub const MAX_EAD_LEN: usize = if cfg!(feature = "max_ead_len_1024") {
    1024
} else if cfg!(feature = "max_ead_len_768") {
    768
} else if cfg!(feature = "max_ead_len_512") {
    512
} else if cfg!(feature = "max_ead_len_384") {
    384
} else if cfg!(feature = "max_ead_len_256") {
    256
} else if cfg!(feature = "max_ead_len_192") {
    192
} else if cfg!(feature = "max_ead_len_128") {
    128
} else {
    64
};

/// Maximum length of a [`ConnId`] (`C_x`).
///
/// This length includes the leading CBOR encoding byte(s).
// Note that when implementing larger sizes than 24, the encoding will need to use actual CBOR
// rather than masking a known short length into a byte.
//
// When changing this, beware that it is re-implemented in cbindgen.toml
const MAX_CONNID_ENCODED_LEN: usize = if cfg!(feature = "max_connid_encoded_len_24") {
    24
} else {
    8
};

pub type BytesSuites = [u8; SUITES_LEN];
pub type BytesSupportedSuites = [u8; SUPPORTED_SUITES_LEN];
pub const LAKE_SUITES: BytesSuites = [0, 1, 2, 3, 4, 5, 6, 24, 25]; // all but private cipher suites
pub const LAKE_SUPPORTED_SUITES: BytesSupportedSuites = [0x2u8];

pub type BytesCcmKeyLen = [u8; AES_CCM_KEY_LEN];
pub type BytesCcmIvLen = [u8; AES_CCM_IV_LEN];
pub type BufferPlaintext2 = LakeMessageBuffer;
pub type BufferPlaintext3 = LakeMessageBuffer;
pub type BufferPlaintext4 = LakeMessageBuffer;
pub type BytesMac2 = [u8; MAC_LENGTH_2];
pub type BytesMac3 = [u8; MAC_LENGTH_3];
pub type BytesMacSig = [u8; MAC_LENGTH_SIG];
pub type BufferSignature = LakeBuffer<MAX_SIGNATURE_LEN>;
pub type BufferMessage1 = LakeMessageBuffer;
pub type BufferMessage3 = LakeMessageBuffer;
pub type BufferMessage4 = LakeMessageBuffer;
pub type BufferCiphertext2 = LakeMessageBuffer;
pub type BufferCiphertext3 = LakeMessageBuffer;
pub type BufferCiphertext4 = LakeMessageBuffer;
pub type BytesHashLen = [u8; SHA256_DIGEST_LEN];
pub type BytesP256ElemLen = [u8; P256_ELEM_LEN];
pub type BufferMessage2 = LakeMessageBuffer;
/// Generic buffer type (soft-deprecated).
///
/// The use of this type is discouraged, because it contributes to this library's excessive stack
/// usage, but will need some work to get rid of, for it is used in two places:
///
/// * In functions that compute transcript hashes (eg. [`compute_th_3`]): There, it builds data up
///   to be fed into the cryptography module's SHA256 computation. That computation is streamable
///   in the underlying APIs (i.e. there is no need to build a buffer, they could be fed
///   incrementally), but the cryptography abstraction doesn't expose that.
/// * <del>As the return value of `lake_kdf_expand`. There, the data is taken up into some other buffer
///   or type by the caller, so the caller could provide the place to expand into as a `&mut [u8]`,
///   but likewise, our crypto API doesn't work that way.</del>
pub type BytesMaxBuffer = [u8; MAX_BUFFER_LEN];
pub type BufferContext = LakeBuffer<MAX_KDF_CONTEXT_LEN>;
/// Buffer returned by [`encode_info`]
pub type BufferInfo = LakeBuffer<MAX_INFO_LEN>;
/// A buffer holding a serialized COSE_Encrypt0 structure.
///
/// This is an array and not an [`LakeBuffer`] because it always has a fixed length.
pub type BytesEncStructureLen = [u8; ENC_STRUCTURE_LEN];

pub type BytesMac = [u8; MAC_LENGTH];
pub type BytesVoucher = [u8; VOUCHER_LEN];
pub type EADBuffer = LakeBuffer<MAX_EAD_LEN>;

/// Value of C_R or C_I, as chosen by ourself or the peer.
///
/// Semantically, this is a byte string of some length.
///
/// Its legal values are constrained to only contain a single CBOR item that is either a byte
/// string or a number in -24..=23, all in preferred encoding.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct ConnId([u8; MAX_CONNID_ENCODED_LEN]);
// Secret key material and must not be printable or comparable

/// Classifier for the content of [`ConnId`]; used internally in its implementation.
enum ConnIdType {
    /// The ID contains a single positive or negative number, expressed in its first byte.
    SingleByte,
    /// The ID contains a byte string, and the first byte of the ID indicates its length.
    ///
    /// It is expected that if longer connection IDs than 1+0+n are ever supported, this will be
    /// renamed to ByteString10n, and longer variants get their own class.
    ByteString(u8),
}

impl ConnIdType {
    const _IMPL_CONSTRAINTS: () = assert!(
        MAX_CONNID_ENCODED_LEN <= 1 + 23,
        "Longer connection IDs require more elaborate decoding here"
    );

    /// Returns a classifier based on an initial byte.
    ///
    /// Its signature will need to change if ever connection IDs longer than 1+0+n are supported.
    const fn classify(byte: u8) -> Option<Self> {
        if byte >> 5 <= 1 && byte & 0x1f < 24 {
            return Some(ConnIdType::SingleByte);
        } else if byte >> 5 == 2 && byte & 0x1f < 24 {
            return Some(ConnIdType::ByteString(byte & 0x1f));
        }
        None
    }

    /// Returns the number of bytes in the [`ConnId`]'s buffer.
    fn length(&self) -> usize {
        match self {
            ConnIdType::SingleByte => 1,
            ConnIdType::ByteString(n) => 1 + *n as usize,
        }
    }
}

impl ConnId {
    /// Construct a ConnId from the result of [`cbor_decoder::int_raw`], which is a
    /// byte that represents a single positive or negative CBOR integer encoded in the 5 bits minor
    /// type.
    ///
    /// Evolving from u8-only values, this could later interact with the decoder directly.
    #[deprecated(
        note = "This API is only capable of generating a limited sub-set of the supported identifiers."
    )]
    pub const fn from_int_raw(raw: u8) -> Self {
        debug_assert!(raw >> 5 <= 1, "Major type is not an integer");
        debug_assert!(raw & 0x1f < 24, "Value is not immediate");
        // We might allow '' (the empty bytes tring, byte 40) as well, but the again, this API is
        // already deprecated.
        let mut s = [0; MAX_CONNID_ENCODED_LEN];
        s[0] = raw;
        Self(s)
    }

    /// The connection ID classification of this connection ID
    ///
    /// Due to the invariants of this type, this classification infallible.
    fn classify(&self) -> ConnIdType {
        let Some(t) = ConnIdType::classify(self.0[0]) else {
            unreachable!("Type invariant requires valid classification")
        };
        t
    }

    /// Read a connection identifier from a given decoder.
    ///
    /// It is an error for the decoder to read anything but a small integer or a byte string, to
    /// exceed the maximum allowed ConnId length, or to contain a byte string that should have been
    /// encoded as a small integer.
    pub fn from_decoder(decoder: &mut CBORDecoder<'_>) -> Result<Self, CBORError> {
        let mut s = [0; MAX_CONNID_ENCODED_LEN];
        let len = ConnIdType::classify(decoder.current()?)
            .ok_or(CBORError::DecodingError)?
            .length();
        if len > MAX_CONNID_ENCODED_LEN {
            return Err(CBORError::DecodingError);
        }
        s[..len].copy_from_slice(decoder.read_slice(len)?);
        Ok(Self(s))
    }

    /// The bytes that form the identifier (an arbitrary byte string)
    pub fn as_slice(&self) -> &[u8] {
        match self.classify() {
            ConnIdType::SingleByte => &self.0[..1],
            ConnIdType::ByteString(n) => &self.0[1..1 + usize::from(n)],
        }
    }

    /// The CBOR encoding of the identifier.
    ///
    /// For the 48 compact connection identifiers -24..=23, this is identical to the slice
    /// representation:
    ///
    /// ```
    /// # use lakers_shared::ConnId;
    /// let c_i = ConnId::from_slice(&[0x04]).unwrap();
    /// assert_eq!(c_i.as_cbor(), &[0x04]);
    /// ```
    ///
    /// For other IDs, this contains an extra byte header:
    ///
    /// ```
    /// # use lakers_shared::ConnId;
    /// let c_i = ConnId::from_slice(&[0xff]).unwrap();
    /// assert_eq!(c_i.as_cbor(), &[0x41, 0xff]);
    /// ```
    pub fn as_cbor(&self) -> &[u8] {
        &self.0[..self.classify().length()]
    }

    /// Try to construct a [`ConnId`] from a slice that represents its string value.
    ///
    /// This is the inverse of [Self::as_slice], and returns None if the identifier is too long
    /// (or, if only the compact 48 values are supported, outside of that range).
    ///
    /// ```
    /// # use lakers_shared::ConnId;
    /// let c_i = &[0x04];
    /// let c_i = ConnId::from_slice(c_i).unwrap();
    /// assert!(c_i.as_slice() == &[0x04]);
    ///
    /// let c_i = ConnId::from_slice(&[0x12, 0x34]).unwrap();
    /// assert!(c_i.as_slice() == &[0x12, 0x34]);
    /// ```
    pub const fn from_slice(input: &[u8]) -> Option<Self> {
        if input.len() > MAX_CONNID_ENCODED_LEN - 1 {
            None
        } else {
            let mut s = [0; MAX_CONNID_ENCODED_LEN];
            if input.len() == 1
                && matches!(ConnIdType::classify(input[0]), Some(ConnIdType::SingleByte))
            {
                s[0] = input[0];
            } else {
                // This could be split_at_mut (eg. `let (first, tail) = s.split_at_mut(1);` if not
                // for hax
                s[0] = input.len() as u8 | 0x40;
                // This could be a [input.len..].copy_from_slice() if not for const, and a
                // split_at_mut if not for hax.
                let mut i = 0;
                while i < input.len() {
                    s[1 + i] = input[i];
                    i = i + 1;
                }
            }
            Some(Self(s))
        }
    }
}

#[derive(PartialEq, Debug, Copy, Clone)]
#[repr(C)]
#[non_exhaustive]
pub enum LAKEMethod {
    SigSig = 0,
    StatStat = 3,
    PSK = 4,
}

impl TryFrom<u8> for LAKEMethod {
    type Error = LAKEError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(LAKEMethod::SigSig),
            3 => Ok(LAKEMethod::StatStat),
            4 => Ok(LAKEMethod::PSK),
            _ => Err(LAKEError::UnsupportedMethod),
        }
    }
}

impl From<LAKEMethod> for u8 {
    fn from(method: LAKEMethod) -> u8 {
        method as u8
    }
}

#[derive(PartialEq, Debug, Clone, Copy)]
pub enum LAKESuite {
    CipherSuite2 = 2,
    // add others, such as:
    // CiherSuite3 = 3,
}

impl LAKESuite {
    /// Length of the signatures of the suite's EDHOC signature algorithm
    pub const fn signature_length(self) -> usize {
        match self {
            LAKESuite::CipherSuite2 => 64,
        }
    }
}

impl From<LAKESuite> for u8 {
    fn from(suite: LAKESuite) -> u8 {
        suite as u8
    }
}

#[derive(PartialEq, Debug)]
#[non_exhaustive]
pub enum LAKEError {
    /// In an exchange, a credential was set as "expected", but the credential configured by the
    /// peer did not match what was presented. This is more an application internal than a LAKE
    /// error: When the application sets the expected credential, that process should be informed
    /// by the known details.
    UnexpectedCredential,
    /// A credential was well formed, but of a type that may not be used the way it was presented:
    /// in particular a credential carrying a symmetric key (a PSK), sent by value rather than
    /// identified by reference.
    ///
    /// Unlike [`LAKEError::UnexpectedCredential`] this does not depend on what the application
    /// was expecting. Such a credential is refused unconditionally, because honouring it would
    /// mean deriving key material from the peer's own message.
    WrongCredentialType,
    MissingIdentity,
    IdentityAlreadySet,
    MacVerificationFailed,
    UnsupportedMethod,
    UnsupportedCipherSuite,
    ParsingError,
    EncodingError,
    CredentialTooLongError,
    EadLabelTooLongError,
    EadTooLongError,
    /// An EAD was received that was either not known (and critical), or not understood, or
    /// otherwise erroneous.
    EADUnprocessable,
    /// The credential or EADs could be processed (possibly by a third party), but the decision
    /// based on that was to not to continue the LAKE session.
    ///
    /// See also
    /// <https://datatracker.ietf.org/doc/html/draft-ietf-lake-authz#name-edhoc-error-access-denied>
    AccessDenied,
    SigningFailed,
    SignatureVerificationFailed,
}

impl LAKEError {
    /// The ERR_CODE corresponding to the error
    ///
    /// Errors that refer to internal limitations (such as EadTooLongError) are treated the same
    /// way as parsing errors, and return an unspecified error: Those are equivalent to limitations
    /// of the parser, and a constrained system can not be expected to differentiate between "the
    /// standard allows this but my number space is too small" and "this violates the standard".
    ///
    /// If a LAKEError is returned through LAKE, it will use this in its LAKE error message.
    ///
    /// Note that this on its own is insufficient to create an error message: Additional ERR_INFO
    /// is needed, which may or may not be available with the LAKEError alone.
    ///
    /// TODO: Evolve the LAKEError type such that all information needed is available.
    pub fn err_code(&self) -> ErrCode {
        use LAKEError::*;
        match self {
            UnexpectedCredential => ErrCode::UNSPECIFIED,
            WrongCredentialType => ErrCode::UNSPECIFIED,
            MissingIdentity => ErrCode::UNSPECIFIED,
            IdentityAlreadySet => ErrCode::UNSPECIFIED,
            MacVerificationFailed => ErrCode::UNSPECIFIED,
            UnsupportedMethod => ErrCode::UNSPECIFIED,
            UnsupportedCipherSuite => ErrCode::WRONG_SELECTED_CIPHER_SUITE,
            ParsingError => ErrCode::UNSPECIFIED,
            EncodingError => ErrCode::UNSPECIFIED,
            CredentialTooLongError => ErrCode::UNSPECIFIED,
            EadLabelTooLongError => ErrCode::UNSPECIFIED,
            EadTooLongError => ErrCode::UNSPECIFIED,
            EADUnprocessable => ErrCode::UNSPECIFIED,
            AccessDenied => ErrCode::ACCESS_DENIED,
            SigningFailed => ErrCode::UNSPECIFIED,
            SignatureVerificationFailed => ErrCode::UNSPECIFIED,
        }
    }
}

/// Representation of a LAKE ERR_CODE
#[repr(C)]
pub struct ErrCode(pub NonZeroI16);

impl ErrCode {
    pub const UNSPECIFIED: Self = ErrCode(NonZeroI16::new(1).unwrap());
    pub const WRONG_SELECTED_CIPHER_SUITE: Self = ErrCode(NonZeroI16::new(2).unwrap());
    pub const UNKNOWN_CREDENTIAL: Self = ErrCode(NonZeroI16::new(3).unwrap());
    // Code requested in https://datatracker.ietf.org/doc/html/draft-ietf-lake-authz
    pub const ACCESS_DENIED: Self = ErrCode(NonZeroI16::new(3333).unwrap());
}

#[derive(Debug)]
#[repr(C)]
pub struct InitiatorStart {
    pub suites_i: LakeBuffer<MAX_SUITES_LEN>,
    pub method: LAKEMethod,
    pub x: BytesP256ElemLen,   // ephemeral private key of myself
    pub g_x: BytesP256ElemLen, // ephemeral public key of myself
}

#[derive(Debug)]
pub struct ResponderStart {
    pub y: BytesP256ElemLen,   // ephemeral private key of myself
    pub g_y: BytesP256ElemLen, // ephemeral public key of myself
}

#[derive(Debug)]
pub struct ProcessingM1 {
    pub method: LAKEMethod,
    pub y: BytesP256ElemLen,
    pub g_y: BytesP256ElemLen,
    pub c_i: ConnId,
    pub g_x: BytesP256ElemLen, // ephemeral public key of the initiator
    pub h_message_1: BytesHashLen,
}

#[derive(Clone, Debug)]
#[repr(C)]
pub struct WaitM2 {
    pub method: LAKEMethod,
    pub x: BytesP256ElemLen, // ephemeral private key of the initiator
    pub h_message_1: BytesHashLen,
}
#[derive(Debug)]
pub enum WaitM3MethodSpecifics {
    StatStat {},
    SigSig {},
    Psk { cred_r: Credential },
}
#[derive(Debug)]
pub struct WaitM3 {
    pub method_specifics: WaitM3MethodSpecifics,
    pub y: BytesP256ElemLen, // ephemeral private key of the responder
    pub prk_3e2m: BytesHashLen,
    pub th_3: BytesHashLen,
}

/// Method-specific details required to prepare LAKE message_2.
pub enum PrepareMessage2Details<'a, K> {
    StatStat {
        r: &'a BytesP256ElemLen,
        cred_transfer: CredentialTransfer,
    },
    SigSig {
        r: &'a K,
        cred_transfer: CredentialTransfer,
    },
    Psk,
}

impl<K> Clone for PrepareMessage2Details<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for PrepareMessage2Details<'_, K> {}

#[cfg(not(hax))]
impl<K> core::fmt::Debug for PrepareMessage2Details<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StatStat { cred_transfer, .. } => f
                .debug_struct("StatStat")
                .field("cred_transfer", cred_transfer)
                .finish_non_exhaustive(),
            Self::SigSig { cred_transfer, .. } => f
                .debug_struct("SigSig")
                .field("cred_transfer", cred_transfer)
                .finish_non_exhaustive(),
            Self::Psk => f.write_str("Psk"),
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub enum ProcessingM2MethodSpecifics {
    StatStat {
        mac_2: BytesMac2,
        id_cred_r: IdCred,
    },
    SigSig {
        signature_2: BufferSignature,
        id_cred_r: IdCred,
    },
    Psk {},
}
#[derive(Debug)]
#[repr(C)]
pub struct ProcessingM2 {
    pub method_specifics: ProcessingM2MethodSpecifics,
    pub prk_2e: BytesHashLen,
    pub th_2: BytesHashLen,
    pub x: BytesP256ElemLen,
    pub g_y: BytesP256ElemLen,
    pub plaintext_2: BufferPlaintext2,
    pub c_r: ConnId,
    pub ead_2: EadItems,
}

#[derive(Debug)]
pub enum ParsedMessage2Details {
    StatStat { id_cred_r: IdCred },
    SigSig { id_cred_r: IdCred },
    Psk {},
}

#[derive(Debug)]
#[repr(C)]
pub enum ProcessedM2MethodSpecifics {
    StatStat {},
    SigSig {},
    Psk { cred_r: Credential },
}

#[derive(Debug)]
#[repr(C)]
pub struct ProcessedM2 {
    pub method_specifics: ProcessedM2MethodSpecifics,
    pub prk_3e2m: BytesHashLen,
    pub prk_4e3m: BytesHashLen,
    pub th_3: BytesHashLen,
}
#[derive(Debug)]
pub enum ProcessingM3MethodSpecifics {
    StatStat {
        mac_3: BytesMac3,
        id_cred_i: IdCred,
    },
    SigSig {
        signature_3: BufferSignature,
        id_cred_i: IdCred,
    },
    Psk {
        id_cred_psk: IdCred,
        cred_r: Credential,
    },
}
#[derive(Debug)]
pub struct ProcessingM3 {
    pub method_specifics: ProcessingM3MethodSpecifics,
    pub y: BytesP256ElemLen, // ephemeral private key of the responder
    pub prk_3e2m: BytesHashLen,
    pub th_3: BytesHashLen,
    pub plaintext_3: BufferPlaintext3,
    pub ead_3: EadItems,
}

#[derive(Debug)]
pub struct ProcessedM3 {
    pub prk_4e3m: BytesHashLen,
    pub th_4: BytesHashLen,
    pub prk_out: BytesHashLen,
    pub prk_exporter: BytesHashLen,
}

#[derive(Debug)]
#[repr(C)]
pub struct WaitM4 {
    pub prk_4e3m: BytesHashLen,
    pub th_4: BytesHashLen,
    pub prk_out: BytesHashLen,
    pub prk_exporter: BytesHashLen,
}

#[derive(Debug)]
#[repr(C)]
pub struct Completed {
    pub prk_out: BytesHashLen,
    pub prk_exporter: BytesHashLen,
}

/// An enum describing options how to send credentials.
#[cfg_attr(feature = "python-bindings", pyclass(eq, eq_int, from_py_object))]
#[derive(Copy, Clone, Debug, PartialEq)]
#[repr(C)]
pub enum CredentialTransfer {
    /// This sends a short reference (key ID) of the credential.
    ///
    /// In order to complete the protocol, the peer needs to either know the full credential, or
    /// load it from an external source, or extract it from (possibly protected) EAD data such as
    /// a CWT.
    ByReference,
    /// This sends a credential by value.
    ///
    /// The peer can complete the protocol without additional information, although in most cases
    /// the peer will still need to inspect the value.
    ByValue,
}

#[deprecated]
pub type MessageBufferError = buffer::LakeBufferError;

/// An [`LakeBuffer`] used for messages.
pub type LakeMessageBuffer = LakeBuffer<MAX_MESSAGE_SIZE_LEN>;

/// An owned EAD item.
#[cfg_attr(feature = "python-bindings", pyclass(from_py_object))]
#[derive(Clone, Debug)]
pub struct EADItem {
    /// EAD label of the item
    label: u16,
    is_critical: bool,
    /// Beware that the buffer contains a *CBOR encoded* byte string.
    ///
    /// It is a type invariant that any data in here is either empty or contains exactly one CBOR
    /// item.
    value: EADBuffer,
}

impl EADItem {
    pub fn new() -> Self {
        EADItem {
            label: 0,
            is_critical: false,
            value: EADBuffer::new(),
        }
    }

    pub fn new_full(
        label: u16,
        is_critical: bool,
        value_bytes: Option<&[u8]>,
    ) -> Result<Self, LakeBufferError> {
        let mut value = LakeBuffer::new();
        if let Some(value_bytes) = value_bytes {
            let mut head = CBOR_MAJOR_BYTE_STRING;
            if value_bytes.len() <= 23 {
                head |= value_bytes.len() as u8;
                value.push(head).unwrap();
            } else if value_bytes.len() <= u8::MAX.into() {
                head |= 24;
                value.push(head).unwrap();
                value.push(value_bytes.len() as u8).unwrap();
            } else if value_bytes.len() <= u16::MAX.into() {
                head |= 25;
                value.push(head).unwrap();
                value
                    .extend_from_slice(&(value_bytes.len() as u16).to_be_bytes())
                    .unwrap();
            } else {
                // EAD items do not grow beyond 64k
                return Err(LakeBufferError::SliceTooLong);
            }
            value.extend_from_slice(value_bytes)?;
        };

        Ok(EADItem {
            label,
            is_critical,
            value,
        })
    }

    /// The content of the CBOR byte string that is the EAD item's value, if any.
    #[track_caller]
    pub fn value_bytes(&self) -> Option<&[u8]> {
        let slice = self.value.as_slice();
        if slice.is_empty() {
            // This is a weird ambiguity case in the current storage format of EADItem, allowing
            // "no data" to be either None or Some([])
            return None;
        }
        let mut decoder = CBORDecoder::new(slice);
        let bytes = decoder
            .bytes()
            .expect("The value being CBOR bytes is an implicit invariant of the type");
        debug_assert!(decoder.finished());
        Some(bytes)
    }

    /// The encoded CBOR byte string that represents the value (or empty)
    ///
    /// This API may easily go away after a transition period if `EADItem` stops storing the
    /// encoded value.
    #[track_caller]
    fn value_encoded(&self) -> &[u8] {
        // Compute the value just to check the type invariant
        #[cfg(debug_assertions)]
        self.value_bytes();
        self.value.as_slice()
    }

    pub fn encode(&self) -> Result<EADBuffer, LAKEError> {
        let mut output = LakeBuffer::new();

        let argument_value = if self.is_critical {
            // We can express "critical padding" in the type, but that'll be just normal padding.
            self.label.saturating_sub(1)
        } else {
            self.label
        };
        let head = if self.is_critical {
            CBOR_MAJOR_NEGATIVE
        } else {
            CBOR_MAJOR_UNSIGNED
        };
        if argument_value <= 23 {
            output
                .push(head | argument_value as u8)
                .map_err(|_| LAKEError::EadTooLongError)?;
        } else if argument_value <= u8::MAX as _ {
            output
                .push(head | 24)
                .map_err(|_| LAKEError::EadTooLongError)?;
            output
                .push(argument_value as u8)
                .map_err(|_| LAKEError::EadTooLongError)?;
        } else {
            output
                .push(head | 25)
                .map_err(|_| LAKEError::EadTooLongError)?;
            output
                .extend_from_slice(&argument_value.to_be_bytes())
                .map_err(|_| LAKEError::EadTooLongError)?;
        }

        // encode value (may be empty slice)
        let ead_1_value = &self.value_encoded();
        output
            .extend_from_slice(ead_1_value)
            .map_err(|_| LAKEError::EadTooLongError)?;

        Ok(output)
    }
}

#[cfg_attr(feature = "python-bindings", pymethods)]
impl EADItem {
    pub fn label(&self) -> u16 {
        self.label
    }

    pub fn is_critical(&self) -> bool {
        self.is_critical
    }

    #[cfg(feature = "python-bindings")]
    #[new]
    #[pyo3(signature = (label, is_critical, value=None))]
    fn new_py(label: u16, is_critical: bool, value: Option<Vec<u8>>) -> Self {
        Self::new_full(
            label,
            is_critical,
            value.as_ref().map(|value| value.as_slice()),
        )
        .expect("EAD item too long to store")
    }

    #[cfg(feature = "python-bindings")]
    #[pyo3(name = "value")]
    fn value_py<'a>(&self, py: Python<'a>) -> Option<Bound<'a, pyo3::types::PyBytes>> {
        self.value_bytes()
            .as_ref()
            .map(|v| pyo3::types::PyBytes::new(py, v))
    }

    #[cfg(feature = "python-bindings")]
    pub fn __repr__(&self) -> String {
        let crit = if self.is_critical {
            "critical"
        } else {
            "not critical"
        };
        if let Some(value) = self.value_bytes().as_ref() {
            if value.len() > 5 {
                format!(
                    "<EADItem label={}, {}, value {:?}… ({} byte)>",
                    self.label,
                    crit,
                    &value[..5],
                    value.len()
                )
            } else {
                format!(
                    "<EADItem label={}, {}, value {:?}>",
                    self.label, crit, value
                )
            }
        } else {
            format!("<EADItem label={}, {}, no value>", self.label, crit)
        }
    }
}

/// An owned list of External Authorization Data.
///
/// Internally, this is stored as an array of options. This eases the typical operations of one
/// application "taking" out an option until all critical options are gone. This makes pushing an
/// O(n) operation, but that doesn't matter a lot when N is typically 4.
#[derive(Clone, Debug)]
pub struct EadItems {
    items: [Option<EADItem>; MAX_EAD_ITEMS],
}

impl<'a> IntoIterator for &'a EadItems {
    type Item = &'a EADItem;

    type IntoIter = core::iter::FilterMap<
        core::slice::Iter<'a, Option<EADItem>>,
        fn(&Option<EADItem>) -> Option<&EADItem>,
    >;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter().filter_map(Option::as_ref)
    }
}

impl EadItems {
    pub fn new() -> Self {
        Self {
            items: core::array::from_fn(|_| None),
        }
    }

    pub fn try_push(&mut self, item: EADItem) -> Result<(), EADItem> {
        // Not using iter_mut because hax wouldn't like that.
        for i in 0..MAX_EAD_ITEMS {
            if self.items[i].is_none() {
                self.items[i] = Some(item);
                return Ok(());
            }
        }
        Err(item)
    }

    pub fn iter(&self) -> <&Self as IntoIterator>::IntoIter {
        self.into_iter()
    }

    /// Checks whether there are critical items remaining; if so, it returns the corresponding
    /// error.
    ///
    /// Call this whenever processing EAD items after all processable items have been removed.
    pub fn processed_critical_items(&self) -> Result<(), LAKEError> {
        if self.iter().any(|i| i.is_critical) {
            return Err(LAKEError::EADUnprocessable);
        }
        Ok(())
    }

    pub fn pop_by_label(&mut self, label: u16) -> Option<EADItem> {
        // Not using iter_mut because hax wouldn't like that.
        for i in 0..MAX_EAD_ITEMS {
            if self.items[i].as_ref().is_some_and(|i| i.label == label) {
                return self.items[i].take();
            }
        }
        None
    }

    // This is frequently tested for, but maybe shouldn't wind up in the final API, because outside
    // of tests that's not a meanginful question.
    pub fn len(&self) -> usize {
        self.items.iter().filter(|x| x.is_some()).count()
    }

    // This is frequently tested for, but maybe shouldn't wind up in the final API, because outside
    // of tests that's not a meanginful question.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Encodes all items of self into a buffer.
    ///
    /// If this errs, some EADs may already have been encoded.
    pub fn encode<const N: usize>(&self, output: &mut LakeBuffer<N>) -> Result<(), LAKEError> {
        for ead_item in self {
            let encoded = ead_item.encode()?;
            output
                .extend_from_slice(encoded.as_slice())
                .map_err(|_| LAKEError::EadTooLongError)?;
        }
        Ok(())
    }
}

mod helpers {
    use super::*;

    #[track_caller]
    pub fn encode_info(label: u8, context: &[u8], length: usize) -> BufferInfo {
        let mut info = BufferInfo::new();

        // This should help the compiler see that this won't panic.
        assert!(
            context.len() <= MAX_KDF_CONTEXT_LEN,
            "Context found to be {} (expected only up to {})",
            context.len(),
            SHA256_DIGEST_LEN
        );

        // construct info with inline cbor encoding
        info.push(label).unwrap();
        if context.len() < 24 {
            info.push(context.len() as u8 | CBOR_MAJOR_BYTE_STRING)
                .unwrap();
        } else if context.len() <= u8::MAX as usize {
            info.push(CBOR_BYTE_STRING).unwrap();
            info.push(context.len() as u8).unwrap();
        } else {
            info.push(CBOR_BYTE_STRING_2BYTE_LEN).unwrap();
            info.extend_from_slice(&(context.len() as u16).to_be_bytes())
                .unwrap();
        };
        info.extend_from_slice(context).unwrap();

        if length < 24 {
            info.push(length as u8).unwrap();
        } else {
            info.push(CBOR_UINT_1BYTE).unwrap();
            info.push(length as u8).unwrap();
        };

        info
    }
}

// TODO: move to own file (or even to the main crate, once EAD is extracted as an external dependency)
mod lake_parser {
    use super::*;

    pub fn parse_eads(buffer: &[u8]) -> Result<EadItems, LAKEError> {
        let mut count = 0;
        let mut cursor = 0;
        let mut eads = EadItems::new();

        for _ in 0..MAX_EAD_ITEMS {
            if !buffer[cursor..].is_empty() {
                let (item, consumed) = parse_single_ead(&buffer[cursor..])?;
                eads.items[count] = Some(item);
                count += 1;
                cursor += consumed;
            }
        }

        Ok(eads)
    }

    fn parse_single_ead(input: &[u8]) -> Result<(EADItem, usize), LAKEError> {
        let mut decoder = CBORDecoder::new(input);
        let label = decoder.i32_limited().map_err(|_| LAKEError::ParsingError)?;

        let is_critical = label < 0;
        let label = label.unsigned_abs();

        let position_after_label = decoder.position();
        let (ead_value, position) = if let Ok(_slice) = decoder.bytes() {
            // It's not just from `slice`, because EADItem::value is an *encoded* value. (FIXME: It
            // shouldn't be).
            (
                LakeBuffer::new_from_slice(&input[position_after_label..decoder.position()])
                    .map_err(|_| LAKEError::ParsingError)?,
                decoder.position(),
            )
        } else {
            // If it's not just at the end but a different type, that's an error, but that error is
            // not for us to raise: Instead, the next item being parsed will trip over its label
            // not being an integer.
            (LakeBuffer::new(), position_after_label)
        };

        let item = EADItem {
            label: label
                .try_into()
                // That's really only for 0xffff; we could accommodate that if we handled padding
                // differently and stored the (positive label-1) value
                .map_err(|_| LAKEError::ParsingError)?,
            is_critical,
            value: ead_value,
        };

        Ok((item, position))
    }

    pub fn parse_suites_i(
        mut decoder: CBORDecoder,
    ) -> Result<(LakeBuffer<MAX_SUITES_LEN>, CBORDecoder), LAKEError> {
        trace!("Enter parse_suites_i");
        let mut suites_i: LakeBuffer<MAX_SUITES_LEN> = Default::default();
        if let Ok(curr) = decoder.current() {
            if CBOR_UINT_1BYTE_START == CBORDecoder::type_of(curr) {
                let Ok(_) = suites_i.push(decoder.u8()?) else {
                    return Err(LAKEError::ParsingError);
                };
                Ok((suites_i, decoder))
            } else if CBOR_MAJOR_ARRAY == CBORDecoder::type_of(curr)
                && CBORDecoder::info_of(curr) >= 2
            {
                // NOTE: arrays must be at least 2 items long, otherwise the compact encoding (int) must be used
                let received_suites_i_len = decoder.array()?;
                let write_range = suites_i
                    .extend_reserve(received_suites_i_len)
                    .or(Err(LAKEError::ParsingError))?;
                #[allow(deprecated, reason = "hax complains about mutable references in loops")]
                for i in write_range {
                    suites_i.content[i] = decoder.u8()?;
                }
                Ok((suites_i, decoder))
            } else {
                Err(LAKEError::ParsingError)
            }
        } else {
            Err(LAKEError::ParsingError)
        }
    }

    pub fn parse_message_1(
        rcvd_message_1: &BufferMessage1,
    ) -> Result<
        (
            u8,
            LakeBuffer<MAX_SUITES_LEN>,
            BytesP256ElemLen,
            ConnId,
            EadItems,
        ),
        LAKEError,
    > {
        trace!("Enter parse_message_1");
        let mut decoder = CBORDecoder::new(rcvd_message_1.as_slice());
        let method = decoder.u8()?;

        if let Ok((suites_i, mut decoder)) = parse_suites_i(decoder) {
            let mut g_x: BytesP256ElemLen = [0x00; P256_ELEM_LEN];
            g_x.copy_from_slice(decoder.bytes_sized(P256_ELEM_LEN)?);

            // consume c_i encoded as single-byte int (we still do not support bstr encoding)
            let c_i = ConnId::from_decoder(&mut decoder)?;

            // if there is still more to parse, the rest will be the EADs
            if rcvd_message_1.len() > decoder.position() {
                let ead_res = parse_eads(decoder.remaining_buffer()?);
                if let Ok(ead_buffer) = ead_res {
                    Ok((method, suites_i, g_x, c_i, ead_buffer))
                } else {
                    Err(ead_res.unwrap_err())
                }
            } else if decoder.finished() {
                Ok((method, suites_i, g_x, c_i, EadItems::new()))
            } else {
                Err(LAKEError::ParsingError)
            }
        } else {
            Err(LAKEError::ParsingError)
        }
    }

    pub fn parse_message_2(
        rcvd_message_2: &BufferMessage2,
    ) -> Result<(BytesP256ElemLen, BufferCiphertext2), LAKEError> {
        trace!("Enter parse_message_2");
        // FIXME decode negative integers as well
        let mut ciphertext_2: BufferCiphertext2 = BufferCiphertext2::new();

        let mut decoder = CBORDecoder::new(rcvd_message_2.as_slice());

        // message_2 consists of 1 bstr element; this element in turn contains the concatenation of g_y and ciphertext_2
        let decoded = decoder.bytes()?;
        if decoder.finished() {
            if let Some(key) = decoded.get(0..P256_ELEM_LEN) {
                let mut g_y: BytesP256ElemLen = [0x00; P256_ELEM_LEN];
                g_y.copy_from_slice(key);
                if let Some(c2) = decoded.get(P256_ELEM_LEN..) {
                    if ciphertext_2.fill_with_slice(c2).is_ok() {
                        Ok((g_y, ciphertext_2))
                    } else {
                        Err(LAKEError::ParsingError)
                    }
                } else {
                    Err(LAKEError::ParsingError)
                }
            } else {
                Err(LAKEError::ParsingError)
            }
        } else {
            Err(LAKEError::ParsingError)
        }
    }

    /// Decode a message consisting of a single CBOR byte string (message_3, message_4, or the PSK
    /// inner CIPHERTEXT_3B). Returns `ParsingError` unless `msg` is exactly one definite-length bstr.
    pub fn parse_bstr_message(msg: &LakeMessageBuffer) -> Result<&[u8], LAKEError> {
        let mut decoder = CBORDecoder::new(msg.as_slice());
        let ciphertext = decoder.bytes()?;
        decoder.ensure_finished()?;
        Ok(ciphertext)
    }

    pub fn parse_message_3(
        rcvd_message_3: &BufferMessage3,
    ) -> Result<BufferCiphertext3, LAKEError> {
        trace!("Enter parse_message_3");
        let ciphertext_3a = parse_bstr_message(rcvd_message_3)?;
        BufferCiphertext3::new_from_slice(ciphertext_3a).map_err(|_| LAKEError::ParsingError)
    }

    pub fn decode_plaintext_2(
        plaintext_2: &BufferCiphertext2,
    ) -> Result<(ConnId, IdCred, BytesMac2, EadItems), LAKEError> {
        let (c_r, id_cred_r, mac_2, ead_2) = decode_plaintext_2_sized(plaintext_2, MAC_LENGTH_2)?;
        let mac_2 = mac_2.try_into().map_err(|_| LAKEError::ParsingError)?;
        Ok((c_r, id_cred_r, mac_2, ead_2))
    }

    pub fn decode_plaintext_2_sig(
        plaintext_2: &BufferCiphertext2,
        suite: LAKESuite,
    ) -> Result<(ConnId, IdCred, BufferSignature, EadItems), LAKEError> {
        let (c_r, id_cred_r, signature_2, ead_2) =
            decode_plaintext_2_sized(plaintext_2, suite.signature_length())?;
        let signature_2 =
            BufferSignature::new_from_slice(signature_2).map_err(|_| LAKEError::ParsingError)?;
        Ok((c_r, id_cred_r, signature_2, ead_2))
    }

    fn decode_plaintext_2_sized(
        plaintext_2: &BufferCiphertext2,
        sig_or_mac_len: usize,
    ) -> Result<(ConnId, IdCred, &[u8], EadItems), LAKEError> {
        trace!("Enter decode_plaintext_2");
        let mut decoder = CBORDecoder::new(plaintext_2.as_slice());

        let c_r = ConnId::from_decoder(&mut decoder)?;

        // the id_cred may have been encoded as a single int, a byte string, or a map
        let id_cred_r = IdCred::from_encoded_value(decoder.any_as_encoded()?)?;

        let sig_or_mac_2 = decoder.bytes_sized(sig_or_mac_len)?;

        // if there is still more to parse, the rest will be the EADs
        if plaintext_2.len() > decoder.position() {
            let ead_res = parse_eads(decoder.remaining_buffer()?);
            if let Ok(ead2_buffer) = ead_res {
                Ok((c_r, id_cred_r, sig_or_mac_2, ead2_buffer))
            } else {
                Err(ead_res.unwrap_err())
            }
        } else if decoder.finished() {
            Ok((c_r, id_cred_r, sig_or_mac_2, EadItems::new()))
        } else {
            Err(LAKEError::ParsingError)
        }
    }

    pub fn decode_plaintext_2_psk(
        plaintext_2: &BufferCiphertext2,
    ) -> Result<(ConnId, EadItems), LAKEError> {
        trace!("Enter decode_plaintext_2");
        let mut decoder = CBORDecoder::new(plaintext_2.as_slice());

        let c_r = ConnId::from_decoder(&mut decoder)?;

        // if there is still more to parse, the rest will be the EADs
        if plaintext_2.len() > decoder.position() {
            let ead_res = parse_eads(decoder.remaining_buffer()?);
            if let Ok(ead2_buffer) = ead_res {
                Ok((c_r, ead2_buffer))
            } else {
                Err(ead_res.unwrap_err())
            }
        } else if decoder.finished() {
            Ok((c_r, EadItems::new()))
        } else {
            Err(LAKEError::ParsingError)
        }
    }

    pub fn decode_plaintext_3(
        plaintext_3: &BufferPlaintext3,
    ) -> Result<(IdCred, BytesMac3, EadItems), LAKEError> {
        let (id_cred_i, mac_3, ead_3) = decode_plaintext_3_sized(plaintext_3, MAC_LENGTH_3)?;
        let mac_3 = mac_3.try_into().map_err(|_| LAKEError::ParsingError)?;
        Ok((id_cred_i, mac_3, ead_3))
    }

    pub fn decode_plaintext_3_sig(
        plaintext_3: &BufferPlaintext3,
        suite: LAKESuite,
    ) -> Result<(IdCred, BufferSignature, EadItems), LAKEError> {
        let (id_cred_i, signature_3, ead_3) =
            decode_plaintext_3_sized(plaintext_3, suite.signature_length())?;
        let signature_3 =
            BufferSignature::new_from_slice(signature_3).map_err(|_| LAKEError::ParsingError)?;
        Ok((id_cred_i, signature_3, ead_3))
    }

    fn decode_plaintext_3_sized(
        plaintext_3: &BufferPlaintext3,
        sig_or_mac_len: usize,
    ) -> Result<(IdCred, &[u8], EadItems), LAKEError> {
        trace!("Enter decode_plaintext_3");
        let mut decoder = CBORDecoder::new(plaintext_3.as_slice());

        // the id_cred may have been encoded as a single int, a byte string, or a map
        let id_cred_i = IdCred::from_encoded_value(decoder.any_as_encoded()?)?;

        let sig_or_mac_3 = decoder.bytes_sized(sig_or_mac_len)?;

        // if there is still more to parse, the rest will be the EADs
        if plaintext_3.len() > decoder.position() {
            let ead_res = parse_eads(decoder.remaining_buffer()?);
            if let Ok(ead3_buffer) = ead_res {
                Ok((id_cred_i, sig_or_mac_3, ead3_buffer))
            } else {
                Err(ead_res.unwrap_err())
            }
        } else if decoder.finished() {
            Ok((id_cred_i, sig_or_mac_3, EadItems::new()))
        } else {
            Err(LAKEError::ParsingError)
        }
    }

    pub fn decode_plaintext_3_psk(plaintext_3: &BufferPlaintext3) -> Result<EadItems, LAKEError> {
        trace!("Enter decode_plaintext_3");
        let decoder = CBORDecoder::new(plaintext_3.as_slice());

        // if there is still more to parse, the rest will be the EADs
        if plaintext_3.len() > decoder.position() {
            let ead_res = parse_eads(decoder.remaining_buffer()?);
            if let Ok(ead3_buffer) = ead_res {
                Ok(ead3_buffer)
            } else {
                Err(ead_res.unwrap_err())
            }
        } else if decoder.finished() {
            Ok(EadItems::new())
        } else {
            Err(LAKEError::ParsingError)
        }
    }
    pub fn decode_plaintext_3a(plaintext_3: &BufferPlaintext3) -> Result<&[u8], LAKEError> {
        trace!("Enter decode_plaintext_3");
        let mut decoder = CBORDecoder::new(plaintext_3.as_slice());
        // the id_cred may have been encoded as a single int, a byte string, or a map
        let id_cred = decoder.bytes()?;
        Ok(id_cred)
    }

    pub fn decode_plaintext_4(plaintext_4: &BufferPlaintext4) -> Result<EadItems, LAKEError> {
        trace!("Enter decode_plaintext_4");
        let decoder = CBORDecoder::new(plaintext_4.as_slice());

        if plaintext_4.len() > decoder.position() {
            let ead_res = parse_eads(decoder.remaining_buffer()?);
            if let Ok(ead_4_buffer) = ead_res {
                Ok(ead_4_buffer)
            } else {
                Err(ead_res.unwrap_err())
            }
        } else if decoder.finished() {
            Ok(EadItems::new())
        } else {
            Err(LAKEError::ParsingError)
        }
    }
}

mod cbor_decoder {
    //! Decoder inspired by the [minicbor](https://crates.io/crates/minicbor) crate.
    use super::*;

    #[derive(Debug)]
    pub enum CBORError {
        DecodingError,
    }

    impl From<CBORError> for LAKEError {
        fn from(error: CBORError) -> Self {
            match error {
                CBORError::DecodingError => LAKEError::ParsingError,
            }
        }
    }

    /// Decoder of a slice of CBOR.
    ///
    /// Currently, this advances itself when decoding erroneous data. This means that any tentative
    /// decoding needs to fall back to a previously cloned version.
    #[derive(Debug, Clone)]
    pub struct CBORDecoder<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> CBORDecoder<'a> {
        pub fn new(bytes: &'a [u8]) -> Self {
            CBORDecoder { buf: bytes, pos: 0 }
        }

        fn read(&mut self) -> Result<u8, CBORError> {
            if let Some(b) = self.buf.get(self.pos) {
                self.pos += 1;
                Ok(*b)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Consume and return *n* bytes starting at the current position.
        pub fn read_slice(&mut self, n: usize) -> Result<&'a [u8], CBORError> {
            if let Some(b) = self
                .pos
                .checked_add(n)
                .and_then(|end| self.buf.get(self.pos..end))
            {
                self.pos += n;
                Ok(b)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        pub fn position(&self) -> usize {
            self.pos
        }

        pub fn finished(&self) -> bool {
            self.pos == self.buf.len()
        }

        pub fn ensure_finished(&self) -> Result<(), CBORError> {
            if self.finished() {
                Ok(())
            } else {
                Err(CBORError::DecodingError)
            }
        }

        pub fn remaining_buffer(&self) -> Result<&[u8], CBORError> {
            if let Some(buffer) = self.buf.get(self.pos..) {
                Ok(buffer)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Get the byte at the current position.
        pub fn current(&self) -> Result<u8, CBORError> {
            if let Some(b) = self.buf.get(self.pos) {
                Ok(*b)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Decode a `u8` value.
        pub fn u8(&mut self) -> Result<u8, CBORError> {
            let n = self.read()?;
            // NOTE: thid could be a `match` with `n @ 0x00..=0x17` clauses but hax doesn't support it
            if (0..=0x17).contains(&n) {
                Ok(n)
            } else if 0x18 == n {
                self.read()
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Decode an `i8` value.
        pub fn i8(&mut self) -> Result<i8, CBORError> {
            let n = self.read()?;
            if (0..=0x17).contains(&n) {
                Ok(n as i8)
            } else if (0x20..=0x37).contains(&n) {
                Ok(-1 - (n - 0x20) as i8)
            } else if 0x18 == n {
                let b = self.read()?;
                if b <= 127 {
                    Ok(b as i8)
                } else {
                    Err(CBORError::DecodingError)
                }
            } else if 0x38 == n {
                let b = self.read()?;
                if b <= 127 {
                    Ok(-1 - b as i8)
                } else {
                    Err(CBORError::DecodingError)
                }
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Decode up to 16 bit (1+2 byte) of an unsigned or negative integer into an i32
        pub fn i32_limited(&mut self) -> Result<i32, CBORError> {
            let (major, argument) = self.read_major_argument16()?;
            match major {
                CBOR_MAJOR_UNSIGNED => Ok(i32::from(argument)),
                // Can not underflow
                CBOR_MAJOR_NEGATIVE => Ok(-1 - i32::from(argument)),
                _ => Err(CBORError::DecodingError),
            }
        }

        /// Decodes a major type and up to 16 bit of argument.
        ///
        /// When this function is needed here for larget arguments (and unconditionally emitted in
        /// code), it may make sense to implement this function interms of `read_major_argument32`
        /// and just map Ok((_, x if x > u16::MAX)) to Err.
        fn read_major_argument16(&mut self) -> Result<(u8, u16), CBORError> {
            let head = self.read()?;
            let info = Self::info_of(head);
            let value = match info {
                // Workaround-For: https://github.com/cryspen/hax/issues/925
                0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17
                | 18 | 19 | 20 | 21 | 22 | 23 => info.into(),
                24 => self.read()?.into(),
                25 => u16::from_be_bytes([self.read()?, self.read()?]),
                // We do not support those in this function.
                26 | 27 => return Err(CBORError::DecodingError),
                // Reserved, not well-formed
                28 | 29 | 30 => return Err(CBORError::DecodingError),
                // Indefinite length markers are forbidden in deterministic CBOR (or it's one
                // of the major types where this is just not well-formed)
                31 => return Err(CBORError::DecodingError),
                _ => unreachable!("Value was masked to 5 bits"),
            };

            Ok((Self::type_of(head), value))
        }

        /// Get the raw `i8` or `u8` value.
        pub fn int_raw(&mut self) -> Result<u8, CBORError> {
            let n = self.read()?;
            if (0..=0x17).contains(&n) || (0x20..=0x37).contains(&n) {
                Ok(n)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Decode a string slice.
        pub fn str(&mut self) -> Result<&'a [u8], CBORError> {
            let b = self.read()?;
            if CBOR_MAJOR_TEXT_STRING != Self::type_of(b) || Self::info_of(b) == 31 {
                Err(CBORError::DecodingError)
            } else {
                let n = self.as_usize(Self::info_of(b))?;
                self.read_slice(n)
            }
        }

        /// Decode a byte slice.
        pub fn bytes(&mut self) -> Result<&'a [u8], CBORError> {
            let b = self.read()?;
            if CBOR_MAJOR_BYTE_STRING != Self::type_of(b) || Self::info_of(b) == 31 {
                Err(CBORError::DecodingError)
            } else {
                let n = self.as_usize(Self::info_of(b))?;
                self.read_slice(n)
            }
        }

        /// Decode a byte slice of an expected size.
        pub fn bytes_sized(&mut self, expected_size: usize) -> Result<&'a [u8], CBORError> {
            let res = self.bytes()?;
            if res.len() == expected_size {
                Ok(res)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Begin decoding an array.
        pub fn array(&mut self) -> Result<usize, CBORError> {
            let b = self.read()?;
            if CBOR_MAJOR_ARRAY != Self::type_of(b) {
                Err(CBORError::DecodingError)
            } else {
                match Self::info_of(b) {
                    31 => Err(CBORError::DecodingError), // no support for unknown size arrays
                    n => Ok(self.as_usize(n)?),
                }
            }
        }

        /// Begin decoding a map.
        pub fn map(&mut self) -> Result<usize, CBORError> {
            let b = self.read()?;
            if CBOR_MAJOR_MAP != Self::type_of(b) {
                Err(CBORError::DecodingError)
            } else {
                match Self::info_of(b) {
                    n if n < 24 => Ok(self.as_usize(n)?),
                    _ => Err(CBORError::DecodingError), // no support for long or indeterminate size
                }
            }
        }

        /// Decode a CBOR argument from the given additional-information value, reading any following argument bytes.
        ///
        /// The immediate (`0..=23`), 8-bit (`0x18`) and 16-bit (`0x19`) forms are supported; the
        /// 16-bit form must carry a value above 255 (deterministic CBOR). The 32- and 64-bit forms
        /// (`0x1a`/`0x1b`) are rejected.
        pub fn as_usize(&mut self, b: u8) -> Result<usize, CBORError> {
            if (0..=0x17).contains(&b) {
                Ok(usize::from(b))
            } else if 0x18 == b {
                self.read().map(usize::from)
            } else if 0x19 == b {
                let high = self.read()?;
                let low = self.read()?;
                let value = usize::from(u16::from_be_bytes([high, low]));
                if value <= u8::MAX as usize {
                    return Err(CBORError::DecodingError); // deterministic CBOR
                }
                Ok(value)
            } else {
                Err(CBORError::DecodingError)
            }
        }

        /// Get the major type info of the given byte (highest 3 bits).
        pub fn type_of(b: u8) -> u8 {
            b & 0b111_00000
        }

        /// Get the additionl type info of the given byte (lowest 5 bits).
        pub fn info_of(b: u8) -> u8 {
            b & 0b000_11111
        }

        /// Check for: an unsigned integer encoded as a single byte
        pub fn is_u8(byte: u8) -> bool {
            byte >= CBOR_UINT_1BYTE_START && byte <= CBOR_UINT_1BYTE_END
        }

        /// Check for: a negative integer encoded as a single byte
        pub fn is_i8(byte: u8) -> bool {
            byte >= CBOR_NEG_INT_1BYTE_START && byte <= CBOR_NEG_INT_1BYTE_END
        }

        /// Decode any (supported) CBOR item, but ignore its internal structure and just return the
        /// encoded data.
        ///
        /// To have bound memory requirements, this depends on the encoded data to be in
        /// deterministic encoding, thus not having any indeterminate length items.
        pub fn any_as_encoded(&mut self) -> Result<&'a [u8], CBORError> {
            let mut remaining_items: u16 = 1;
            let start = self.position();

            // Instead of `while remaining_items > 0`, this loop helps hax to see that the loop
            // terminates. As every loop iteration advances the cursor by at least 1, the iteration
            // bound introduced by the for loop will never be reached, and the loop only terminates
            // through the remaining_items condition or a failure to read.
            //
            // I trust (but did not verify) that the Rust compiler can make something sensible out
            // of this (especially not keep looping needlessly) and doesn't do anything worse than
            // keep a limited loop counter.
            for _ in self.buf.iter() {
                if remaining_items > 0 {
                    remaining_items -= 1;
                    // Reading 16 is already overkill but deduplicates well with other places in
                    // the code. We' don't expect to have even more than 256 items of any kind in
                    // any buffer, but reasonably could -- but no need to decode 32 of 64 bit
                    // values; still, it's probably cheaper to go wiwht any read_major{bignumber}
                    // than to have an extra implementation here that skips decoding those large
                    // numbers.
                    let (major, argument) = self.read_major_argument16()?;
                    match major {
                        CBOR_MAJOR_UNSIGNED | CBOR_MAJOR_NEGATIVE | CBOR_MAJOR_FLOATSIMPLE => (), // Argument consumed, remaining items were already decremented
                        CBOR_MAJOR_TAG => {
                            remaining_items = remaining_items
                                .checked_add(1)
                                .ok_or(CBORError::DecodingError)?;
                        }
                        CBOR_MAJOR_BYTE_STRING | CBOR_MAJOR_TEXT_STRING => {
                            self.read_slice(argument.into())?;
                        }
                        CBOR_MAJOR_ARRAY => {
                            remaining_items = remaining_items
                                .checked_add(argument)
                                .ok_or(CBORError::DecodingError)?;
                        }
                        CBOR_MAJOR_MAP => {
                            remaining_items = argument
                                .checked_mul(2)
                                .and_then(|argarg| remaining_items.checked_add(argarg))
                                .ok_or(CBORError::DecodingError)?;
                        }
                        _ => unreachable!("Value is result of a right shift trimming it to 3 bits"),
                    }
                }
            }

            Ok(&self.buf[start..self.position()])
        }
    }
}

#[cfg(test)]
mod test_cbor_decoder {
    use super::cbor_decoder::*;
    use hexlit::hex;

    #[test]
    fn test_cbor_decoder() {
        // CBOR sequence: 1, -1, "hi", h'fefe'
        let input = [0x01, 0x20, 0x62, 0x68, 0x69, 0x42, 0xFE, 0xFE];
        let mut decoder = CBORDecoder::new(&input);

        assert_eq!(1, decoder.u8().unwrap());
        assert_eq!(-1, decoder.i8().unwrap());
        assert_eq!([0x68, 0x69], decoder.str().unwrap()); // "hi"
        assert_eq!([0xFE, 0xFE], decoder.bytes().unwrap());
    }

    #[test]
    fn test_cbor_decoder_i8_two_byte_negative() {
        assert_eq!(-25, CBORDecoder::new(&[0x38, 0x18]).i8().unwrap());
        assert_eq!(-100, CBORDecoder::new(&[0x38, 0x63]).i8().unwrap());
        assert_eq!(-128, CBORDecoder::new(&[0x38, 0x7F]).i8().unwrap());
    }

    #[test]
    fn test_cbor_decoder_i8_two_byte_negative_small_argument() {
        assert_eq!(-1, CBORDecoder::new(&[0x38, 0x00]).i8().unwrap());
        assert_eq!(-32, CBORDecoder::new(&[0x38, 0x1F]).i8().unwrap());
    }

    #[test]
    fn test_cbor_decoder_i8_two_byte_negative_out_of_range() {
        assert!(CBORDecoder::new(&[0x38, 0x80]).i8().is_err());
        assert!(CBORDecoder::new(&[0x38, 0xFF]).i8().is_err());
    }

    #[test]
    fn test_cbor_decoder_i8_two_byte_positive() {
        assert_eq!(24, CBORDecoder::new(&[0x18, 0x18]).i8().unwrap());
        assert_eq!(127, CBORDecoder::new(&[0x18, 0x7F]).i8().unwrap());
    }

    #[test]
    fn test_cbor_decoder_i8_two_byte_positive_out_of_range() {
        assert!(CBORDecoder::new(&[0x18, 0x80]).i8().is_err());
        assert!(CBORDecoder::new(&[0x18, 0xC8]).i8().is_err());
        assert!(CBORDecoder::new(&[0x18, 0xFF]).i8().is_err());
    }

    #[test]
    fn test_cbor_decoder_any_as_decoded() {
        // {"bytes": 'val', "n": 123, "tagged": 255(["a", -1]), "deep": [[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]], {1: {2: {3: {4: [simple(0), true, null, simple(128)]}}}}]}
        // Note we can't have floats b/c we don't skip long arguments yet (and all floats have
        // minor 25 or longer).
        let input = hex!("A46562797465734376616C616E187B66746167676564D8FF82616120646465657082818181818181818181818181818181818181818180A101A102A103A10484E0F5F6F880");
        let mut decoder = CBORDecoder::new(&input);

        assert_eq!(input, decoder.any_as_encoded().unwrap());
        assert!(decoder.finished())
    }

    #[test]
    fn test_cbor_decoder_long_bytes() {
        let mut input = [0xab; 3 + 300]; // header + 300
        input[..3].copy_from_slice(&[0x59, 0x01, 0x2c]); // 0x012c = 300

        let mut decoder = CBORDecoder::new(&input);
        let bytes = decoder.bytes().unwrap();
        assert_eq!(bytes.len(), 300);
        assert_eq!(bytes, &[0xab; 300][..]);
        assert!(decoder.finished());
    }

    #[test]
    fn test_cbor_decoder_rejects_non_minimal_length() {
        // 0x0010 = 16, which must be encoded as the single byte 0x50
        let mut input = [0xab; 3 + 16];
        input[..3].copy_from_slice(&[0x59, 0x00, 0x10]);

        let mut decoder = CBORDecoder::new(&input);
        assert!(decoder.bytes().is_err());
    }
}

#[cfg(test)]
mod test_ead_items {
    use super::*;
    use hexlit::hex;

    #[test]
    fn test_ead_items() {
        let mut items = EadItems::new();
        assert_eq!(items.len(), 0);

        for shift in 0..MAX_EAD_ITEMS {
            items
                .try_push(
                    EADItem::new_full(
                        // Covers all 3 possible CBOR lengths
                        1 << (3 * shift),
                        shift == 0,
                        if shift == 2 { Some(b"....") } else { None },
                    )
                    .unwrap(),
                )
                .unwrap();
        }

        items
            .try_push(EADItem::new_full(1234, false, None).unwrap())
            .unwrap_err();

        let mut output_buffer = LakeMessageBuffer::new();
        items.encode(&mut output_buffer).unwrap();
        assert_eq!(output_buffer.as_slice(), hex!("20081840442e2e2e2e190200")); // -1, 8, 64, '....', 512

        assert_eq!(items.len(), MAX_EAD_ITEMS);

        // Check round-tripping
        let decoded = lake_parser::parse_eads(output_buffer.as_slice()).unwrap();
        assert_eq!(
            make_comparable(&decoded),
            make_comparable(&items),
            "EAD items did not round-trip through encoding"
        );

        // This *should* be an error: the first item is critical.
        items.processed_critical_items().unwrap_err();

        let ead1 = items.pop_by_label(1).unwrap();
        assert_eq!(ead1.label, 1);

        items.processed_critical_items().unwrap();
    }

    #[test]
    fn test_parse_eads_negative_label_bounds() {
        let decoded = lake_parser::parse_eads(&hex!("39fffe")).unwrap();
        let item = decoded.iter().next().unwrap();
        assert_eq!(item.label(), 0xffff);
        assert!(item.is_critical());

        assert_eq!(
            lake_parser::parse_eads(&hex!("39ffff")).unwrap_err(),
            LAKEError::ParsingError
        );
    }

    // Not introducing PartialEq/Eq just for this test, but if it's introduced later for other
    // reasons, this could all be way easier.
    fn make_comparable(items: &EadItems) -> impl core::fmt::Debug + PartialEq {
        extern crate alloc;
        use alloc::vec::Vec;
        items
            .iter()
            .map(|i| (i.label(), i.is_critical(), Vec::from(i.value.as_slice())))
            .collect::<Vec<_>>()
    }
}

#[cfg(test)]
mod test_conn_id {
    use super::*;

    #[test]
    fn test_conn_id_from_decoder_bstr_at_capacity() {
        let mut input = [0x01; MAX_CONNID_ENCODED_LEN];
        input[0] = 0x40 | (MAX_CONNID_ENCODED_LEN as u8 - 1);
        let mut decoder = CBORDecoder::new(&input);

        let conn_id = ConnId::from_decoder(&mut decoder).unwrap();
        assert_eq!(conn_id.as_cbor(), &input[..]);
        assert!(decoder.finished());
    }

    #[cfg(not(feature = "max_connid_encoded_len_24"))]
    #[test]
    fn test_conn_id_from_decoder_bstr_exceeds_capacity() {
        for n in MAX_CONNID_ENCODED_LEN..24 {
            let mut input = [0x01; 24];
            input[0] = 0x40 | n as u8;
            let mut decoder = CBORDecoder::new(&input[..=n]);

            assert!(matches!(
                ConnId::from_decoder(&mut decoder),
                Err(CBORError::DecodingError)
            ));
        }
    }
}

#[cfg(test)]
mod test_encode_info {
    use super::*;

    #[test]
    fn context_length_header_at_boundaries() {
        let cases: &[(usize, &[u8])] = &[
            (0, &[0x40]),
            (23, &[0x57]),
            (24, &[0x58, 24]),
            (255, &[0x58, 0xff]),
            (256, &[0x59, 0x01, 0x00]),
        ];

        for &(len, header) in cases {
            let info = encode_info(2, &[0xaa; 256][..len], 32);
            assert_eq!(&info.as_slice()[1..1 + header.len()], header, "len = {len}");
        }
    }

    #[test]
    fn long_context_is_encoded_in_full() {
        let context = [0xaa; 256];
        let info = encode_info(2, &context, 32);
        assert_eq!(info.len(), 1 + 3 + context.len() + 2);
        assert_eq!(&info.as_slice()[4..4 + context.len()], &context[..]);
        assert_eq!(&info.as_slice()[info.len() - 2..], &[0x18, 0x20]);
    }
}

#[cfg(test)]
mod test_decode_plaintext {
    use super::*;
    use hexlit::hex;

    // RFC 9529 sections 3.4 and 3.5
    const PLAINTEXT_2_MAC: &[u8] = &hex!("273248 0943305c899f5c54");
    const PLAINTEXT_3_MAC: &[u8] = &hex!("2b48 623c91df41e34c2f");

    // RFC 9529 sections 2.2 and 2.3
    const SIGNATURE_2: [u8; LAKESuite::CipherSuite2.signature_length()] = hex!(
        "c3b5bd44d1e44a085c03d3aede4e1e6c11c572a1968cc3629b505f98c681608d"
        "3d1de793d1c40eb5dd5d89acf1966aea07022b48cdc99870ebc40374e8fa6e09"
    );
    const SIGNATURE_3: [u8; LAKESuite::CipherSuite2.signature_length()] = hex!(
        "96e1cd5fceadfac1b5af819443f70924f5719955957fd02655beb4775e1a7318"
        "6a0d1d3ea683f08f8d03dcecb9cf154e1c6f555a1e12ca118ce42bdba6878907"
    );

    // C_R and kid from RFC 9529 section 3, followed by a 64-byte bstr header
    const HEADER_2_SIG: &[u8] = &hex!("27325840");
    const HEADER_3_SIG: &[u8] = &hex!("2b5840");

    // label 8, without a value
    const EAD: &[u8] = &hex!("08");

    fn plaintext(parts: &[&[u8]]) -> LakeMessageBuffer {
        LakeMessageBuffer::new_from_slice(&parts.concat()).unwrap()
    }

    #[test]
    fn plaintext_2_sig() {
        let plaintext_2 = plaintext(&[HEADER_2_SIG, &SIGNATURE_2]);
        let (c_r, id_cred_r, signature_2, ead_2) =
            decode_plaintext_2_sig(&plaintext_2, LAKESuite::CipherSuite2).unwrap();
        assert_eq!(c_r.as_cbor(), hex!("27"));
        assert_eq!(id_cred_r.as_full_value(), hex!("a1044132"));
        assert_eq!(signature_2.as_slice(), SIGNATURE_2);
        assert!(ead_2.is_empty());

        let plaintext_2 = plaintext(&[HEADER_2_SIG, &SIGNATURE_2, EAD]);
        let (_, _, signature_2, ead_2) =
            decode_plaintext_2_sig(&plaintext_2, LAKESuite::CipherSuite2).unwrap();
        assert_eq!(signature_2.as_slice(), SIGNATURE_2);
        assert_eq!(ead_2.len(), 1);
    }

    #[test]
    fn plaintext_3_sig() {
        let plaintext_3 = plaintext(&[HEADER_3_SIG, &SIGNATURE_3]);
        let (id_cred_i, signature_3, ead_3) =
            decode_plaintext_3_sig(&plaintext_3, LAKESuite::CipherSuite2).unwrap();
        assert_eq!(id_cred_i.as_full_value(), hex!("a104412b"));
        assert_eq!(signature_3.as_slice(), SIGNATURE_3);
        assert!(ead_3.is_empty());

        let plaintext_3 = plaintext(&[HEADER_3_SIG, &SIGNATURE_3, EAD]);
        let (_, signature_3, ead_3) =
            decode_plaintext_3_sig(&plaintext_3, LAKESuite::CipherSuite2).unwrap();
        assert_eq!(signature_3.as_slice(), SIGNATURE_3);
        assert_eq!(ead_3.len(), 1);
    }

    #[test]
    fn length_mismatch_is_rejected() {
        let plaintext_2_mac = plaintext(&[PLAINTEXT_2_MAC]);
        let plaintext_3_mac = plaintext(&[PLAINTEXT_3_MAC]);
        let plaintext_2_sig = plaintext(&[HEADER_2_SIG, &SIGNATURE_2]);
        let plaintext_3_sig = plaintext(&[HEADER_3_SIG, &SIGNATURE_3]);

        assert!(decode_plaintext_2(&plaintext_2_mac).is_ok());
        assert!(decode_plaintext_3(&plaintext_3_mac).is_ok());
        assert!(decode_plaintext_2(&plaintext_2_sig).is_err());
        assert!(decode_plaintext_3(&plaintext_3_sig).is_err());
        assert!(decode_plaintext_2_sig(&plaintext_2_mac, LAKESuite::CipherSuite2).is_err());
        assert!(decode_plaintext_3_sig(&plaintext_3_mac, LAKESuite::CipherSuite2).is_err());
    }

    #[test]
    fn truncated_signature_is_rejected() {
        let plaintext_2 = plaintext(&[HEADER_2_SIG, &SIGNATURE_2[1..]]);
        let plaintext_3 = plaintext(&[HEADER_3_SIG, &SIGNATURE_3[1..]]);

        assert!(decode_plaintext_2_sig(&plaintext_2, LAKESuite::CipherSuite2).is_err());
        assert!(decode_plaintext_3_sig(&plaintext_3, LAKESuite::CipherSuite2).is_err());
    }
}
