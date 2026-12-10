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

#[hax_lib::attributes]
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
    #[hax_lib::ensures(|_| true)]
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
pub struct ErrCode(pub i16);

impl ErrCode {
    pub const UNSPECIFIED: Self = ErrCode(1);
    pub const WRONG_SELECTED_CIPHER_SUITE: Self = ErrCode(2);
    pub const UNKNOWN_CREDENTIAL: Self = ErrCode(3);
    // Code requested in https://datatracker.ietf.org/doc/html/draft-ietf-lake-authz
    pub const ACCESS_DENIED: Self = ErrCode(3333);
}
