//! Signature scheme errors.

use core::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureError {
    InvalidLength,
    InvalidEncoding,
    InvalidSignature,
    InvalidPublicKey,
    InvalidPrivateKey,
    VerificationFailed,
    Unsupported,
    Failure(&'static str),
}

impl SignatureError {
    pub const fn as_str(self) -> &'static str {
        match self {
            SignatureError::InvalidLength => "invalid length",
            SignatureError::InvalidEncoding => "invalid encoding",
            SignatureError::InvalidSignature => "invalid signature",
            SignatureError::InvalidPublicKey => "invalid public key",
            SignatureError::InvalidPrivateKey => "invalid private key",
            SignatureError::VerificationFailed => "verification failed",
            SignatureError::Unsupported => "unsupported",
            SignatureError::Failure(m) => m,
        }
    }
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<SignatureError> for bu_core::error::Error {
    fn from(e: SignatureError) -> Self {
        match e {
            SignatureError::InvalidLength => bu_core::error::Error::InvalidLength,
            SignatureError::InvalidEncoding => bu_core::error::Error::InvalidEncoding,
            SignatureError::InvalidSignature => bu_core::error::Error::Failure("invalid signature"),
            SignatureError::InvalidPublicKey => bu_core::error::Error::InvalidPoint,
            SignatureError::InvalidPrivateKey => bu_core::error::Error::InvalidScalar,
            SignatureError::VerificationFailed => bu_core::error::Error::VerificationFailed,
            SignatureError::Unsupported => bu_core::error::Error::Unsupported,
            SignatureError::Failure(m) => bu_core::error::Error::Failure(m),
        }
    }
}

pub type SignatureResult<T> = core::result::Result<T, SignatureError>;
