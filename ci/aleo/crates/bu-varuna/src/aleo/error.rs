












use core::fmt;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AleoError {

    InvalidLength,

    TrailingBytes,


    InvalidPoint,

    InvalidScalar,

    InputLength,

    VerificationFailed,

    UnsupportedVersion,

    DegreeTooLarge,

    EntropyUnavailable,
}

impl fmt::Display for AleoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AleoError::InvalidLength => "invalid length",
            AleoError::TrailingBytes => "trailing bytes",
            AleoError::InvalidPoint => "invalid point",
            AleoError::InvalidScalar => "invalid scalar",
            AleoError::InputLength => "input length",
            AleoError::VerificationFailed => "verification failed",
            AleoError::UnsupportedVersion => "unsupported version",
            AleoError::DegreeTooLarge => "degree too large",
            AleoError::EntropyUnavailable => "proof entropy unavailable",
        })
    }
}


pub type AleoResult<T> = core::result::Result<T, AleoError>;
