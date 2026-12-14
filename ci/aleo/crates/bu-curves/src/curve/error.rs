

use core::fmt;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurveError {

    InvalidLength,

    InvalidEncoding,

    InvalidPoint,

    InvalidScalar,

    NotInvertible,

    Unsupported,

    Failure(&'static str),
}

impl CurveError {

    pub const fn as_str(self) -> &'static str {
        match self {
            CurveError::InvalidLength => "invalid length",
            CurveError::InvalidEncoding => "invalid encoding",
            CurveError::InvalidPoint => "invalid point",
            CurveError::InvalidScalar => "invalid scalar",
            CurveError::NotInvertible => "not invertible",
            CurveError::Unsupported => "unsupported",
            CurveError::Failure(m) => m,
        }
    }
}

impl fmt::Display for CurveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<CurveError> for bu_core::error::Error {
    fn from(e: CurveError) -> Self {
        match e {
            CurveError::InvalidLength => bu_core::error::Error::InvalidLength,
            CurveError::InvalidEncoding => bu_core::error::Error::InvalidEncoding,
            CurveError::InvalidPoint => bu_core::error::Error::InvalidPoint,
            CurveError::InvalidScalar => bu_core::error::Error::InvalidScalar,
            CurveError::NotInvertible => bu_core::error::Error::Failure("not invertible"),
            CurveError::Unsupported => bu_core::error::Error::Unsupported,
            CurveError::Failure(m) => bu_core::error::Error::Failure(m),
        }
    }
}


pub type CurveResult<T> = core::result::Result<T, CurveError>;
