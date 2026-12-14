//! Native Step verifier primitives.

pub mod constants;
pub mod expr;
pub mod fft;
pub mod gates;
pub mod step;
pub mod vesta;

use core::fmt;
use bu_curves::curve::{pallas, CurveError};

/// The field the Kimchi circuit is defined over (Pallas' base field).
///
/// Constraint algebra uses this field; IPA challenges and commitments use the
/// Pallas scalar field. [`crate::kimchi::oracles`] holds the two explicit
/// conversions between them.
pub type F = pallas::Fe;

/// Number of witness columns in Kimchi.
pub const COLUMNS: usize = 15;
/// Number of permutation (sigma) columns in Kimchi.
pub const PERMUTS: usize = 7;

/// Field value of an optional column entry, defaulting to zero.
pub(crate) fn value_or_zero(value: Option<F>) -> F {
    match value {
        Some(v) => v,
        None => F::zero(),
    }
}

/// Errors produced by the Kimchi primitives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KimchiError {
    /// A byte string had the wrong length or an invalid header.
    InvalidLength,
    /// A field element / scalar encoding was not canonical.
    InvalidEncoding,
    /// A point encoding was invalid (off curve or malformed).
    InvalidPoint,
    /// A required inverse did not exist (a zero challenge).
    NotInvertible,
    /// A domain size was not a supported power of two.
    InvalidDomain,
    /// A polynomial did not fit the SRS / domain.
    InvalidDegree,
    /// A field or point value was outside its expected range.
    InvalidValue,
    /// A well-defined part of Kimchi that this crate does not implement yet.
    Unsupported(&'static str),
    /// Propagated point/field arithmetic error.
    Curve(CurveError),
}

impl fmt::Display for KimchiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid byte length"),
            Self::InvalidEncoding => f.write_str("invalid field encoding"),
            Self::InvalidPoint => f.write_str("invalid point encoding"),
            Self::NotInvertible => f.write_str("zero value has no inverse"),
            Self::InvalidDomain => f.write_str("domain size must be a power of two <= 2^32"),
            Self::InvalidDegree => f.write_str("polynomial does not fit the domain"),
            Self::InvalidValue => f.write_str("value out of range"),
            Self::Unsupported(what) => write!(f, "unsupported Kimchi feature: {what}"),
            Self::Curve(err) => write!(f, "curve error: {err:?}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for KimchiError {}

impl From<CurveError> for KimchiError {
    fn from(err: CurveError) -> Self {
        Self::Curve(err)
    }
}

/// Result type used throughout this module.
pub type Result<T> = core::result::Result<T, KimchiError>;
