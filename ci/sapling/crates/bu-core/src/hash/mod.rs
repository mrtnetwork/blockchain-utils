//! SHA-256 and its shared hash traits.

pub mod digest;
pub mod error;
pub mod sha256;

pub use digest::{Digest, HashState, HmacCapable, SerializableHash};
pub use error::{HashError, HashResult};
pub use sha256::{sha224, sha256, sha256d, Sha256, SHA224_LEN, SHA256_LEN};

#[cfg(feature = "blake2s")]
pub mod blake2s;
