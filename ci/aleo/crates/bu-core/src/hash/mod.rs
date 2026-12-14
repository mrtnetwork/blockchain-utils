pub mod error;
mod blake2s;
pub use blake2s::{Blake2s, Blake2sTreeParams};
pub mod digest;

mod hmac;
mod sha256;
pub use digest::{Digest, HmacCapable};
pub use error::{HashError, HashResult};
pub use hmac::hmac_sha256;
pub use sha256::sha256;
