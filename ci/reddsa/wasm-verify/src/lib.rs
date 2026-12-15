//! Standalone transport test wiring for the existing RedDSA WASM module.
#![cfg(all(feature = "wasm", feature = "alloc"))]
#![forbid(unsafe_code)]

extern crate alloc;
extern crate self as bu_core;
extern crate self as bu_curves;
extern crate self as bu_zcash;

#[path = "core_ct.rs"]
pub mod ct;
#[path = "core_error.rs"]
pub mod error;

pub mod hash {
    pub mod blake2b;
    pub mod digest;
    pub mod error;
    pub mod sha256;

    pub use digest::{Digest, HmacCapable};
    pub use error::{HashError, HashResult};
    pub use sha256::Sha256;
}

pub mod curve {
    pub mod error;
    pub mod jubjub;
    pub mod pallas;
    pub mod traits;
}

pub mod reddsa;
mod wasm_reddsa;
