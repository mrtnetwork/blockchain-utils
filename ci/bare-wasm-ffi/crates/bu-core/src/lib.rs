#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(not(feature = "reddsa"))]
pub mod ct;

#[cfg(feature = "reddsa")]
#[path = "../../../../reddsa/wasm-verify/src/core_ct.rs"]
pub mod ct;

#[cfg(feature = "reddsa")]
#[path = "../../../../reddsa/wasm-verify/src/core_error.rs"]
pub mod error;

#[cfg(feature = "reddsa")]
#[path = "reddsa_hash.rs"]
pub mod hash;
pub mod rng;
