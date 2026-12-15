#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(feature = "reddsa")]
extern crate alloc;

pub mod curve {
    pub mod ed25519;

    #[cfg(feature = "reddsa")]
    #[path = "../../../../../reddsa/wasm-verify/src/curve/error.rs"]
    pub mod error;
    #[cfg(feature = "reddsa")]
    #[path = "../../../../../reddsa/wasm-verify/src/curve/jubjub.rs"]
    pub mod jubjub;
    #[cfg(feature = "reddsa")]
    #[path = "../../../../../reddsa/wasm-verify/src/curve/pallas.rs"]
    pub mod pallas;
    #[cfg(feature = "reddsa")]
    #[path = "../../../../../reddsa/wasm-verify/src/curve/traits.rs"]
    pub mod traits;
}
