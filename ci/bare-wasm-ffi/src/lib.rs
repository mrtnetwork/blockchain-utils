//! Isolated bare Wasm FFI capability probe.

#![cfg_attr(not(feature = "std"), no_std)]
// The copied feature bitmap still names product flags outside this projection.
#![allow(unexpected_cfgs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "ffi")]
pub mod connector;

#[cfg(feature = "reddsa")]
extern crate self as bu_zcash;

#[cfg(feature = "reddsa")]
#[path = "../../reddsa/wasm-verify/src/reddsa.rs"]
pub mod reddsa;
