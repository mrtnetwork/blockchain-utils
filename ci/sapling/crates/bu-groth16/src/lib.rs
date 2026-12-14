//! BLS12-381 Groth16 for Sapling Output proof interoperability.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]
#![warn(dead_code)]
#![warn(unused_imports)]

#[cfg(all(feature = "alloc", feature = "groth16"))]
extern crate alloc;

#[cfg(feature = "groth16")]
pub mod groth16;
