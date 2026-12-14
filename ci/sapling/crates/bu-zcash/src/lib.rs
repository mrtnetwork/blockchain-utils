//! Native Sapling Output synthesis, ceremony proving and verification.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]
#![warn(dead_code)]
#![warn(unused_imports)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod hash;

#[cfg(feature = "groth16-prover")]
pub mod sapling;
