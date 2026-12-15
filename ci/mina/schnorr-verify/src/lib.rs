//! Isolated product verification and transport excerpts for the fixed Mina KAT.
#![cfg(feature = "alloc")]

extern crate alloc;
extern crate self as bu_curves;
extern crate self as bu_kimchi;
extern crate self as bu_signatures;

pub mod curve;
mod mina_poseidon;
pub mod mina_schnorr;
pub mod signature {
    pub mod error;
}

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
mod wasm;
