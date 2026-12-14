//! Core utilities for Sapling Output proof interoperability.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]
#![warn(dead_code)]
#![warn(unused_imports)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod ct;
pub mod encoding;
pub mod error;
pub mod hash;
pub mod rng;

pub use error::{Error, Result};
