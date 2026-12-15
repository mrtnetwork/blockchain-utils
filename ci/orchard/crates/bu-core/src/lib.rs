//! Core utilities used by the Orchard verification projection.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]
#![warn(dead_code)]
#![warn(unused_imports)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod ct;
pub mod error;
#[cfg(feature = "orchard-bundle-oracle")]
pub mod hash;
pub mod multicore;

pub use error::{Error, Result};

#[cfg(feature = "native-prove-oracle")]
pub mod rng;
