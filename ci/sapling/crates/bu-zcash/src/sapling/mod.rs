//! Sapling Output circuit and ceremony API.

#![cfg(feature = "groth16-prover")]

mod boolean;
mod circuit_output;
mod constants;
mod cs;
mod edwards;
mod lookup;
mod num;
mod pedersen_circuit;
mod prover;
mod spend;
mod windows;

pub use prover::{load_parameters, prove_output_under_ceremony_params_with_randomness, verify_output};
pub use spend::{OutputPublicInputs, OutputWitness};
