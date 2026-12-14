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

mod blake2s_circuit;
mod circuit_spend;
mod merkle_circuit;
mod native;
mod uint32;

pub use circuit_spend::synthesize_spend_depth;
pub use spend::SpendWitness;

pub use prover::{prove_spend_under_ceremony_params_with_randomness, verify_with_scalars};
