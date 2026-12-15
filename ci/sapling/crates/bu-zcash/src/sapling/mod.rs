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
#[cfg(feature = "published-sapling-loader")]
mod published;
mod spend;
mod windows;

#[cfg(feature = "published-sapling-loader")]
pub use constants::value_commitment_value_generator;

pub use prover::{load_parameters, prove_output_under_ceremony_params_with_randomness, verify_output};
#[cfg(feature = "published-sapling-loader")]
pub use published::{load_published_parameters, load_published_verifying_key, SaplingParameterKind};
pub use spend::{OutputPublicInputs, OutputWitness};

mod blake2s_circuit;
mod circuit_spend;
mod merkle_circuit;
mod native;
mod uint32;

pub use circuit_spend::synthesize_spend_depth;
pub use spend::SpendWitness;

pub use prover::{prove_spend_under_ceremony_params_with_randomness, verify_with_scalars};

mod verify_api;

pub use verify_api::{
    parse_input_scalars, verify_output_with_params, verify_spend_with_params, GROTH_PROOF_SIZE,
    KIND_OUTPUT, KIND_SPEND, MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS,
};

#[cfg(feature = "native-prove-abi")]
mod prove_api;
#[cfg(feature = "native-prove-abi")]
pub use prove_api::{
    build_output_witness, build_spend_witness, prove_output_with_params, prove_spend_with_params,
    SaplingOutputBytes, SaplingProvingParameters, SaplingSpendBytes, MAX_AUTH_PATH,
    OUTPUT_WITNESS_PACKED_LEN,
    SPEND_WITNESS_PACKED_LEN,
};

#[cfg(feature = "native-prove-abi")]
mod prove_keys;
