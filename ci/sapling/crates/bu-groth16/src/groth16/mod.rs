//! BLS12-381 Groth16 proving, verification and Zcash encodings.

mod verify;

#[cfg(feature = "groth16")]
pub mod codec;
pub use codec::{BellmanVerifyingKey, ZcashParameters, ZcashProofBytes};
pub use verify::{verify, Groth16Error, Groth16Result, Proof, VerifyingKey};

#[cfg(feature = "groth16-prover")]
mod fft_bls;
#[cfg(feature = "groth16-prover")]
mod multiexp_bls;
#[cfg(feature = "groth16-prover")]
mod prove_bls;
#[cfg(feature = "groth16-prover")]
pub use prove_bls::{
    prove_with_randomness as prove_bls_with_randomness,
    ConstraintBls, LinearCombinationBls, ProvingKey as ProvingKeyBls, R1csBls,
};

#[cfg(feature = "groth16-prover")]
pub use prove_bls::{a_density, b_density};

#[cfg(feature = "groth16-prover")]
pub use prove_bls::draw_bls_prover_randomness;
