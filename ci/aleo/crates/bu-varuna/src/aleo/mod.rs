


















































pub mod error;
pub mod domain;

pub mod msm;

pub mod kzg;

pub mod r1cs;

pub mod transcript;

pub mod ahp;

pub mod varuna_prover;

pub mod api;

pub mod codec;


pub use error::{AleoError, AleoResult};
pub use domain::Domain;

pub use msm::{msm_g1_affine_vartime, msm_g1_vartime, msm_g2_vartime};

#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
pub use msm::{msm_g1_parallel, msm_g2_parallel};

pub use kzg::{
    batch_check, check, commit, open, open_all, Commitment, KzgVerifierKey, OpeningProof,
    OpeningStatement,
};

pub use kzg::commit_hiding;

pub use kzg::{
    batch_check_sonic, batch_open_sonic, SonicOpening, SonicOpeningProof, SonicStatement,
    SonicVerifierKey,
};

pub use r1cs::{Constraint, LinearCombination, R1cs};

pub use transcript::Transcript;

pub use ahp::{
    batch_opening_statements, check_identities, lincheck_value, lincheck_virtual_commitment,
    matcheck_value, matcheck_virtual_commitment, rowcheck_value, rowcheck_virtual_commitment,
    verify_ahp, verify_batch_opening, AhpChallenges, AhpCircuit, AhpClaims, AhpOpeningProofs,
    AhpProof, IndexPolys,
};

pub use ahp::{
    lincheck_lc_commitment, matcheck_lc_commitment, verify_ahp_sonic, AhpSonicProof,
};

pub use varuna_prover::{
    index_circuit, prove_ahp, AhpBlindings, AhpPolys, AhpRoundCommitments, CircuitDomains,
    CircuitInfo, MatrixEntry, ProverCircuit,
};

pub use varuna_prover::prove_ahp_zk;

pub use api::{prove, verify, AleoParams, AleoProveOutput, ALEO_EXTENSION_DEGREE};


pub use api::{prove_mode, verify_mode, verify_with_index_commitments, AleoMode};

pub use api::AleoVersion;

pub use codec::{sonic_proof_from_bytes, sonic_proof_to_bytes, AleoVerifyingKey};

pub use codec::{params_from_bytes, params_to_bytes};
