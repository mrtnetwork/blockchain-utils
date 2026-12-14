//! Verifier, entropy, and ledger framing for proved Mainnet credits packages.

pub(super) mod inclusion;

use alloc::vec::Vec;
use bu_core::ct::{ct_eq, ct_is_zero_slice, ct_zeroize};
use bu_core::hash::{hmac_sha256, sha256};
use bu_curves::curve::{bls12_377::Fr, traits::CurvePoint};
use bu_varuna::aleo::api::{required_prover_g1_powers, AleoMode, AleoVersion};
use bu_varuna::aleo::codec::AleoVerifyingKey;
use bu_varuna::aleo::kzg::Commitment;

use crate::builder::{BuiltCircuit, ExecError};

use super::ledger::{constraint, expected_proved_execution_size};

const OFFICIAL_VERIFIER_BYTES: usize = 673;

pub(super) struct VerifierPin {
    pub(super) artifact_sha256: [u8; 32],
    pub(super) circuit_id: [u8; 32],
}

// snarkvm-parameters 4.12.0 Mainnet fee_public verifier, including wrapper version.
pub(super) const FEE_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0xcc, 0xf3, 0x0f, 0xa4, 0xce, 0x68, 0x8f, 0x93, 0xef, 0x3a, 0x98, 0x50, 0x57, 0x68, 0x4f,
        0xe9, 0xe3, 0x25, 0x85, 0xfb, 0x8e, 0x93, 0xf2, 0xc4, 0x72, 0x16, 0x9e, 0x50, 0x6d, 0xa6,
        0xcd, 0xb0,
    ],
    circuit_id: [
        0x20, 0x26, 0x53, 0xe2, 0x22, 0x5d, 0xe8, 0xe0, 0x1f, 0x6e, 0x75, 0xf1, 0xa5, 0x92, 0x3b,
        0x79, 0xab, 0xe1, 0x53, 0x45, 0xa4, 0x85, 0xad, 0xf4, 0x88, 0xe9, 0x9b, 0xbb, 0x97, 0xa3,
        0x1f, 0x06,
    ],
};

pub(super) fn checked_verifier(
    bytes: &[u8],
    pin: &VerifierPin,
) -> Result<AleoVerifyingKey, ExecError> {
    if bytes.len() != OFFICIAL_VERIFIER_BYTES {
        return Err(ExecError::InvalidLength);
    }
    if bytes[0] != 1 {
        return Err(ExecError::Parse);
    }
    let digest = sha256(bytes).map_err(|_| ExecError::InvalidLength)?;
    constraint(ct_eq(&digest, &pin.artifact_sha256) == 1)?;
    // The synthesizer wrapper appends a u64 variable count after the Varuna
    // key. The artifact fingerprint above authenticates that count too.
    let key_end = bytes.len() - core::mem::size_of::<u64>();
    let vk = AleoVerifyingKey::from_bytes(&bytes[1..key_end]).map_err(|_| ExecError::Parse)?;
    constraint(vk.id == pin.circuit_id && vk.commitments.len() == 12)?;
    Ok(vk)
}

pub(super) struct ProvedPackage {
    transaction_id: Fr,
    execution_wire: Vec<u8>,
    fee_wire: Vec<u8>,
}

impl ProvedPackage {
    pub(super) fn new(transaction_id: Fr, execution_wire: Vec<u8>, fee_wire: Vec<u8>) -> Self {
        Self {
            transaction_id,
            execution_wire,
            fee_wire,
        }
    }

    /// The ledger transaction ID checked when preparing the package.
    pub(super) fn transaction_id(&self) -> Fr {
        self.transaction_id
    }

    pub(super) fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    pub(super) fn fee_wire(&self) -> &[u8] {
        &self.fee_wire
    }

    /// Serialize the ledger Execute transaction with the proved execution and fee.
    pub(super) fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        let mut id = [0; 32];
        self.transaction_id.to_bytes_le(&mut id);
        let size = self
            .execution_wire
            .len()
            .checked_add(self.fee_wire.len())
            .and_then(|len| len.checked_add(id.len() + 3))
            .ok_or(ExecError::Overflow)?;
        let mut wire = Vec::new();
        wire.try_reserve_exact(size)
            .map_err(|_| ExecError::Overflow)?;
        wire.extend_from_slice(&[1, 1]); // Transaction version and Execute variant.
        wire.extend_from_slice(&id);
        wire.extend_from_slice(&self.execution_wire);
        wire.push(1); // Present fee.
        wire.extend_from_slice(&self.fee_wire);
        Ok(wire)
    }
}

pub(super) fn hiding_capacity(circuit: &BuiltCircuit) -> Result<usize, ExecError> {
    required_prover_g1_powers(AleoMode::Hiding, &circuit.r1cs).map_err(|_| ExecError::InvalidLength)
}

pub(super) struct ProofSeed([u8; 32]);

impl ProofSeed {
    pub(super) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub(super) struct ProofDomains {
    pub(super) execution: &'static [u8],
    pub(super) fee: &'static [u8],
}

impl Drop for ProofSeed {
    fn drop(&mut self) {
        ct_zeroize(&mut self.0);
    }
}

pub(super) fn proof_seeds(
    version: AleoVersion,
    root_entropy: &[u8; 32],
    domains: &ProofDomains,
    execution_tcm: &Fr,
    fee_tcm: &Fr,
) -> Result<(ProofSeed, ProofSeed), ExecError> {
    if version != AleoVersion::V3 {
        return Err(ExecError::Unsupported);
    }
    if ct_is_zero_slice(root_entropy) == 1 {
        return Err(ExecError::InvalidLength);
    }
    let execution = derive_seed(root_entropy, domains.execution, execution_tcm)?;
    let fee = derive_seed(root_entropy, domains.fee, fee_tcm)?;
    constraint(ct_eq(&execution.0, &fee.0) == 0)?;
    Ok((execution, fee))
}

fn derive_seed(root_entropy: &[u8; 32], label: &[u8], tcm: &Fr) -> Result<ProofSeed, ExecError> {
    // Use the package-signing pattern of role label followed by the BE transition commitment.
    let mut commitment = [0; 32];
    tcm.to_bytes_be(&mut commitment);
    let mut context = label.to_vec();
    context.extend_from_slice(&commitment);
    let seed =
        ProofSeed(hmac_sha256(root_entropy, &context).map_err(|_| ExecError::InvalidLength)?);
    constraint(ct_is_zero_slice(&seed.0) == 0)?;
    Ok(seed)
}

pub(super) fn check_commitments(
    computed: &[Commitment; 12],
    trusted: &AleoVerifyingKey,
) -> Result<(), ExecError> {
    constraint(trusted.commitments.len() == computed.len())?;
    constraint(
        computed
            .iter()
            .zip(&trusted.commitments)
            .all(|(actual, expected)| actual.0.add(&expected.neg()).ct_is_identity() == 1),
    )
}

pub(super) fn prove_execution_wire(
    mut wire: Vec<u8>,
    proof: &[u8],
    batch_sizes: &[usize],
) -> Result<Vec<u8>, ExecError> {
    let unproved_len = u64::try_from(wire.len()).map_err(|_| ExecError::Overflow)?;
    let expected_len = expected_proved_execution_size(unproved_len, batch_sizes)?;
    constraint(wire.pop() == Some(0))?;
    append_proof(&mut wire, proof)?;
    let actual_len = u64::try_from(wire.len()).map_err(|_| ExecError::Overflow)?;
    constraint(actual_len == expected_len)?;
    Ok(wire)
}

pub(super) fn prove_fee_wire(
    transition: &[u8],
    root: &Fr,
    proof: &[u8],
) -> Result<Vec<u8>, ExecError> {
    let mut root_bytes = [0; 32];
    root.to_bytes_le(&mut root_bytes);
    let header_len = transition
        .len()
        .checked_add(1 + root_bytes.len())
        .ok_or(ExecError::Overflow)?;
    let mut wire = Vec::new();
    wire.try_reserve_exact(header_len)
        .map_err(|_| ExecError::Overflow)?;
    wire.push(1); // Fee wire version.
    wire.extend_from_slice(transition);
    wire.extend_from_slice(&root_bytes);
    let unproved_len = u64::try_from(header_len)
        .map_err(|_| ExecError::Overflow)?
        .checked_add(1)
        .ok_or(ExecError::Overflow)?;
    let expected_len = expected_proved_execution_size(unproved_len, &[1])?;
    append_proof(&mut wire, proof)?;
    let actual_len = u64::try_from(wire.len()).map_err(|_| ExecError::Overflow)?;
    constraint(actual_len == expected_len)?;
    Ok(wire)
}

fn append_proof(wire: &mut Vec<u8>, proof: &[u8]) -> Result<(), ExecError> {
    let extra = proof.len().checked_add(2).ok_or(ExecError::Overflow)?;
    wire.try_reserve_exact(extra)
        .map_err(|_| ExecError::Overflow)?;
    wire.extend_from_slice(&[1, 1]); // Present proof and synthesizer proof wrapper version.
    wire.extend_from_slice(proof);
    Ok(())
}
