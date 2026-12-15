//! Proof generation for a pinned Mainnet sole upgrade.

use alloc::vec::Vec;

use bu_curves::curve::traits::CurvePoint;
use bu_varuna::aleo::api::AleoParams;

use super::super::{
    inclusion::RECORD_SPEND_BATCH_SIZES,
    ledger::execute_transaction_wire,
    proving::{
        inclusion::{
            prepare_record_spend_execution, required_execution_g1_powers, RecordSpendExecutionKeys,
        },
        proof_seed, VerifierPin,
    },
};
use super::{ExecError, Fr, PreparedUpgradePackage};

const EXECUTION_DOMAIN: &[u8] = b"bu/aleo/executeUpgrade/upgrade/v1";
const SHIFT_BOUNDS: [usize; 4] = [65_534, 131_070, 262_142, 524_286];
const HIDING_GAMMA_POWERS: usize = 3;

// snarkvm-parameters 4.12.0 Mainnet upgrade verifier, including wrapper version.
const UPGRADE_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0xc7, 0xe9, 0xb0, 0x35, 0xe2, 0xea, 0x12, 0x52, 0xb9, 0xf1, 0x1d, 0x8b, 0xc1, 0xcb, 0x7a,
        0x36, 0x41, 0x08, 0x6f, 0x9b, 0xe3, 0x6d, 0x24, 0xc7, 0xe3, 0x3d, 0xa0, 0xfd, 0x62, 0x1c,
        0x37, 0x8c,
    ],
    circuit_id: [
        0x21, 0x20, 0x38, 0xb6, 0xea, 0x07, 0x01, 0x5a, 0xbf, 0x17, 0x58, 0x1d, 0x2f, 0x24, 0x30,
        0x48, 0xd9, 0x34, 0x76, 0x65, 0x99, 0x34, 0x8b, 0x4c, 0xa2, 0x52, 0xf9, 0xa0, 0xad, 0x9a,
        0xf7, 0xe5,
    ],
};

/// Approved Mainnet verifier metadata for the upgrade and its V1 inclusion.
pub struct MainnetUpgradeProofKeys(RecordSpendExecutionKeys);

impl MainnetUpgradeProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for upgrade and V1 inclusion.
    pub fn from_verifier_bytes(upgrade: &[u8], inclusion_v1: &[u8]) -> Result<Self, ExecError> {
        RecordSpendExecutionKeys::from_verifier_bytes(upgrade, inclusion_v1, &UPGRADE_PIN).map(Self)
    }
}

/// Canonical proof-bearing Mainnet sole-upgrade transaction.
pub struct ProvedUpgradePackage {
    execution_id: Fr,
    execution_wire: Vec<u8>,
}

impl ProvedUpgradePackage {
    pub fn execution_id(&self) -> Fr {
        self.execution_id
    }

    /// The sole-upgrade transaction ID is the execution ID.
    pub fn transaction_id(&self) -> Fr {
        self.execution_id
    }

    pub fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    /// Serialize the proved Execute transaction without a separate fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        execute_transaction_wire(&self.execution_id, &self.execution_wire, None)
    }
}

impl PreparedUpgradePackage {
    /// Minimum unshifted G1 capacity. The authenticated shifted and gamma
    /// powers are supplied separately.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        required_execution_g1_powers(&self.main)
    }
}

fn unique_carrier<T>(carriers: &[(usize, T)], bound: usize) -> Option<&T> {
    let mut matching = carriers.iter().filter(|(candidate, _)| *candidate == bound);
    let (_, carrier) = matching.next()?;
    matching.next().is_none().then_some(carrier)
}

fn check_srs(params: &AleoParams, minimum_g1_powers: usize) -> Result<(), ExecError> {
    if params.powers_g1.len() < minimum_g1_powers
        || params.gamma_powers_g1.len() < HIDING_GAMMA_POWERS
    {
        return Err(ExecError::InvalidLength);
    }

    // The pinned Mainnet indices use these bounds. Require a complete carrier
    // for each bound before preparing the indices or entering the prover.
    let has_shifts = SHIFT_BOUNDS.into_iter().all(|bound| {
        unique_carrier(&params.shifted_powers_g1, bound)
            .is_some_and(|powers| powers.len() == bound + 1)
            && unique_carrier(&params.shifted_gamma_powers_g1, bound)
                .is_some_and(|powers| powers.len() >= HIDING_GAMMA_POWERS)
            && unique_carrier(&params.sonic_verifier_key.negative_shifted_h, bound)
                .is_some_and(|point| point.ct_is_identity() == 0)
    });
    if !has_shifts {
        return Err(ExecError::InvalidLength);
    }
    Ok(())
}

/// Prove a sole upgrade and its V1 inclusion together in Hiding Varuna V3.
///
/// Supply fresh, secret, nonzero root entropy and authenticated Mainnet
/// parameters with the shifted G1, shifted gamma, and negative G2 powers at
/// bounds 65,534, 131,070, 262,142, and 524,286. The function consumes the
/// prepared witnesses inside Rust.
pub fn prove_upgrade(
    package: PreparedUpgradePackage,
    params: &AleoParams,
    keys: &MainnetUpgradeProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedUpgradePackage, ExecError> {
    let seed = proof_seed(
        params.version,
        root_entropy,
        EXECUTION_DOMAIN,
        &package.main.tcm,
    )?;
    check_srs(params, package.required_prover_g1_powers()?)?;
    let execution = prepare_record_spend_execution(
        package.main.circuit,
        [package.inclusion],
        params,
        &keys.0,
        RECORD_SPEND_BATCH_SIZES,
    )?;
    Ok(ProvedUpgradePackage {
        execution_id: package.execution_id,
        execution_wire: execution.prove(package.execution_wire, seed)?,
    })
}
