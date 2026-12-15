//! Global record inclusion shared by Mainnet credits execution packages.

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point};

use crate::builder::{BuiltCircuit, ExecError};
use crate::credits_record::CreditsRecordInputId;
use crate::ids::execution_id;
use crate::inclusion::{build_inclusion_v1, InclusionV1Inputs};
use crate::record_circuit::serial_number_from_gamma_value;
use crate::state_path::StatePathValue;

use super::ledger::{check_assignment, constraint};

/// Mainnet V1 uses the V8 upgrade height plus one.
pub const MAINNET_V1_INCLUSION_HEIGHT: u32 = 9_430_001;

pub(super) const RECORD_SPEND_BATCH_SIZES: &[usize] = &[1, 1];

enum CreditsInclusionPurpose {
    Spend,
    Upgrade,
}

pub(super) struct InclusionWitness {
    path: StatePathValue,
    commitment: Fr,
    gamma: EdwardsBls12Point,
    serial_number: Fr,
    local_root: Fr,
    is_record_block_height_reached: bool,
}

impl InclusionWitness {
    pub(super) fn new(
        path: &StatePathValue,
        expected_global_state_root: &Fr,
        record_id: &CreditsRecordInputId,
    ) -> Result<Self, ExecError> {
        Self::for_purpose(
            path,
            expected_global_state_root,
            record_id,
            CreditsInclusionPurpose::Spend,
        )
    }

    pub(super) fn new_upgrade(
        path: &StatePathValue,
        expected_global_state_root: &Fr,
        record_id: &CreditsRecordInputId,
    ) -> Result<Self, ExecError> {
        Self::for_purpose(
            path,
            expected_global_state_root,
            record_id,
            CreditsInclusionPurpose::Upgrade,
        )
    }

    fn for_purpose(
        path: &StatePathValue,
        expected_global_state_root: &Fr,
        record_id: &CreditsRecordInputId,
        purpose: CreditsInclusionPurpose,
    ) -> Result<Self, ExecError> {
        path.verify_global_record(expected_global_state_root, &record_id.commitment)?;
        let serial = serial_number_from_gamma_value(&record_id.gamma, &record_id.commitment)?;
        constraint(serial.ct_eq(&record_id.serial_number) == 1)?;
        let record_height =
            u32::try_from(path.block_path.leaf_index).map_err(|_| ExecError::InvalidLength)?;
        let is_record_block_height_reached = matches!(purpose, CreditsInclusionPurpose::Spend);
        constraint((record_height >= MAINNET_V1_INCLUSION_HEIGHT) == is_record_block_height_reached)?;
        Ok(Self {
            path: path.clone(),
            commitment: record_id.commitment,
            gamma: record_id.gamma,
            serial_number: record_id.serial_number,
            local_root: execution_id(&[]),
            is_record_block_height_reached,
        })
    }

    pub(super) fn public_inputs(&self) -> [Fr; 6] {
        [
            Fr::one(),
            self.path.global_state_root,
            self.local_root,
            self.serial_number,
            Fr::from_u64(u64::from(self.is_record_block_height_reached)),
            Fr::from_u64(u64::from(MAINNET_V1_INCLUSION_HEIGHT)),
        ]
    }

    pub(super) fn synthesize(&self) -> Result<BuiltCircuit, ExecError> {
        let built = build_inclusion_v1(&InclusionV1Inputs {
            state_path: &self.path,
            commitment: self.commitment,
            gamma: self.gamma,
            serial_number: self.serial_number,
            is_record_block_height_reached: self.is_record_block_height_reached,
            upgrade_block_height: MAINNET_V1_INCLUSION_HEIGHT,
            local_state_root: self.local_root,
            is_global: true,
        })?;
        check_assignment(&built, &self.public_inputs())?;
        Ok(built)
    }

    pub(super) fn global_root(&self) -> Fr {
        self.path.global_state_root
    }
}
