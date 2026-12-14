//! Stage-only facade for the unchanged one-argument connector API.

use std::sync::OnceLock;

use baseline_exec::builder::ExecError;
use baseline_exec::program::Program;

pub use baseline_exec::package::{
    prove_private_to_public, prove_public_to_private, prove_transfer_private,
    MainnetPrivateToPublicProofKeys, MainnetPublicToPrivateProofKeys,
    MainnetTransferPrivateProofKeys, PreparedPrivateToPublicPackage,
    PreparedPublicToPrivatePackage, PreparedTransferPrivatePackage, PrivateToPublicPackageInputs,
    PublicToPrivatePackageInputs, TransferPrivatePackageInputs,
};

static CREDITS_PROGRAM: OnceLock<Program> = OnceLock::new();

pub(super) fn install_program(program: Program) -> Result<(), ExecError> {
    CREDITS_PROGRAM
        .set(program)
        .map_err(|_| ExecError::InvalidScope)
}

pub fn prepare_private_to_public(
    inputs: &PrivateToPublicPackageInputs<'_>,
) -> Result<PreparedPrivateToPublicPackage, ExecError> {
    let program = CREDITS_PROGRAM.get().ok_or(ExecError::InvalidScope)?;
    baseline_exec::package::prepare_private_to_public(inputs, program)
}

pub fn prepare_public_to_private(
    inputs: &PublicToPrivatePackageInputs<'_>,
) -> Result<PreparedPublicToPrivatePackage, ExecError> {
    let program = CREDITS_PROGRAM.get().ok_or(ExecError::InvalidScope)?;
    baseline_exec::package::prepare_public_to_private(inputs, program)
}

pub fn prepare_transfer_private(
    inputs: &TransferPrivatePackageInputs<'_>,
) -> Result<PreparedTransferPrivatePackage, ExecError> {
    let program = CREDITS_PROGRAM.get().ok_or(ExecError::InvalidScope)?;
    baseline_exec::package::prepare_transfer_private(inputs, program)
}

pub use baseline_exec::package::{
    prove_join, JoinPackageInputs, MainnetJoinProofKeys, PreparedJoinPackage,
};

pub fn prepare_join(inputs: &JoinPackageInputs<'_>) -> Result<PreparedJoinPackage, ExecError> {
    let program = CREDITS_PROGRAM.get().ok_or(ExecError::InvalidScope)?;
    baseline_exec::package::prepare_join(inputs, program)
}

pub use baseline_exec::package::{
    prepare_split, prove_split, MainnetSplitProofKeys, SplitPackageInputs,
};

pub use baseline_exec::package::{
    prove_public_to_private_with_private_fee, MainnetPublicToPrivateWithPrivateFeeProofKeys,
    PreparedPublicToPrivateWithPrivateFeePackage, PublicToPrivateWithPrivateFeeInputs,
};

pub fn prepare_public_to_private_with_private_fee(
    inputs: &PublicToPrivateWithPrivateFeeInputs<'_>,
) -> Result<PreparedPublicToPrivateWithPrivateFeePackage, ExecError> {
    let program = CREDITS_PROGRAM.get().ok_or(ExecError::InvalidScope)?;
    baseline_exec::package::prepare_public_to_private_with_private_fee(inputs, program)
}

pub use baseline_exec::package::{
    prove_transfer_public, MainnetTransferPublicProofKeys, PreparedTransferPublicPackage,
    TransferPublicPackageInputs,
};

pub fn prepare_transfer_public(
    inputs: &TransferPublicPackageInputs<'_>,
) -> Result<PreparedTransferPublicPackage, ExecError> {
    let program = CREDITS_PROGRAM.get().ok_or(ExecError::InvalidScope)?;
    baseline_exec::package::prepare_transfer_public(inputs, program)
}
