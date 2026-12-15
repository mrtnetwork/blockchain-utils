//! Native authorization used by the credits reference comparison.

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point};

use crate::builder::ExecError;
use crate::elligator2::hash_to_group_value;
use crate::poseidon::domain_fr_from_bytes;
use crate::request::{CInputValue, RequestInputs};

mod authorization;
mod inclusion;
mod join;
mod ledger;
mod private_to_public;
mod proving;
mod public_to_private;
mod split;
mod transfer_private;
mod transfer_public;
mod upgrade;

pub use join::{
    prepare_join, prove_join, JoinPackageInputs, MainnetJoinProofKeys, PreparedJoinPackage,
    ProvedJoinPackage,
};
pub use private_to_public::{
    prepare_private_to_public, prove_private_to_public, MainnetPrivateToPublicProofKeys,
    PreparedPrivateToPublicPackage, PrivateToPublicPackageInputs, ProvedPrivateToPublicPackage,
};
pub use public_to_private::{
    prepare_public_to_private, prepare_public_to_private_with_private_fee, prove_public_to_private,
    prove_public_to_private_with_private_fee, MainnetPublicToPrivateProofKeys,
    MainnetPublicToPrivateWithPrivateFeeProofKeys, PreparedPublicToPrivatePackage,
    PreparedPublicToPrivateWithPrivateFeePackage, ProvedPublicToPrivatePackage,
    ProvedPublicToPrivateWithPrivateFeePackage, PublicToPrivatePackageInputs,
    PublicToPrivateWithPrivateFeeInputs,
};
pub use authorization::{authorize, authorize_credits, authorize_with_r, AuthorizedTransition, CreditsCall};

pub use split::{
    prepare_split, prove_split, MainnetSplitProofKeys, PreparedSplitPackage, ProvedSplitPackage,
    SplitPackageInputs,
};
pub use transfer_private::{
    prepare_transfer_private, prove_transfer_private, MainnetTransferPrivateProofKeys,
    PreparedTransferPrivatePackage, ProvedTransferPrivatePackage, TransferPrivatePackageInputs,
};
pub use transfer_public::{
    prepare_transfer_public, prove_transfer_public, MainnetTransferPublicProofKeys,
    PreparedTransferPublicPackage, ProvedTransferPublicPackage, TransferPublicPackageInputs,
};
pub use upgrade::{
    prepare_upgrade, prove_upgrade, MainnetUpgradeProofKeys, PreparedUpgradePackage,
    ProvedUpgradePackage, UpgradePackageInputs,
};

/// The program address point (`ProgramID::to_address`):
/// `HashToGroup_PSD4(name || network)`, i.e. the sum of the two
/// Elligator2 encodings of the Poseidon4 `HashMany(_, 2)` outputs
/// under the network domain.
fn program_parent_point(program_id: &str) -> Result<EdwardsBls12Point, ExecError> {
    let (name, network) = program_id.split_once('.').ok_or(ExecError::InvalidLength)?;
    let inputs = [
        domain_fr_from_bytes(name.as_bytes()),
        domain_fr_from_bytes(network.as_bytes()),
    ];
    hash_to_group_value::<4>(&inputs)
}

fn request_inputs(
    parent: &EdwardsBls12Point,
    auth: &AuthorizedTransition,
    inputs: &[CInputValue],
    function_id: &Fr,
) -> RequestInputs {
    RequestInputs {
        signer: auth.signer,
        parent: *parent,
        tpk: auth.tpk,
        inputs: inputs.to_vec(),
        input_ids: auth.input_ids.clone(),
        challenge: auth.challenge,
        response: auth.response,
        pk_sig: auth.pk_sig,
        pr_sig: auth.pr_sig,
        sk_tag: auth.sk_tag,
        tvk: auth.tvk,
        tcm: auth.tcm,
        scm: auth.scm,
        is_root: true,
        function_id: *function_id,
    }
}
