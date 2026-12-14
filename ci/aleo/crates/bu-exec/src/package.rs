//! Native authorization used by the credits reference comparison.

use bu_curves::curve::edwards_bls12::EdwardsBls12Point;

use crate::builder::ExecError;
use crate::elligator2::hash_to_group_value;
use crate::poseidon::domain_fr_from_bytes;

mod authorization;
pub use authorization::{authorize, authorize_credits, authorize_with_r, AuthorizedTransition, CreditsCall};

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
