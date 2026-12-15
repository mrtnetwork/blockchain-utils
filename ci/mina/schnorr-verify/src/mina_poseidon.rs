#[allow(dead_code)]
#[path = "../../step-oracle/src/mina_poseidon/spec_const.rs"]
mod kimchi_constants;
#[path = "legacy_poseidon.rs"]
mod legacy;
#[path = "legacy_poseidon_constants.rs"]
mod legacy_constants;
#[allow(dead_code)]
#[path = "../../step-oracle/src/mina_poseidon/poseidon.rs"]
mod poseidon;

mod spec_const {
    pub use super::kimchi_constants::*;
    pub use super::legacy_constants::*;
}

pub(crate) use legacy::{
    hash_with_prefix_state as legacy_hash_with_prefix_state, LEGACY_MAINNET_PREFIX_STATE,
    LEGACY_NONMAINNET_PREFIX_STATE,
};
pub use poseidon::{Fp, Sponge};
