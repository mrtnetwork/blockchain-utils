//! Product Sapling verifying-key loader excerpts for the dev test.
#![forbid(unsafe_code)]

extern crate self as bu_groth16;

// The installed checked parser validates both fixed G1 fields used by the prover.
#[allow(dead_code)]
mod bellman_key;
mod published;

mod groth16 {
    pub use projected_groth16::groth16::{Groth16Error, Groth16Result, VerifyingKey};

    pub mod verify {
        pub use super::{Groth16Error, Groth16Result, VerifyingKey};
    }
}

mod spend {
    pub const SPEND_NUM_PUBLIC: usize = 7;
    pub const OUTPUT_NUM_PUBLIC: usize = 5;
}

mod prover {
    use crate::bellman_key::BellmanVerifyingKey;
    use crate::groth16::{Groth16Result, VerifyingKey};

    /// Load the Bellman verifying-key prefix, skipping the proving queries.
    /// With `checked`, every key point must be finite, on its curve, and in its
    /// prime-order subgroup. Use `checked = false` only for trusted bytes.
    pub fn load_verifying_key(bytes: &[u8], checked: bool) -> Groth16Result<VerifyingKey> {
        let (bvk, _) = BellmanVerifyingKey::decode(bytes, checked)?;
        Ok(bvk.to_verifying_key())
    }
}

pub use published::{
    load_published_verifying_key, load_published_verifying_key_from_reader, SaplingParameterKind,
};
