//! Compare the lean verifier key to the one in the checked full parameter object.

use anyhow::{anyhow, ensure, Result};
use bu_groth16::groth16::{codec::ZcashVkBytes, VerifyingKey, ZcashParameters};
use bu_zcash::sapling::{load_published_verifying_key, SaplingParameterKind};

pub(crate) fn lean_key(
    bytes: &[u8],
    kind: SaplingParameterKind,
    full: &ZcashParameters,
) -> Result<VerifyingKey> {
    let lean = load_published_verifying_key(bytes, kind)
        .map_err(|error| anyhow!("published Sapling {kind:?} verifier key: {error:?}"))?;
    let full_key = ZcashVkBytes::encode(&full.verifying_key())
        .map_err(|error| anyhow!("full Sapling {kind:?} verifier key encoding: {error:?}"))?;
    let lean_key = ZcashVkBytes::encode(&lean)
        .map_err(|error| anyhow!("lean Sapling {kind:?} verifier key encoding: {error:?}"))?;
    ensure!(
        lean_key == full_key,
        "Sapling {kind:?} verifier keys differ"
    );
    Ok(lean)
}
