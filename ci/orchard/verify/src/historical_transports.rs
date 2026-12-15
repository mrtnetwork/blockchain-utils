//! Public fixture transport and historical verify-only status checks.

use anyhow::{anyhow, ensure, Result};
use bu_halo2::orchard_halo2::bridge::{self, CIRCUIT_BLOB_LEN, INSTANCE_BLOB_LEN};

use super::{native_fixed, wasm_fixed};

pub(crate) fn verify(proof: &[u8], instance: &[u8; INSTANCE_BLOB_LEN]) -> Result<()> {
    let version =
        bridge::parse_version(0).map_err(|error| anyhow!("historical version: {error:?}"))?;
    let mut enabled = [0; 32];
    enabled[0] = 1;
    ensure!(
        instance[224..] == [enabled, enabled, [0; 32]].as_flattened()[..],
        "historical Orchard public flags"
    );

    // Fill the six curve slots with the canonical public randomized key from
    // the authenticated instance. All other fields are synthetic zero values.
    let point = &instance[128..192];
    let mut packet = [0; CIRCUIT_BLOB_LEN];
    for offset in [1028, 1092, 1260, 1356, 1484, 1548] {
        packet[offset..offset + 64].copy_from_slice(point);
    }
    bridge::parse_circuit(&packet, version)
        .map_err(|error| anyhow!("historical test packet codec: {error:?}"))?;

    native_fixed::verify_historical(proof, instance, &packet)?;
    println!("Verified pinned historical Orchard proof and verify-only guard through native C ABI");
    wasm_fixed::verify_historical(proof, instance, &packet)?;
    println!("{}", wasm_fixed::HISTORICAL_MARKER);
    Ok(())
}
