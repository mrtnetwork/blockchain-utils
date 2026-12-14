//! Version discriminants and canonical public inputs for Orchard verification.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::orchard_halo2::error::OrchardError;
use crate::orchard_halo2::field::PallasFp;
use crate::orchard_halo2::orchard::circuit::OrchardProtocolVersion;

/// Instance limbs per action (single column).
pub const INSTANCE_LIMBS: usize = 10;
/// Instance bytes per action.
pub const INSTANCE_BLOB_LEN: usize = INSTANCE_LIMBS * 32;
/// Proof bytes (k = 11, one action batch).
pub const PROOF_LEN: usize = 4992;

/// Domain parameter (shared by all versions).
pub const CIRCUIT_K: u32 = 11;

/// Wire version discriminant → circuit version.
pub fn parse_version(v: u32) -> Result<OrchardProtocolVersion, OrchardError> {
    match v {
        0 => Ok(OrchardProtocolVersion::InsecureV1),
        1 => Ok(OrchardProtocolVersion::V2),
        2 => Ok(OrchardProtocolVersion::V3),
        _ => Err(OrchardError::InvalidEncoding),
    }
}

/// Flag limb encoding: first byte 0/1, rest zero.
fn flag_limb(flag: bool) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = u8::from(flag);
    b
}

fn fp_le(b: &[u8]) -> Result<PallasFp, OrchardError> {
    let a: &[u8; 32] = b.try_into().map_err(|_| OrchardError::InvalidLength)?;
    PallasFp::from_le_array(a).map_err(OrchardError::from)
}

/// Decode `n * 320` instance bytes into per-action single columns,
/// enforcing the row-9 flag rule for `version`.
pub fn parse_instances(
    bytes: &[u8],
    version: OrchardProtocolVersion,
    disable_cross_address: bool,
) -> Result<Vec<Vec<PallasFp>>, OrchardError> {
    if !bytes.len().is_multiple_of(INSTANCE_BLOB_LEN) || bytes.is_empty() {
        return Err(OrchardError::InvalidLength);
    }
    if disable_cross_address && version != OrchardProtocolVersion::V3 {
        return Err(OrchardError::InvalidEncoding);
    }
    let want_flag = flag_limb(disable_cross_address);
    let mut out = Vec::with_capacity(bytes.len() / INSTANCE_BLOB_LEN);
    for action in bytes.chunks(INSTANCE_BLOB_LEN) {
        let mut col = Vec::with_capacity(INSTANCE_LIMBS);
        for i in 0..INSTANCE_LIMBS {
            col.push(fp_le(&action[i * 32..(i + 1) * 32])?);
        }
        if version == OrchardProtocolVersion::V3 {
            let mut row9 = [0u8; 32];
            row9.copy_from_slice(&action[9 * 32..10 * 32]);
            if row9 != want_flag {
                return Err(OrchardError::InvalidEncoding);
            }
        }
        out.push(col);
    }
    Ok(out)
}
