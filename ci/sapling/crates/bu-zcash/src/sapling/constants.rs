//! Sapling circuit fixed generators (`SaplingCircuitConstants` / Zcash GH).
//!
//! Points are the official Sapling bases (same decimals as reference
//! `lib/src/bellman/src/sapling/constants.reference`). They are also recoverable via
//! [`crate::hash::find_group_hash`] with the personalizations below.

use bu_curves::curve::jubjub::{Fe, JubJubPoint};

fn fe_from_be_hex(hex: &str) -> Fe {
    let mut be = [0u8; 32];
    let h = hex.as_bytes();
    debug_assert_eq!(h.len(), 64);
    for i in 0..32 {
        let hi = hex_nibble(h[2 * i]);
        let lo = hex_nibble(h[2 * i + 1]);
        be[i] = (hi << 4) | lo;
    }
    Fe::from_bytes_be(&be).expect("sapling gen Fe")
}

fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

fn point_from_uv_hex(u_hex: &str, v_hex: &str) -> JubJubPoint {
    JubJubPoint::from_affine_coords(fe_from_be_hex(u_hex), fe_from_be_hex(v_hex))
}

/// `cv` value base — GH(`"v"`, `"Zcash_cv"`).
pub fn value_commitment_value_generator() -> JubJubPoint {
    point_from_uv_hex(
        "273f910d9ecc1615d8618ed1d15fef4e9472c89ac043042d36183b2cb4d7ef51",
        "466a7e3a82f67ab1d32294fd89774ad6bc3332d0fa1ccd18a77a81f50667c8d7",
    )
}

/// `cv` randomness base — GH(`"r"`, `"Zcash_cv"`).
pub fn value_commitment_randomness_generator() -> JubJubPoint {
    point_from_uv_hex(
        "6800f4fa0f001cfc7ff6826ad58004b4d1d8da41af03744e3bce3b7793664337",
        "6d81d3a9cb45dedbe6fb2a6e1e22ab50ad46f1b0473b803b3caefab9380b6a8b",
    )
}

/// Proof generation key base `H` — GH(`""`, `"Zcash_H"`).
pub fn proof_generation_key_generator() -> JubJubPoint {
    point_from_uv_hex(
        "1457a50231cde2df704303f1e8906081adf2d038f2fbb8203af2dbefb96e2571",
        "54b6d10718df2a7adec901840f4948cc50df51eaf5a149d2467af9f7e05de8e7",
    )
}

/// Nullifier position base `J` — GH(`""`, `"Zcash_J"`).
pub fn nullifier_position_generator() -> JubJubPoint {
    point_from_uv_hex(
        "2400c2e2e3362644db56b6db8d8075ede81cee09a561229e2ce33921888d30db",
        "61369d5440bf84a5fc9e8a15a096ba8fe155b8e8ffff2e42a3f7fa36c72b0065",
    )
}

/// Spending-key / spend-auth base `G` — GH(`""`, `"Zcash_G"`).
pub fn spending_key_generator() -> JubJubPoint {
    point_from_uv_hex(
        "0926d4f32059c712d418a7ff26753b6ad5b9a7d3ef8e282747bf46920a95a753",
        "57a1019e6de9b67553bb37d0c21cfd056d65674dcedbddbc305632adaaf2b530",
    )
}

/// Note-commitment randomness base — GH(`"r"`, `"Zcash_r_"`).
pub fn note_commitment_randomness_generator() -> JubJubPoint {
    point_from_uv_hex(
        "26eb9f8a9ec72a8ca1409aa1f33bec2cf0919d06ffb1ecdaa5143b34a8e36462",
        "114b7501ad104c57949d77476e262c9596b78beafa9cc44cd4fc6365796c77ac",
    )
}
