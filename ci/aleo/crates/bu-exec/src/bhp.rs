//! Generic value-level BHP hash core over BLS12-377 `Fr`,
//! mirroring the snarkVM console `hash_uncompressed` iteration:
//! the input is split into chunks of
//! `num_windows * window_size * 3 - 252` bits; the first
//! iteration's preimage is the domain bits (the domain's byte LE
//! bits zero-padded to 252 - 64 = 188 bits, then reversed)
//! ++ the u64 LE bit length of the input ++ the first chunk;
//! later preimages are the previous digest's `x` LE bits
//! truncated to 252 ++ the next chunk. Each hasher iteration
//! pads the preimage to a multiple of 3 bits and sums, for every
//! chunk present, the lookup term over the window base power
//! `p`: starting at `p`, add `p` if the first bit is set, add
//! `2p` if the second is set, negate if the third is set. The
//! output is the final digest's affine `x`; empty input leaves
//! the identity digest and returns zero.
//!
//! BHP1024 (`bhp1024.rs`) and BHP512 (here) differ only in the
//! domain (`"AleoBHP1024"` / `"AleoBHP512"`), the window count
//! and window size (8x54 / 6x43), and the base table.

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar};
use bu_curves::curve::traits::CurvePoint;

use crate::bhp512_random_base_table::BHP512_RANDOM_BASE;
use crate::bhp512_table::BHP512_BASES;

/// Data bits carried between iterations (`Fr` capacity:
/// `MODULUS_BITS - 1` for BLS12-377 `Fr`, i.e. 253 - 1).
const NUM_DATA_BITS: usize = 252;
/// Bits per lookup chunk.
const CHUNK_SIZE: usize = 3;

/// Domain bits for `domain`: byte LE bits, zero-padded to
/// `NUM_DATA_BITS - 64` = 188 bits, then reversed so the
/// preimage starts with `[0...0 || DOMAIN]`.
pub(crate) fn domain_bits_for(domain: &str) -> Vec<bool> {
    let domain_bits = NUM_DATA_BITS - 64;
    let mut bits: Vec<bool> = Vec::with_capacity(domain_bits);
    for &byte in domain.as_bytes() {
        for i in 0..8 {
            bits.push((byte >> i) & 1 == 1);
        }
    }
    bits.resize(domain_bits, false);
    bits.reverse();
    bits
}

/// LE bits of the low 252 bits of a field element's canonical value.
fn le_bits252(v: &Fr) -> [bool; NUM_DATA_BITS] {
    let mut le = [0u8; 32];
    v.to_bytes_le(&mut le);
    let mut out = [false; NUM_DATA_BITS];
    for (i, out_bit) in out.iter_mut().enumerate() {
        *out_bit = (le[i >> 3] >> (i & 7)) & 1 == 1;
    }
    out
}

/// One hasher iteration over a preimage (see the module docs for
/// the lookup and padding rules; chunks absent from the padded
/// preimage contribute nothing).
fn hasher_value(
    preimage: &[bool],
    bases: &[&[EdwardsBls12Point]],
    num_windows: usize,
    window_size: usize,
) -> EdwardsBls12Point {
    let window_bits = window_size * CHUNK_SIZE;
    let mut padded: Vec<bool> = preimage.to_vec();
    while padded.len() % CHUNK_SIZE != 0 {
        padded.push(false);
    }
    let mut digest = EdwardsBls12Point::identity();
    for w in 0..num_windows {
        let window_start = w * window_bits;
        if window_start >= padded.len() {
            break;
        }
        let window_end = core::cmp::min(window_start + window_bits, padded.len());
        for c in 0..window_size {
            let pos = window_start + CHUNK_SIZE * c;
            if pos >= window_end {
                break;
            }
            let bit = |i: usize| u8::from(padded[pos + i]);
            let p = bases[w][c];
            let double = p.double();
            let term = EdwardsBls12Point::ct_select(bit(0), &double, &p);
            let term = EdwardsBls12Point::ct_select(bit(1), &term.add(&double), &term);
            let term = EdwardsBls12Point::ct_select(bit(2), &term.neg(), &term);
            digest = digest.add(&term);
        }
    }
    digest
}

/// The generic value-level BHP hash: `hash_uncompressed`
/// iteration (see the module docs) over `input`, with the
/// already-constructed `domain_bits` and one base-power row per
/// window in `bases` (`bases.len()` should equal `num_windows`,
/// each row holding `window_size` powers for a hasher of
/// `num_windows * window_size * 3` bits).
pub fn bhp_hash_value(
    domain_bits: &[bool],
    bases: &[&[EdwardsBls12Point]],
    num_windows: usize,
    window_size: usize,
    input: &[bool],
) -> Fr {
    hash_uncompressed_value(domain_bits, bases, num_windows, window_size, input)
        .affine_xy()
        .expect("digest affine")
        .0
}

fn hash_uncompressed_value(
    domain_bits: &[bool],
    bases: &[&[EdwardsBls12Point]],
    num_windows: usize,
    window_size: usize,
    input: &[bool],
) -> EdwardsBls12Point {
    let num_hasher_bits = num_windows * window_size * CHUNK_SIZE;
    let max_input_bits_per_iteration = num_hasher_bits - NUM_DATA_BITS;
    let mut digest = EdwardsBls12Point::identity();
    for (i, chunk) in input.chunks(max_input_bits_per_iteration).enumerate() {
        let mut preimage: Vec<bool> = Vec::with_capacity(num_hasher_bits);
        if i == 0 {
            preimage.extend(domain_bits.iter().copied());
            let len = input.len() as u64;
            for j in 0..64 {
                preimage.push((len >> j) & 1 == 1);
            }
        } else {
            let (x, _y) = digest.affine_xy().expect("digest affine");
            preimage.extend(le_bits252(&x));
        }
        preimage.extend(chunk.iter().copied());
        digest = hasher_value(&preimage, bases, num_windows, window_size);
    }
    digest
}

/// The value-level BHP512 hash of `bits`: domain `"AleoBHP512"`,
/// 6 windows of 43 chunks of 3 bits (774 hasher bits, 522 input
/// bits per iteration), bases from `bhp512_table`.
pub fn bhp512_hash_value(bits: &[bool]) -> Fr {
    bhp512_hash_uncompressed_value(bits)
        .affine_xy()
        .expect("digest affine")
        .0
}

fn bhp512_hash_uncompressed_value(bits: &[bool]) -> EdwardsBls12Point {
    let bases: Vec<Vec<EdwardsBls12Point>> = BHP512_BASES
        .iter()
        .map(|window| window.iter().map(|entry| entry.point()).collect())
        .collect();
    let rows: Vec<&[EdwardsBls12Point]> = bases.iter().map(|w| w.as_slice()).collect();
    hash_uncompressed_value(&domain_bits_for("AleoBHP512"), &rows, 6, 43, bits)
}

/// The value-level BHP512 commitment over the given bits and randomizer.
pub(crate) fn bhp512_commit_value(bits: &[bool], randomizer: &EdwardsBls12Scalar) -> Fr {
    let blinded =
        bhp512_hash_uncompressed_value(bits).add(&BHP512_RANDOM_BASE[0].point().mul(randomizer));
    blinded.affine_xy().expect("commitment affine").0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_be(v: &Fr) -> String {
        let mut buf = [0u8; 32];
        v.to_bytes_be(&mut buf);
        buf.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn bytes_bits_le(bytes: &[u8]) -> Vec<bool> {
        let mut bits = Vec::with_capacity(bytes.len() * 8);
        for &byte in bytes {
            for i in 0..8 {
                bits.push((byte >> i) & 1 == 1);
            }
        }
        bits
    }

    #[test]
    fn bhp512_hash_kats() {
        // Empty input: no iteration, identity digest, field zero.
        let empty = bhp512_hash_value(&[]);
        assert_eq!(empty.ct_eq(&Fr::zero()), 1, "BHP512(empty) must be 0");

        // "abc" bytes (0x61, 0x62, 0x63) as per-byte LE bits.
        let abc = bhp512_hash_value(&bytes_bits_le(b"abc"));
        assert_eq!(
            hex_be(&abc),
            "0f61f22736fbdafa921e83bffe134889a2c08428ce8052fae4793b3ad96262e8",
            "BHP512(abc) KAT"
        );
    }

    #[test]
    fn bhp512_bases_on_curve_and_power_chain() {
        // Every table point satisfies -x^2 + y^2 = 1 + 3021*x^2*y^2,
        // and entry j+1 is entry j doubled four times.
        let neg_one = Fr::zero().sub(&Fr::one());
        let d = Fr::from_u64(3021);
        let one = Fr::one();
        for w in 0..6 {
            for c in 0..43 {
                let entry = &BHP512_BASES[w][c];
                let (x, y) = (entry.x_fr(), entry.y_fr());
                let x2 = x.square();
                let y2 = y.square();
                let lhs = y2.add(&x2.mul(&neg_one));
                let rhs = one.add(&d.mul(&x2).mul(&y2));
                assert_eq!(lhs.ct_eq(&rhs), 1, "base [{w}][{c}] on curve");
                assert_eq!(
                    entry.point().ct_is_identity(),
                    0,
                    "base [{w}][{c}] non-identity"
                );
                if c + 1 < 43 {
                    let next = BHP512_BASES[w][c + 1].point();
                    let stepped = entry.point().double().double().double().double();
                    let (nx, ny) = next.affine_xy().expect("next affine");
                    let (sx, sy) = stepped.affine_xy().expect("stepped affine");
                    assert_eq!(nx.ct_eq(&sx), 1, "power chain x [{w}][{c}]");
                    assert_eq!(ny.ct_eq(&sy), 1, "power chain y [{w}][{c}]");
                }
            }
        }
    }

    #[test]
    fn bhp512_multi_iteration_differs_and_is_deterministic() {
        // Input longer than one 522-bit chunk exercises the
        // digest-feedback iteration (the path-hash inputs of the
        // Merkle trees in `ids.rs` are 507 bits and fit one
        // chunk; this exercises the second-chunk path).
        let bits: Vec<bool> = (0..600).map(|i| i % 7 == 0 || i % 11 == 0).collect();
        let h1 = bhp512_hash_value(&bits);
        let h2 = bhp512_hash_value(&bits);
        assert_eq!(h1.ct_eq(&h2), 1, "hash is deterministic");
        let prefix = bhp512_hash_value(&bits[..522]);
        assert_eq!(h1.ct_eq(&prefix), 0, "second iteration changes the digest");
    }
}
