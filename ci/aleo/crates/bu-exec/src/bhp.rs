



















use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;
use bu_curves::curve::traits::CurvePoint;

use crate::bhp512_table::BHP512_BASES;



const NUM_DATA_BITS: usize = 252;

const CHUNK_SIZE: usize = 3;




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


fn le_bits252(v: &Fr) -> [bool; NUM_DATA_BITS] {
    let mut le = [0u8; 32];
    v.to_bytes_le(&mut le);
    let mut out = [false; NUM_DATA_BITS];
    for (i, out_bit) in out.iter_mut().enumerate() {
        *out_bit = (le[i >> 3] >> (i & 7)) & 1 == 1;
    }
    out
}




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
            let bit = |i: usize| pos + i < window_end && padded[pos + i];
            let p = bases[w][c];
            let mut term = p;
            if bit(0) {
                term = term.add(&p);
            }
            if bit(1) {
                term = term.add(&p.double());
            }
            if bit(2) {
                term = term.neg();
            }
            digest = digest.add(&term);
        }
    }
    digest
}







pub fn bhp_hash_value(
    domain_bits: &[bool],
    bases: &[&[EdwardsBls12Point]],
    num_windows: usize,
    window_size: usize,
    input: &[bool],
) -> Fr {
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
    digest.affine_xy().expect("digest affine").0
}




pub fn bhp512_hash_value(bits: &[bool]) -> Fr {
    let bases: Vec<Vec<EdwardsBls12Point>> = BHP512_BASES
        .iter()
        .map(|window| window.iter().map(|entry| entry.point()).collect())
        .collect();
    let rows: Vec<&[EdwardsBls12Point]> = bases.iter().map(|w| w.as_slice()).collect();
    bhp_hash_value(&domain_bits_for("AleoBHP512"), &rows, 6, 43, bits)
}
