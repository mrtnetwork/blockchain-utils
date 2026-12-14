//! BLAKE2s R1CS gadget (Sapling personalizations `Zcashivk` / `Zcash_nf`).

use crate::sapling::boolean::Boolean;
use crate::sapling::cs::{Cs, MultiEq};
use crate::sapling::uint32::UInt32;
use alloc::vec::Vec;

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn mixing_g(
    meq: &mut MultiEq<'_>,
    v: &mut [UInt32; 16],
    idx: (usize, usize, usize, usize),
    x: &UInt32,
    y: &UInt32,
) {
    let (a, b, c, d) = idx;
    let va = v[a].clone();
    let vb = v[b].clone();
    v[a] = UInt32::add_many_eq(meq, &[&va, &vb, x]);
    let vd = v[d].clone();
    let va = v[a].clone();
    v[d] = UInt32::xor(meq.cs(), &vd, &va).rotr(16);
    let vc = v[c].clone();
    let vd = v[d].clone();
    v[c] = UInt32::add_many_eq(meq, &[&vc, &vd]);
    let vb = v[b].clone();
    let vc = v[c].clone();
    v[b] = UInt32::xor(meq.cs(), &vb, &vc).rotr(12);
    let va = v[a].clone();
    let vb = v[b].clone();
    v[a] = UInt32::add_many_eq(meq, &[&va, &vb, y]);
    let vd = v[d].clone();
    let va = v[a].clone();
    v[d] = UInt32::xor(meq.cs(), &vd, &va).rotr(8);
    let vc = v[c].clone();
    let vd = v[d].clone();
    v[c] = UInt32::add_many_eq(meq, &[&vc, &vd]);
    let vb = v[b].clone();
    let vc = v[c].clone();
    v[b] = UInt32::xor(meq.cs(), &vb, &vc).rotr(7);
}

fn compression(cs: &mut Cs, h: &mut [UInt32; 8], m: &[UInt32; 16], t: u64, f: bool) {
    let mut v: [UInt32; 16] = [
        h[0].clone(),
        h[1].clone(),
        h[2].clone(),
        h[3].clone(),
        h[4].clone(),
        h[5].clone(),
        h[6].clone(),
        h[7].clone(),
        UInt32::constant(cs, 0x6A09_E667),
        UInt32::constant(cs, 0xBB67_AE85),
        UInt32::constant(cs, 0x3C6E_F372),
        UInt32::constant(cs, 0xA54F_F53A),
        UInt32::constant(cs, 0x510E_527F),
        UInt32::constant(cs, 0x9B05_688C),
        UInt32::constant(cs, 0x1F83_D9AB),
        UInt32::constant(cs, 0x5BE0_CD19),
    ];
    let t_low = UInt32::constant(cs, t as u32);
    let t_high = UInt32::constant(cs, (t >> 32) as u32);
    let v12 = v[12].clone();
    v[12] = UInt32::xor(cs, &v12, &t_low);
    let v13 = v[13].clone();
    v[13] = UInt32::xor(cs, &v13, &t_high);
    if f {
        let all_ones = UInt32::constant(cs, 0xFFFF_FFFF);
        let v14 = v[14].clone();
        v[14] = UInt32::xor(cs, &v14, &all_ones);
    }
    {
        let mut meq = MultiEq::new(cs);
        for s in &SIGMA {
            mixing_g(&mut meq, &mut v, (0, 4, 8, 12), &m[s[0]], &m[s[1]]);
            mixing_g(&mut meq, &mut v, (1, 5, 9, 13), &m[s[2]], &m[s[3]]);
            mixing_g(&mut meq, &mut v, (2, 6, 10, 14), &m[s[4]], &m[s[5]]);
            mixing_g(&mut meq, &mut v, (3, 7, 11, 15), &m[s[6]], &m[s[7]]);
            mixing_g(&mut meq, &mut v, (0, 5, 10, 15), &m[s[8]], &m[s[9]]);
            mixing_g(&mut meq, &mut v, (1, 6, 11, 12), &m[s[10]], &m[s[11]]);
            mixing_g(&mut meq, &mut v, (2, 7, 8, 13), &m[s[12]], &m[s[13]]);
            mixing_g(&mut meq, &mut v, (3, 4, 9, 14), &m[s[14]], &m[s[15]]);
        }
    } // MultiEq drop flushes packed equalities
    for i in 0..8 {
        let hi = h[i].clone();
        let t1 = UInt32::xor(cs, &hi, &v[i]);
        h[i] = UInt32::xor(cs, &t1, &v[i + 8]);
    }
}

fn read_u32_le(personal: &[u8; 8], off: usize) -> u32 {
    u32::from_le_bytes([
        personal[off],
        personal[off + 1],
        personal[off + 2],
        personal[off + 3],
    ])
}

/// BLAKE2s-256 in-circuit. `input` length must be a multiple of 8 (bit length).
/// `personalization` is 8 bytes (e.g. `b"Zcashivk"` / `b"Zcash_nf"`).
/// Returns 256 output bits (LE within each word, words sequential).
pub fn blake2s_cs(cs: &mut Cs, input: &[Boolean], personalization: &[u8; 8]) -> Vec<Boolean> {
    assert_eq!(
        input.len() % 8,
        0,
        "blake2s input bit length must be multiple of 8"
    );
    let mut h = [
        UInt32::constant(cs, 0x6A09_E667 ^ 0x0101_0000 ^ 32),
        UInt32::constant(cs, 0xBB67_AE85),
        UInt32::constant(cs, 0x3C6E_F372),
        UInt32::constant(cs, 0xA54F_F53A),
        UInt32::constant(cs, 0x510E_527F),
        UInt32::constant(cs, 0x9B05_688C),
        UInt32::constant(cs, 0x1F83_D9AB ^ read_u32_le(personalization, 0)),
        UInt32::constant(cs, 0x5BE0_CD19 ^ read_u32_le(personalization, 4)),
    ];

    let mut blocks: Vec<[UInt32; 16]> = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let end = core::cmp::min(i + 512, input.len());
        let block_bits = &input[i..end];
        let mut words = Vec::with_capacity(16);
        let mut j = 0;
        while j < block_bits.len() {
            let wend = core::cmp::min(j + 32, block_bits.len());
            words.push(UInt32::from_bits_pad(cs, &block_bits[j..wend]));
            j += 32;
        }
        while words.len() < 16 {
            words.push(UInt32::constant(cs, 0));
        }
        let mut arr = [
            words[0].clone(),
            words[1].clone(),
            words[2].clone(),
            words[3].clone(),
            words[4].clone(),
            words[5].clone(),
            words[6].clone(),
            words[7].clone(),
            words[8].clone(),
            words[9].clone(),
            words[10].clone(),
            words[11].clone(),
            words[12].clone(),
            words[13].clone(),
            words[14].clone(),
            words[15].clone(),
        ];
        // silence
        let _ = &mut arr;
        blocks.push([
            words[0].clone(),
            words[1].clone(),
            words[2].clone(),
            words[3].clone(),
            words[4].clone(),
            words[5].clone(),
            words[6].clone(),
            words[7].clone(),
            words[8].clone(),
            words[9].clone(),
            words[10].clone(),
            words[11].clone(),
            words[12].clone(),
            words[13].clone(),
            words[14].clone(),
            words[15].clone(),
        ]);
        i = end;
    }
    if blocks.is_empty() {
        blocks.push([
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
            UInt32::constant(cs, 0),
        ]);
    }

    let n = blocks.len();
    for (bi, block) in blocks.iter().enumerate().take(n.saturating_sub(1)) {
        compression(cs, &mut h, block, ((bi + 1) * 64) as u64, false);
    }
    let t_final = (input.len() / 8) as u64;
    compression(cs, &mut h, &blocks[n - 1], t_final, true);

    let mut out = Vec::with_capacity(256);
    for word in &h {
        out.extend(word.into_bits());
    }
    out
}

pub fn blake2s_zcash_ivk(cs: &mut Cs, input_512_bits: &[Boolean]) -> Vec<Boolean> {
    assert_eq!(input_512_bits.len(), 512);
    blake2s_cs(cs, input_512_bits, b"Zcashivk")
}

pub fn blake2s_zcash_nf(cs: &mut Cs, input_512_bits: &[Boolean]) -> Vec<Boolean> {
    assert_eq!(input_512_bits.len(), 512);
    blake2s_cs(cs, input_512_bits, b"Zcash_nf")
}
