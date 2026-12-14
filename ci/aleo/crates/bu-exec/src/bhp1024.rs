








use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;

use crate::bhp1024_table::BHP1024_BASES;



pub fn bhp1024_hash_value(bits: &[bool]) -> Fr {
    let bases: Vec<Vec<EdwardsBls12Point>> = BHP1024_BASES
        .iter()
        .map(|window| window.iter().map(|entry| entry.point()).collect())
        .collect();
    let rows: Vec<&[EdwardsBls12Point]> = bases.iter().map(|w| w.as_slice()).collect();
    crate::bhp::bhp_hash_value(
        &crate::bhp::domain_bits_for("AleoBHP1024"),
        &rows,
        8,
        54,
        bits,
    )
}

fn push_bits_le_u16(bits: &mut Vec<bool>, v: u16) {
    for i in 0..16 {
        bits.push((v >> i) & 1 == 1);
    }
}

fn push_bits_le_u8(bits: &mut Vec<bool>, v: u8) {
    for i in 0..8 {
        bits.push((v >> i) & 1 == 1);
    }
}

fn push_bytes_bits_le(bits: &mut Vec<bool>, s: &str) {
    for &byte in s.as_bytes() {
        push_bits_le_u8(bits, byte);
    }
}











pub fn compute_function_id_value(
    network_id: u16,
    program_name: &str,
    program_network: &str,
    function_name: &str,
) -> Fr {
    let (name, network) = match program_name.split_once('.') {
        Some((n, net)) => (n, net),
        None => (program_name, program_network),
    };
    let mut bits: Vec<bool> = Vec::new();
    push_bits_le_u16(&mut bits, network_id);
    push_bits_le_u8(&mut bits, (name.len() * 8) as u8);
    push_bytes_bits_le(&mut bits, name);
    push_bits_le_u8(&mut bits, (network.len() * 8) as u8);
    push_bytes_bits_le(&mut bits, network);
    push_bits_le_u8(&mut bits, (function_name.len() * 8) as u8);
    push_bytes_bits_le(&mut bits, function_name);
    bhp1024_hash_value(&bits)
}
