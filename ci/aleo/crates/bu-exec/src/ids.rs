































use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::bhp::bhp512_hash_value;
use crate::bhp1024::bhp1024_hash_value;



pub const TRANSITION_DEPTH: u8 = 5;


pub const TRANSACTION_DEPTH: u8 = 5;



const FIELD_BITS: usize = 253;


pub const INPUT_PUBLIC_VARIANT: u8 = 1;

pub const OUTPUT_FUTURE_VARIANT: u8 = 5;


pub const TRANSACTION_LEAF_EXECUTION_VARIANT: u8 = 1;

pub const TRANSACTION_LEAF_FEE_VARIANT: u8 = 1;




pub fn field_bits_le(v: &Fr) -> Vec<bool> {
    let mut le = [0u8; 32];
    v.to_bytes_le(&mut le);
    let mut out = Vec::with_capacity(FIELD_BITS);
    for i in 0..FIELD_BITS {
        out.push((le[i >> 3] >> (i & 7)) & 1 == 1);
    }
    out
}

fn push_bits_le_u8(bits: &mut Vec<bool>, v: u8) {
    for i in 0..8 {
        bits.push((v >> i) & 1 == 1);
    }
}

fn push_bits_le_u16(bits: &mut Vec<bool>, v: u16) {
    for i in 0..16 {
        bits.push((v >> i) & 1 == 1);
    }
}



pub fn transition_leaf_bits(index: u8, variant: u8, id: &Fr) -> Vec<bool> {
    let mut bits = Vec::with_capacity(24 + FIELD_BITS);
    push_bits_le_u8(&mut bits, 1);
    push_bits_le_u8(&mut bits, index);
    push_bits_le_u8(&mut bits, variant);
    bits.extend(field_bits_le(id));
    bits
}



pub fn transaction_leaf_bits(variant: u8, index: u16, id: &Fr) -> Vec<bool> {
    let mut bits = Vec::with_capacity(24 + FIELD_BITS);
    push_bits_le_u8(&mut bits, variant);
    push_bits_le_u16(&mut bits, index);
    bits.extend(field_bits_le(id));
    bits
}


pub fn transaction_leaf_execution_bits(index: u16, id: &Fr) -> Vec<bool> {
    transaction_leaf_bits(TRANSACTION_LEAF_EXECUTION_VARIANT, index, id)
}



pub fn transaction_leaf_fee_bits(index: u16, id: &Fr) -> Vec<bool> {
    transaction_leaf_bits(TRANSACTION_LEAF_FEE_VARIANT, index, id)
}



fn hash_children(left: &Fr, right: &Fr) -> Fr {
    let mut input = Vec::with_capacity(1 + 2 * FIELD_BITS);
    input.push(true);
    input.extend(field_bits_le(left));
    input.extend(field_bits_le(right));
    bhp512_hash_value(&input)
}


pub(crate) fn empty_hash() -> Fr {
    hash_children(&Fr::zero(), &Fr::zero())
}






pub fn merkle_root_bhp(depth: u8, leaves_bits: &[Vec<bool>]) -> Fr {
    let empty = empty_hash();
    if leaves_bits.is_empty() {
        let mut root = empty;
        for _ in 0..depth {
            root = hash_children(&root, &empty);
        }
        return root;
    }

    let mut level: Vec<Fr> = leaves_bits
        .iter()
        .map(|leaf| {
            let mut input = Vec::with_capacity(1 + leaf.len());
            input.push(false);
            input.extend(leaf.iter().copied());
            bhp1024_hash_value(&input)
        })
        .collect();
    let max_leaves = level.len().next_power_of_two();
    let mut tree_depth: u8 = 0;
    while (1usize << tree_depth) < max_leaves {
        tree_depth += 1;
    }
    assert!(
        tree_depth <= depth,
        "merkle_root_bhp: {n} leaves exceed depth {depth}",
        n = leaves_bits.len()
    );


    while level.len() < max_leaves {
        level.push(empty);
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            next.push(hash_children(&pair[0], &pair[1]));
        }
        level = next;
    }
    let mut root = level[0];


    for _ in tree_depth..depth {
        root = hash_children(&root, &empty);
    }
    root
}





#[derive(Clone, Debug)]
pub struct TransitionIdsInput {
    pub input_ids: Vec<Fr>,
    pub output_ids: Vec<Fr>,
}






pub fn transition_id(input: &TransitionIdsInput, tcm: &Fr) -> Fr {
    let num_inputs = input.input_ids.len();
    let mut leaves: Vec<Vec<bool>> = Vec::with_capacity(num_inputs + input.output_ids.len());
    for (index, id) in input.input_ids.iter().enumerate() {
        leaves.push(transition_leaf_bits(index as u8, INPUT_PUBLIC_VARIANT, id));
    }
    for (index, id) in input.output_ids.iter().enumerate() {
        leaves.push(transition_leaf_bits(
            (num_inputs + index) as u8,
            OUTPUT_FUTURE_VARIANT,
            id,
        ));
    }
    let root = merkle_root_bhp(TRANSITION_DEPTH, &leaves);
    let mut preimage = field_bits_le(&root);
    preimage.extend(field_bits_le(tcm));
    bhp512_hash_value(&preimage)
}



pub fn execution_id(transition_ids: &[Fr]) -> Fr {
    let leaves: Vec<Vec<bool>> = transition_ids
        .iter()
        .enumerate()
        .map(|(index, id)| transaction_leaf_execution_bits(index as u16, id))
        .collect();
    merkle_root_bhp(TRANSACTION_DEPTH, &leaves)
}




pub fn transaction_id(transition_ids: &[Fr], fee_transition_id: &Fr) -> Fr {
    let mut leaves: Vec<Vec<bool>> = transition_ids
        .iter()
        .enumerate()
        .map(|(index, id)| transaction_leaf_execution_bits(index as u16, id))
        .collect();
    leaves.push(transaction_leaf_fee_bits(
        transition_ids.len() as u16,
        fee_transition_id,
    ));
    merkle_root_bhp(TRANSACTION_DEPTH, &leaves)
}
