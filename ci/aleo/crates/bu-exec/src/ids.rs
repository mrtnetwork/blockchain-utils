//! Transition / execution / transaction IDs over BLS12-377
//! `Fr`, at the value level, mirroring the snarkVM ledger
//! semantics (4.12.0):
//!
//! - A transition leaf is `(version: u8 || index: u8 ||
//!   variant: u8 || id: Field)` in LE bits, with version 1
//!   (static) for the ledger input and output variants used here.
//!   Input leaves precede output leaves and use continuous indices.
//! - The transition Merkle tree (`TRANSITION_DEPTH` = 5) is
//!   the BHP Merkle tree (`merkle_tree_bhp`): leaf hasher
//!   BHP1024 over `[false] ++ leaf_bits`, path hasher BHP512
//!   over `[true] ++ left_bits ++ right_bits`, where a field's
//!   LE bits are its 253-bit (`MODULUS_BITS`) representation.
//! - The transition ID is `BHP512((root, tcm).to_bits_le())`.
//! - A transaction leaf is `(variant: u8 || index: u16 ||
//!   id: Field)` in LE bits; execution and fee leaves both
//!   carry variant 1 in the ledger source. The execution ID
//!   is the transaction-depth (5) BHP Merkle root over the
//!   execution leaves, and the transaction ID appends the fee
//!   leaf at index `num_transitions`.
//!
//! Merkle padding follows `MerkleTree::new` exactly: the leaf
//! layer is padded to the next power of two with the path
//! empty hash `hash_children(0, 0)`, a balanced tree is built
//! over that layer, and then the root is repeatedly hashed
//! with the (level-0) empty hash on the right until the full
//! depth is reached. (This is *not* the same as padding the
//! leaf layer all the way to `2^depth`: the escalating empty
//! hashes of a full tree differ from the repeated level-0
//! empty hash used for the padding levels.)

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::bhp::bhp512_hash_value;
use crate::bhp1024::bhp1024_hash_value;
use crate::builder::ExecError;
use crate::transition::{TransitionInput, TransitionOutput};

/// Depth of the transition Merkle tree (`2^5 = 32 =
/// MAX_INPUTS + MAX_OUTPUTS`).
pub const TRANSITION_DEPTH: u8 = 5;
/// Depth of the transaction Merkle tree (`2^5 = 32 =
/// MAX_FUNCTIONS + 1`, the extra leaf being the fee).
pub const TRANSACTION_DEPTH: u8 = 5;

/// Bit width of a field element's LE encoding
/// (`Fr::MODULUS_BITS` for BLS12-377).
const FIELD_BITS: usize = 253;

/// Ledger `Input::Public` variant byte.
pub const INPUT_PUBLIC_VARIANT: u8 = 1;
/// Ledger `Input::Private` variant byte.
pub const INPUT_PRIVATE_VARIANT: u8 = 2;
/// Ledger `Input::Record` and `Output::Record` variant byte.
pub const RECORD_VARIANT: u8 = 3;
/// Ledger `Output::Future` variant byte.
pub const OUTPUT_FUTURE_VARIANT: u8 = 5;
/// Maximum number of inputs in one ledger transition.
pub const MAX_TRANSITION_INPUTS: usize = 16;
/// Maximum number of outputs in one ledger transition.
pub const MAX_TRANSITION_OUTPUTS: usize = 16;
/// Ledger `TransactionLeaf` variant byte for both execution
/// leaves (`new_execution`) and the fee leaf (`new_fee`).
pub const TRANSACTION_LEAF_EXECUTION_VARIANT: u8 = 1;
/// See [`TRANSACTION_LEAF_EXECUTION_VARIANT`].
pub const TRANSACTION_LEAF_FEE_VARIANT: u8 = 1;

/// LE bits (253) of a field element's canonical value — the
/// `Field::write_bits_le` encoding used by the leaf, tuple and
/// path-hash bit layouts.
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

/// Bits of a static (version 1) transition leaf:
/// `version: u8 || index: u8 || variant: u8 || id`, all LE.
pub fn transition_leaf_bits(index: u8, variant: u8, id: &Fr) -> Vec<bool> {
    versioned_transition_leaf_bits(1, index, variant, id)
}

pub(crate) fn versioned_transition_leaf_bits(version: u8, index: u8, variant: u8, id: &Fr) -> Vec<bool> {
    let mut bits = Vec::with_capacity(24 + FIELD_BITS);
    push_bits_le_u8(&mut bits, version);
    push_bits_le_u8(&mut bits, index);
    push_bits_le_u8(&mut bits, variant);
    bits.extend(field_bits_le(id));
    bits
}

/// Bits of a transaction leaf: `variant: u8 || index: u16 ||
/// id`, all LE.
pub fn transaction_leaf_bits(variant: u8, index: u16, id: &Fr) -> Vec<bool> {
    let mut bits = Vec::with_capacity(24 + FIELD_BITS);
    push_bits_le_u8(&mut bits, variant);
    push_bits_le_u16(&mut bits, index);
    bits.extend(field_bits_le(id));
    bits
}

/// Bits of an execution transaction leaf (`variant` 1).
pub fn transaction_leaf_execution_bits(index: u16, id: &Fr) -> Vec<bool> {
    transaction_leaf_bits(TRANSACTION_LEAF_EXECUTION_VARIANT, index, id)
}

/// Bits of the fee transaction leaf (`variant` 1, at the
/// index equal to the number of execution leaves).
pub fn transaction_leaf_fee_bits(index: u16, id: &Fr) -> Vec<bool> {
    transaction_leaf_bits(TRANSACTION_LEAF_FEE_VARIANT, index, id)
}

/// BHP path hash of two child hashes: BHP512 over
/// `[true] ++ left_bits_le ++ right_bits_le` (253 bits each).
pub(crate) fn hash_children(left: &Fr, right: &Fr) -> Fr {
    let mut input = Vec::with_capacity(1 + 2 * FIELD_BITS);
    input.push(true);
    input.extend(field_bits_le(left));
    input.extend(field_bits_le(right));
    bhp512_hash_value(&input)
}

pub(crate) fn hash_leaf(leaf: &[bool]) -> Fr {
    let mut input = Vec::with_capacity(1 + leaf.len());
    input.push(false);
    input.extend(leaf.iter().copied());
    bhp1024_hash_value(&input)
}

/// The path empty hash: `hash_children(0, 0)`.
pub(crate) fn empty_hash() -> Fr {
    hash_children(&Fr::zero(), &Fr::zero())
}

/// The BHP Merkle root over `leaves_bits` at `depth`,
/// replicating snarkVM `MerkleTree::new` with the BHP1024 leaf
/// hasher and BHP512 path hasher (see the module docs for the
/// exact padding rule). Panics if the leaf count exceeds
/// `2^depth`.
pub fn merkle_root_bhp(depth: u8, leaves_bits: &[Vec<bool>]) -> Fr {
    let empty = empty_hash();
    if leaves_bits.is_empty() {
        let mut root = empty;
        for _ in 0..depth {
            root = hash_children(&root, &empty);
        }
        return root;
    }
    // Leaf layer: BHP1024 over `[false] ++ leaf_bits`.
    let mut level: Vec<Fr> = leaves_bits.iter().map(|leaf| hash_leaf(leaf)).collect();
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
    // Pad the leaf layer to the next power of two with the
    // path empty hash.
    while level.len() < max_leaves {
        level.push(empty);
    }
    // Balanced tree over the padded leaf layer.
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            next.push(hash_children(&pair[0], &pair[1]));
        }
        level = next;
    }
    let mut root = level[0];
    // Padding levels: hash the root with the empty hash on
    // the right, `depth - tree_depth` times.
    for _ in tree_depth..depth {
        root = hash_children(&root, &empty);
    }
    root
}

/// Inputs to [`transition_id`]: the input and output IDs of a
/// transition whose inputs are public plaintexts and whose
/// outputs are futures (the shapes produced by
/// `transfer_public` / `fee_public`).
#[derive(Clone, Debug)]
pub struct TransitionIdsInput {
    pub input_ids: Vec<Fr>,
    pub output_ids: Vec<Fr>,
}

/// The transition ID: `BHP512((function_tree_root, tcm))`
/// over LE bits, where the function tree is the depth-5 BHP
/// Merkle tree over the public-input leaves (variant 1,
/// indices `0..num_inputs`) followed by the future-output
/// leaves (variant 5, indices `num_inputs..`).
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
    transition_id_from_leaves(&leaves, tcm)
}

/// Compute a static ledger transition ID for checked input and output arities.
/// Leaves use the public hash, private ciphertext hash, record serial number,
/// record commitment, or future hash carried by the corresponding entry.
pub fn typed_transition_id(
    inputs: &[TransitionInput<'_>],
    outputs: &[TransitionOutput<'_>],
    tcm: &Fr,
) -> Result<Fr, ExecError> {
    check_transition_counts(inputs.len(), outputs.len())?;
    let entries = inputs
        .iter()
        .map(TransitionInput::leaf)
        .chain(outputs.iter().map(TransitionOutput::leaf));
    let leaves = entries
        .enumerate()
        .map(|(index, (variant, id))| {
            let index = u8::try_from(index).map_err(|_| ExecError::InvalidLength)?;
            Ok(transition_leaf_bits(index, variant, id))
        })
        .collect::<Result<Vec<_>, ExecError>>()?;
    Ok(transition_id_from_leaves(&leaves, tcm))
}

pub(crate) fn check_transition_counts(inputs: usize, outputs: usize) -> Result<(), ExecError> {
    if inputs > MAX_TRANSITION_INPUTS || outputs > MAX_TRANSITION_OUTPUTS {
        return Err(ExecError::InvalidLength);
    }
    Ok(())
}

fn transition_id_from_leaves(leaves: &[Vec<bool>], tcm: &Fr) -> Fr {
    let root = merkle_root_bhp(TRANSITION_DEPTH, leaves);
    let mut preimage = field_bits_le(&root);
    preimage.extend(field_bits_le(tcm));
    bhp512_hash_value(&preimage)
}

/// The execution ID: the depth-5 BHP Merkle root over the
/// execution transaction leaves of `transition_ids`.
pub fn execution_id(transition_ids: &[Fr]) -> Fr {
    let leaves: Vec<Vec<bool>> = transition_ids
        .iter()
        .enumerate()
        .map(|(index, id)| transaction_leaf_execution_bits(index as u16, id))
        .collect();
    merkle_root_bhp(TRANSACTION_DEPTH, &leaves)
}

/// The transaction ID: the depth-5 BHP Merkle root over the
/// execution leaves of `transition_ids` plus the fee leaf at
/// index `transition_ids.len()`.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fr_be_hex(s: &str) -> Fr {
        let mut nibbles: Vec<u8> = Vec::new();
        for &ch in s.as_bytes() {
            let v = match ch {
                b'0'..=b'9' => ch - b'0',
                b'a'..=b'f' => ch - b'a' + 10,
                b'A'..=b'F' => ch - b'A' + 10,
                _ => panic!("non-hex character in fixture"),
            };
            nibbles.push(v);
        }
        assert!(!nibbles.is_empty() && nibbles.len() <= 64, "hex width");
        let mut out = [0u8; 32];
        let mut idx = nibbles.len();
        let mut pos = 0usize;
        while idx > 0 {
            let lo = nibbles[idx - 1];
            idx -= 1;
            let hi = if idx > 0 {
                idx -= 1;
                nibbles[idx]
            } else {
                0
            };
            out[31 - pos] = (hi << 4) | lo;
            pos += 1;
        }
        Fr::from_bytes_be(&out).expect("fixture value is canonical in Fr")
    }

    fn hex_be(v: &Fr) -> String {
        let mut buf = [0u8; 32];
        v.to_bytes_be(&mut buf);
        buf.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Fixture IDs from `tests/aleo/vectors/ids_oracle.json` (the
    // decimal `id` fields there, converted to BE hex; the main
    // input ids also appear in that form in the auth fixture).
    // Main (transfer_public) transition.
    const MAIN_INPUT_IDS: [&str; 2] = [
        "0b5d1311bb0f60431a478a02a4a776d34850be261144e9dc4c03aa2f78fecfaa",
        "089b435051fa5691debf7d33b1140cbb45c05d7062bbb2bd745850fe2e1e5bcb",
    ];
    const MAIN_OUTPUT_ID: &str = "01cefbaf26d72c5253d0c6a3ffba35bbfc8b9be667089cfcada6d157b0d33bcc";
    const MAIN_TCM: &str = "0d91827aaf6f9f6062a35abd6a4cc02b2124a0a8064757964a9e72ac84bc1976";
    // Fee (fee_public) transition.
    const FEE_INPUT_IDS: [&str; 3] = [
        "11827009fd2dda7c949fe5186cb7c20c1193b919e225045f78d01c89ed7d4f73",
        "0faa6ed4e598568da429a2e715f3af5ed7a0dd1cf817dcd29c80141eee7a1c1e",
        "094b0410fbf169f67e85dc1a2fef89844fb96d6920b1b10e14fdbe9b9127a196",
    ];
    const FEE_OUTPUT_ID: &str = "02dfa056294f69e8b8715d6f4f3c4f30dff0bea3082441d322e33b52fce752ca";
    const FEE_TCM: &str = "0fccdea5c990c7d70f91b3e6876bbb15bc09565669fdf3f2229a98df5645a7b5";

    fn main_transition() -> TransitionIdsInput {
        TransitionIdsInput {
            input_ids: MAIN_INPUT_IDS.iter().map(|s| fr_be_hex(s)).collect(),
            output_ids: alloc::vec![fr_be_hex(MAIN_OUTPUT_ID)],
        }
    }

    fn fee_transition() -> TransitionIdsInput {
        TransitionIdsInput {
            input_ids: FEE_INPUT_IDS.iter().map(|s| fr_be_hex(s)).collect(),
            output_ids: alloc::vec![fr_be_hex(FEE_OUTPUT_ID)],
        }
    }

    #[test]
    fn transition_id_anchors() {
        let main_id = transition_id(&main_transition(), &fr_be_hex(MAIN_TCM));
        assert_eq!(
            hex_be(&main_id),
            "046411e6435df1efd7ff37ca53deae73d447fe48bb4ca2f3c5838028fe14b8a7",
            "main transition_id"
        );
        let fee_id = transition_id(&fee_transition(), &fr_be_hex(FEE_TCM));
        assert_eq!(
            hex_be(&fee_id),
            "0cd26fd05592b5f25230f340dfbf737d78073838244ed424fdc46f834cea92c2",
            "fee transition_id"
        );
    }

    #[test]
    fn execution_and_transaction_id_anchors() {
        let main_id = fr_be_hex("046411e6435df1efd7ff37ca53deae73d447fe48bb4ca2f3c5838028fe14b8a7");
        let fee_id = fr_be_hex("0cd26fd05592b5f25230f340dfbf737d78073838244ed424fdc46f834cea92c2");

        let exec_id = execution_id(&[main_id]);
        assert_eq!(
            hex_be(&exec_id),
            "0e3fe93b76d82117d911edf4897c3284435ad8c8944c3fd803ab25648e228f1e",
            "execution_id"
        );

        let tx_id = transaction_id(&[main_id], &fee_id);
        assert_eq!(
            hex_be(&tx_id),
            "0e09f963effebf2faa1fad22f82704b4ba366ac7ad29cf299ea6d73b7e18d328",
            "transaction_id"
        );
    }

    #[test]
    fn depths_match_ledger_relations() {
        // 2^TRANSITION_DEPTH = MAX_INPUTS + MAX_OUTPUTS = 16 + 16;
        // 2^TRANSACTION_DEPTH = MAX_FUNCTIONS + 1 = 31 + 1.
        assert_eq!(1u32 << TRANSITION_DEPTH, 32);
        assert_eq!(1u32 << TRANSACTION_DEPTH, 32);
    }

    #[test]
    fn leaf_bit_layouts() {
        // Transition leaf: version(1) || index || variant || id,
        // 8 + 8 + 8 + 253 bits; the first byte (LE byte 0) is the
        // version.
        let id = Fr::from_u64(5);
        let bits = transition_leaf_bits(2, INPUT_PUBLIC_VARIANT, &id);
        assert_eq!(bits.len(), 24 + 253);
        assert_eq!(bits[0], true, "version 1, bit 0");
        assert_eq!(bits[1..8].iter().any(|b| *b), false, "version 1, rest zero");
        assert_eq!(field_bits_le(&id).len(), 253);
        assert_eq!(field_bits_le(&Fr::zero()).iter().any(|b| *b), false);
        // Transaction leaf: variant || index:u16 || id.
        let tx_bits = transaction_leaf_execution_bits(1, &id);
        assert_eq!(tx_bits.len(), 24 + 253);
        // Future output leaf differs from a public input leaf only
        // in the variant byte (bits 16..24) at equal index/id.
        let as_input = transition_leaf_bits(2, INPUT_PUBLIC_VARIANT, &id);
        let as_output = transition_leaf_bits(2, OUTPUT_FUTURE_VARIANT, &id);
        assert_ne!(as_input, as_output);
        assert_eq!(as_input[..16], as_output[..16]);
        assert_eq!(as_input[24..], as_output[24..]);
    }
}
