use anyhow::Result;
use snarkvm_console_network::{prelude::ToBits, Network};
use snarkvm_console_program::{Field, HeaderLeaf, StatePath, TransactionLeaf, TransitionLeaf, U64};

use super::N;

fn path_data(index: u64, salt: u64, depth: u64) -> (U64<N>, Vec<Field<N>>) {
    (
        U64::new(index),
        (0..depth).map(|i| Field::from_u64(salt + i)).collect(),
    )
}

fn path_root(bits: Vec<bool>, path: &(U64<N>, Vec<Field<N>>)) -> Result<Field<N>> {
    let mut leaf = vec![false];
    leaf.extend(bits);
    let mut current = N::hash_bhp1024(&leaf)?;
    for (i, sibling) in path.1.iter().enumerate() {
        let (left, right) = if ((*path.0 >> i) & 1) == 0 {
            (current, *sibling)
        } else {
            (*sibling, current)
        };
        let mut preimage = vec![true];
        preimage.extend((left, right).to_bits_le());
        current = N::hash_bhp512(&preimage)?;
    }
    Ok(current)
}

pub fn verified_global_path(commitment: Field<N>, block_height: u32) -> Result<StatePath<N>> {
    let transition_leaf = TransitionLeaf::new(2, 3, commitment);
    let transition_path = path_data(2, 100, 5);
    let transition_root = path_root(transition_leaf.to_bits_le(), &transition_path)?;
    let tcm = Field::from_u64(23);
    let historic_transition_id = N::hash_bhp512(&(transition_root, tcm).to_bits_le())?;
    let transaction_leaf = TransactionLeaf::new_execution(0, historic_transition_id);
    let transaction_path = path_data(0, 200, 5);
    let transaction_id = path_root(transaction_leaf.to_bits_le(), &transaction_path)?;
    let transactions_path = path_data(1, 300, 20);
    let transactions_root = path_root(transaction_id.to_bits_le(), &transactions_path)?;
    let header_leaf = HeaderLeaf::new(1, transactions_root);
    let header_path = path_data(1, 400, 3);
    let header_root = path_root(header_leaf.to_bits_le(), &header_path)?;
    let previous_block = Field::<N>::from_u64(31);
    let block_hash = N::hash_bhp1024(&(previous_block, header_root).to_bits_le())?;
    let blocks_path = path_data(u64::from(block_height), 500, 32);
    let global_root = path_root(block_hash.to_bits_le(), &blocks_path)?;

    let reference_path = StatePath::<N>::from(
        global_root.into(),
        blocks_path.try_into()?,
        block_hash.into(),
        previous_block.into(),
        header_root,
        header_path.try_into()?,
        header_leaf,
        transactions_path.try_into()?,
        transaction_id.into(),
        transaction_path.try_into()?,
        transaction_leaf,
        transition_root,
        tcm,
        transition_path.try_into()?,
        transition_leaf,
    );
    reference_path.verify(true, *N::merkle_tree_bhp::<5>(&[])?.root())?;
    Ok(reference_path)
}
