use anyhow::{ensure, Result};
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

pub fn paths(commitments: [Field<N>; 2], block_height: u32) -> Result<[StatePath<N>; 2]> {
    ensure!(commitments[0] != commitments[1]);
    let transition_leaves = [
        TransitionLeaf::new(2, 3, commitments[0]),
        TransitionLeaf::new(3, 3, commitments[1]),
    ];
    let transition_bits = transition_leaves.map(|leaf| leaf.to_bits_le());
    let mut transition_paths = [path_data(2, 100, 5), path_data(3, 100, 5)];
    for (path, sibling) in transition_paths
        .iter_mut()
        .zip(transition_bits.iter().rev())
    {
        let preimage: Vec<_> = std::iter::once(false)
            .chain(sibling.iter().copied())
            .collect();
        path.1[0] = N::hash_bhp1024(&preimage)?;
    }
    let transition_root = path_root(transition_bits[0].clone(), &transition_paths[0])?;
    ensure!(transition_root == path_root(transition_bits[1].clone(), &transition_paths[1])?);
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
    let block_path = path_data(u64::from(block_height), 500, 32);
    let global_root = path_root(block_hash.to_bits_le(), &block_path)?;
    let local_prefix = *N::merkle_tree_bhp::<5>(&[])?.root();
    let build = |leaf, path: (U64<N>, Vec<Field<N>>)| -> Result<StatePath<N>> {
        let out = StatePath::<N>::from(
            global_root.into(),
            block_path.clone().try_into()?,
            block_hash.into(),
            previous_block.into(),
            header_root,
            header_path.clone().try_into()?,
            header_leaf,
            transactions_path.clone().try_into()?,
            transaction_id.into(),
            transaction_path.clone().try_into()?,
            transaction_leaf,
            transition_root,
            tcm,
            path.try_into()?,
            leaf,
        );
        out.verify(true, local_prefix)?;
        Ok(out)
    };
    let [first, second] = transition_paths;
    Ok([
        build(transition_leaves[0], first)?,
        build(transition_leaves[1], second)?,
    ])
}
