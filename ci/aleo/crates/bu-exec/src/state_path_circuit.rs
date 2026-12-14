

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::bhp_circuit::{bhp1024_hash_circuit_field, bhp512_hash_circuit_field};
use crate::builder::{acc_from_bits_le, Builder, CBool, CField, ExecError};
use crate::state_path::{
    validate_path, MerklePathValue, StatePathValue, BLOCKS_DEPTH, HEADER_DEPTH, TRANSACTIONS_DEPTH,
    TRANSACTION_DEPTH, TRANSITION_DEPTH,
};
use crate::values::CU64;


struct CMerklePath {
    leaf_index: CU64,
    siblings: Vec<CField>,
}

impl CMerklePath {

    fn inject(b: &mut Builder, value: &MerklePathValue) -> Result<Self, ExecError> {
        let leaf_index = CU64::new_private(b, value.leaf_index)?;
        let siblings = value.path.iter().map(|node| b.new_private(*node)).collect();
        Ok(Self {
            leaf_index,
            siblings,
        })
    }


    #[must_use = "the returned circuit boolean must be checked"]
    fn verify(
        &self,
        b: &mut Builder,
        root: &CField,
        leaf_bits: &[CBool],
    ) -> Result<CBool, ExecError> {
        let mut preimage = Vec::with_capacity(1 + leaf_bits.len());
        preimage.push(b.const_bool(false));
        preimage.extend_from_slice(leaf_bits);
        let mut current = bhp1024_hash_circuit_field(b, &preimage)?;

        let index_bits = self.leaf_index.to_bits_le();
        for (index_bit, sibling) in index_bits.iter().zip(&self.siblings) {
            let is_left = index_bit.not();
            let left = b.select(&is_left, &current, sibling)?;
            let right = b.select(&is_left, sibling, &current)?;

            preimage.clear();
            preimage.push(b.const_bool(true));
            preimage.extend(b.field_to_bits_le(&left)?);
            preimage.extend(b.field_to_bits_le(&right)?);
            current = bhp512_hash_circuit_field(b, &preimage)?;
        }

        b.is_equal(root, &current)
    }
}


struct CLeaf {
    prefix_bits: Vec<CBool>,
    id: CField,
}

impl CLeaf {
    fn new_private(b: &mut Builder, prefix: &[u8], id: Fr) -> Result<Self, ExecError> {
        let mut prefix_bits = Vec::with_capacity(prefix.len() * 8);
        for byte in prefix {
            for bit in 0..8 {
                prefix_bits.push(b.new_private_bool((byte >> bit) & 1 == 1)?);
            }
        }
        Ok(Self {
            prefix_bits,
            id: b.new_private(id),
        })
    }

    fn to_bits_le(&self, b: &mut Builder) -> Result<Vec<CBool>, ExecError> {
        let mut bits = self.prefix_bits.clone();
        bits.extend(b.field_to_bits_le(&self.id)?);
        Ok(bits)
    }

    fn byte_equals(&self, b: &mut Builder, index: usize, value: u8) -> Result<CBool, ExecError> {
        let offset = index * 8;
        let byte = acc_from_bits_le(&self.prefix_bits[offset..offset + 8]);
        b.is_equal(&byte, &b.constant(Fr::from_u64(u64::from(value))))
    }
}


pub struct CStatePath {
    global_state_root: CField,
    block_path: CMerklePath,
    block_hash: CField,
    previous_block_hash: CField,
    header_root: CField,
    header_path: CMerklePath,
    header_leaf: CLeaf,
    transactions_path: CMerklePath,
    transaction_id: CField,
    transaction_path: CMerklePath,
    transaction_leaf: CLeaf,
    transition_root: CField,
    tcm: CField,
    transition_path: CMerklePath,
    transition_leaf: CLeaf,
}

impl CStatePath {

    pub fn new(b: &mut Builder, value: &StatePathValue) -> Result<Self, ExecError> {

        validate_path(&value.block_path, BLOCKS_DEPTH)?;
        validate_path(&value.header_path, HEADER_DEPTH)?;
        validate_path(&value.transactions_path, TRANSACTIONS_DEPTH)?;
        validate_path(&value.transaction_path, TRANSACTION_DEPTH)?;
        validate_path(&value.transition_path, TRANSITION_DEPTH)?;
        value.transition_leaf.validate()?;

        let header = &value.header_leaf;
        let transaction = &value.transaction_leaf;
        let transition = &value.transition_leaf;
        let [transaction_index_lo, transaction_index_hi] = transaction.index.to_le_bytes();
        Ok(Self {
            global_state_root: b.new_public(value.global_state_root),
            block_path: CMerklePath::inject(b, &value.block_path)?,
            block_hash: b.new_private(value.block_hash),
            previous_block_hash: b.new_private(value.previous_block_hash),
            header_root: b.new_private(value.header_root),
            header_path: CMerklePath::inject(b, &value.header_path)?,
            header_leaf: CLeaf::new_private(b, &[header.index], header.id)?,
            transactions_path: CMerklePath::inject(b, &value.transactions_path)?,
            transaction_id: b.new_private(value.transaction_id),
            transaction_path: CMerklePath::inject(b, &value.transaction_path)?,
            transaction_leaf: CLeaf::new_private(
                b,
                &[
                    transaction.variant,
                    transaction_index_lo,
                    transaction_index_hi,
                ],
                transaction.id,
            )?,
            transition_root: b.new_private(value.transition_root),
            tcm: b.new_private(value.tcm),
            transition_path: CMerklePath::inject(b, &value.transition_path)?,
            transition_leaf: CLeaf::new_private(
                b,
                &[transition.version, transition.index, transition.variant],
                transition.id,
            )?,
        })
    }

    pub fn block_leaf_index(&self) -> &CU64 {
        &self.block_path.leaf_index
    }

    pub fn transition_leaf_id(&self) -> &CField {
        &self.transition_leaf.id
    }


    #[must_use = "the returned circuit boolean must be checked"]
    pub fn verify(
        &self,
        b: &mut Builder,
        is_global: &CBool,
        local_state_root: &CField,
    ) -> Result<CBool, ExecError> {
        let transition_bits = self.transition_leaf.to_bits_le(b)?;
        let check_transition_path =
            self.transition_path
                .verify(b, &self.transition_root, &transition_bits)?;
        let check_record_variant = self.transition_leaf.byte_equals(b, 2, 3)?;
        let check_transition_path = b.bool_and(&check_transition_path, &check_record_variant)?;

        let mut transition_preimage = b.field_to_bits_le(&self.transition_root)?;
        transition_preimage.extend(b.field_to_bits_le(&self.tcm)?);
        let transition_id = bhp512_hash_circuit_field(b, &transition_preimage)?;
        let check_transaction_leaf = b.is_equal(&transition_id, &self.transaction_leaf.id)?;

        let transaction_bits = self.transaction_leaf.to_bits_le(b)?;
        let check_transaction_path =
            self.transaction_path
                .verify(b, &self.transaction_id, &transaction_bits)?;
        let check_execution_variant = self.transaction_leaf.byte_equals(b, 0, 1)?;
        let check_transaction_path =
            b.bool_and(&check_transaction_path, &check_execution_variant)?;

        let transaction_id_bits = b.field_to_bits_le(&self.transaction_id)?;
        let check_transactions_path =
            self.transactions_path
                .verify(b, &self.header_leaf.id, &transaction_id_bits)?;

        let header_bits = self.header_leaf.to_bits_le(b)?;
        let check_header_path = self
            .header_path
            .verify(b, &self.header_root, &header_bits)?;
        let check_header_index = self.header_leaf.byte_equals(b, 0, 1)?;
        let check_header_path = b.bool_and(&check_header_path, &check_header_index)?;

        let mut block_preimage = b.field_to_bits_le(&self.previous_block_hash)?;
        block_preimage.extend(b.field_to_bits_le(&self.header_root)?);
        let block_hash = bhp1024_hash_circuit_field(b, &block_preimage)?;
        let check_block_hash = b.is_equal(&block_hash, &self.block_hash)?;

        let block_bits = b.field_to_bits_le(&self.block_hash)?;
        let check_state_root = self
            .block_path
            .verify(b, &self.global_state_root, &block_bits)?;

        let check_common = b.bool_and(&check_transition_path, &check_transaction_path)?;
        let check_common = b.bool_and(&check_common, &check_transaction_leaf)?;

        let check_local_root = b.is_equal(local_state_root, &self.transaction_id)?;
        let check_local = b.bool_and(&check_common, &check_local_root)?;
        let check_global = b.bool_and(&check_common, &check_transactions_path)?;
        let check_global = b.bool_and(&check_global, &check_header_path)?;
        let check_global = b.bool_and(&check_global, &check_block_hash)?;
        let check_global = b.bool_and(&check_global, &check_state_root)?;
        b.bool_select(is_global, &check_global, &check_local)
    }
}
