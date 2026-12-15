































use alloc::string::String;
use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::bech32m;
#[cfg(test)]
use crate::bhp::bhp512_hash_value;
use crate::bhp::bhp512_hash_value;
use crate::bhp1024::bhp1024_hash_value;
use crate::builder::ExecError;
use crate::ids::{
    empty_hash, field_bits_le, hash_children, hash_leaf, merkle_root_bhp, transaction_leaf_bits,
    versioned_transition_leaf_bits, RECORD_VARIANT, TRANSACTION_LEAF_EXECUTION_VARIANT,
};


pub const BLOCKS_DEPTH: u8 = 32;

pub const HEADER_DEPTH: u8 = 3;

pub const TRANSACTIONS_DEPTH: u8 = 20;


pub const TRANSACTION_DEPTH: u8 = 5;


pub const TRANSITION_DEPTH: u8 = 5;


pub const STATE_PATH_HRP: &str = "path";

pub const STATE_PATH_VERSION: u8 = 1;
/// Exact byte width of the version 1 binary state path.
pub const STATE_PATH_WIRE_BYTES: usize = 2448;

fn fr_eq(a: &Fr, b: &Fr) -> bool {
    a.ct_eq(b) == 1
}


#[derive(Clone, Debug)]
pub struct MerklePathValue {
    pub leaf_index: u64,
    pub path: Vec<Fr>,
}

impl PartialEq for MerklePathValue {
    fn eq(&self, other: &Self) -> bool {
        self.leaf_index == other.leaf_index
            && self.path.len() == other.path.len()
            && self.path.iter().zip(&other.path).all(|(a, b)| fr_eq(a, b))
    }
}
impl Eq for MerklePathValue {}


#[derive(Clone, Copy, Debug)]
pub struct HeaderLeafValue {
    pub index: u8,
    pub id: Fr,
}

impl PartialEq for HeaderLeafValue {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && fr_eq(&self.id, &other.id)
    }
}
impl Eq for HeaderLeafValue {}


#[derive(Clone, Copy, Debug)]
pub struct TransactionLeafValue {
    pub variant: u8,
    pub index: u16,
    pub id: Fr,
}

impl PartialEq for TransactionLeafValue {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant && self.index == other.index && fr_eq(&self.id, &other.id)
    }
}
impl Eq for TransactionLeafValue {}





#[derive(Clone, Copy, Debug)]
pub struct TransitionLeafValue {
    pub version: u8,
    pub index: u8,
    pub variant: u8,
    pub id: Fr,
}

impl TransitionLeafValue {
    pub(crate) fn validate(&self) -> Result<(), ExecError> {
        match self.version {
            1 => Ok(()),
            2 if matches!(self.variant, 3 | 4) => Ok(()),
            _ => Err(ExecError::Parse),
        }
    }


    pub const fn new_static(index: u8, variant: u8, id: Fr) -> Self {
        Self {
            version: 1,
            index,
            variant,
            id,
        }
    }
}

impl PartialEq for TransitionLeafValue {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.index == other.index
            && self.variant == other.variant
            && fr_eq(&self.id, &other.id)
    }
}
impl Eq for TransitionLeafValue {}


#[derive(Clone, Debug)]
pub struct StatePathValue {
    pub global_state_root: Fr,
    pub block_path: MerklePathValue,
    pub block_hash: Fr,
    pub previous_block_hash: Fr,
    pub header_root: Fr,
    pub header_path: MerklePathValue,
    pub header_leaf: HeaderLeafValue,
    pub transactions_path: MerklePathValue,
    pub transaction_id: Fr,
    pub transaction_path: MerklePathValue,
    pub transaction_leaf: TransactionLeafValue,
    pub transition_root: Fr,
    pub tcm: Fr,
    pub transition_path: MerklePathValue,
    pub transition_leaf: TransitionLeafValue,
}

impl PartialEq for StatePathValue {
    fn eq(&self, other: &Self) -> bool {
        fr_eq(&self.global_state_root, &other.global_state_root)
            && self.block_path == other.block_path
            && fr_eq(&self.block_hash, &other.block_hash)
            && fr_eq(&self.previous_block_hash, &other.previous_block_hash)
            && fr_eq(&self.header_root, &other.header_root)
            && self.header_path == other.header_path
            && self.header_leaf == other.header_leaf
            && self.transactions_path == other.transactions_path
            && fr_eq(&self.transaction_id, &other.transaction_id)
            && self.transaction_path == other.transaction_path
            && self.transaction_leaf == other.transaction_leaf
            && fr_eq(&self.transition_root, &other.transition_root)
            && fr_eq(&self.tcm, &other.tcm)
            && self.transition_path == other.transition_path
            && self.transition_leaf == other.transition_leaf
    }
}
impl Eq for StatePathValue {}





pub fn singleton_merkle_path(depth: u8) -> MerklePathValue {
    MerklePathValue {
        leaf_index: 0,
        path: alloc::vec![empty_hash(); depth as usize],
    }
}

pub(crate) fn validate_path(path: &MerklePathValue, depth: u8) -> Result<(), ExecError> {
    if !(1..=64).contains(&depth)
        || path.path.len() != depth as usize
        || u128::from(path.leaf_index) >= (1u128 << depth)
    {
        return Err(ExecError::Parse);
    }
    Ok(())
}

fn push_fr(out: &mut Vec<u8>, v: &Fr) {
    let mut buf = [0u8; 32];
    v.to_bytes_le(&mut buf);
    out.extend_from_slice(&buf);
}

fn push_path(out: &mut Vec<u8>, path: &MerklePathValue) {
    out.extend_from_slice(&path.leaf_index.to_le_bytes());
    for sibling in &path.path {
        push_fr(out, sibling);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ExecError> {
        if self.buf.len() - self.pos < n {
            return Err(ExecError::Parse);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, ExecError> {
        Ok(self.take(1)?[0])
    }
    fn u16_le(&mut self) -> Result<u16, ExecError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u64_le(&mut self) -> Result<u64, ExecError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn fr(&mut self) -> Result<Fr, ExecError> {
        let b = self.take(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(b);
        Fr::from_bytes_le(&arr).map_err(|_| ExecError::Parse)
    }
    fn path(&mut self, depth: u8) -> Result<MerklePathValue, ExecError> {
        let leaf_index = self.u64_le()?;
        let mut path = Vec::with_capacity(depth as usize);
        for _ in 0..depth {
            path.push(self.fr()?);
        }
        let value = MerklePathValue { leaf_index, path };

        validate_path(&value, depth)?;
        Ok(value)
    }
    fn header_leaf(&mut self) -> Result<HeaderLeafValue, ExecError> {
        Ok(HeaderLeafValue {
            index: self.u8()?,
            id: self.fr()?,
        })
    }
    fn transaction_leaf(&mut self) -> Result<TransactionLeafValue, ExecError> {
        Ok(TransactionLeafValue {
            variant: self.u8()?,
            index: self.u16_le()?,
            id: self.fr()?,
        })
    }
    fn transition_leaf(&mut self) -> Result<TransitionLeafValue, ExecError> {
        let leaf = TransitionLeafValue {
            version: self.u8()?,
            index: self.u8()?,
            variant: self.u8()?,
            id: self.fr()?,
        };
        leaf.validate()?;
        Ok(leaf)
    }
}

fn header_leaf_bits(leaf: &HeaderLeafValue) -> Vec<bool> {
    let mut bits = Vec::with_capacity(8 + 253);
    for i in 0..8 {
        bits.push((leaf.index >> i) & 1 == 1);
    }
    bits.extend(field_bits_le(&leaf.id));
    bits
}

fn transition_leaf_bits_for(leaf: &TransitionLeafValue) -> Vec<bool> {
    versioned_transition_leaf_bits(leaf.version, leaf.index, leaf.variant, &leaf.id)
}

fn check_path(
    path: &MerklePathValue,
    depth: u8,
    leaf: &[bool],
    root: &Fr,
) -> Result<(), ExecError> {
    validate_path(path, depth)?;
    let mut current = hash_leaf(leaf);
    for (level, sibling) in path.path.iter().enumerate() {
        current = if path.leaf_index >> level & 1 == 0 {
            hash_children(&current, sibling)
        } else {
            hash_children(sibling, &current)
        };
    }
    if fr_eq(&current, root) {
        Ok(())
    } else {
        Err(ExecError::ConstraintUnsatisfied)
    }
}

impl StatePathValue {
    /// Authenticate the record commitment against the independently supplied
    /// global root before preparing a global inclusion witness.
    pub(crate) fn verify_global_record(&self, root: &Fr, commitment: &Fr) -> Result<(), ExecError> {
        self.transition_leaf.validate()?;
        if root.is_zero()
            || !fr_eq(root, &self.global_state_root)
            || !fr_eq(commitment, &self.transition_leaf.id)
            || self.transition_leaf.variant != RECORD_VARIANT
            || self.transaction_leaf.variant != TRANSACTION_LEAF_EXECUTION_VARIANT
            || self.header_leaf.index != 1
            || self.transition_path.leaf_index != u64::from(self.transition_leaf.index)
            || self.transaction_path.leaf_index != u64::from(self.transaction_leaf.index)
            || self.header_path.leaf_index != u64::from(self.header_leaf.index)
        {
            return Err(ExecError::ConstraintUnsatisfied);
        }

        let mut transition_preimage = field_bits_le(&self.transition_root);
        transition_preimage.extend(field_bits_le(&self.tcm));
        let transition_id = bhp512_hash_value(&transition_preimage);
        let mut block_preimage = field_bits_le(&self.previous_block_hash);
        block_preimage.extend(field_bits_le(&self.header_root));
        let block_hash = bhp1024_hash_value(&block_preimage);
        if !fr_eq(&transition_id, &self.transaction_leaf.id)
            || !fr_eq(&block_hash, &self.block_hash)
        {
            return Err(ExecError::ConstraintUnsatisfied);
        }

        check_path(
            &self.transition_path,
            TRANSITION_DEPTH,
            &transition_leaf_bits_for(&self.transition_leaf),
            &self.transition_root,
        )?;
        check_path(
            &self.transaction_path,
            TRANSACTION_DEPTH,
            &transaction_leaf_bits(
                self.transaction_leaf.variant,
                self.transaction_leaf.index,
                &transition_id,
            ),
            &self.transaction_id,
        )?;
        check_path(
            &self.transactions_path,
            TRANSACTIONS_DEPTH,
            &field_bits_le(&self.transaction_id),
            &self.header_leaf.id,
        )?;
        check_path(
            &self.header_path,
            HEADER_DEPTH,
            &header_leaf_bits(&self.header_leaf),
            &self.header_root,
        )?;
        check_path(
            &self.block_path,
            BLOCKS_DEPTH,
            &field_bits_le(&block_hash),
            root,
        )
    }


    pub fn to_bytes_le(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATE_PATH_WIRE_BYTES);
        out.push(STATE_PATH_VERSION);
        push_fr(&mut out, &self.global_state_root);
        push_path(&mut out, &self.block_path);
        push_fr(&mut out, &self.block_hash);
        push_fr(&mut out, &self.previous_block_hash);
        push_fr(&mut out, &self.header_root);
        push_path(&mut out, &self.header_path);
        out.push(self.header_leaf.index);
        push_fr(&mut out, &self.header_leaf.id);
        push_path(&mut out, &self.transactions_path);
        push_fr(&mut out, &self.transaction_id);
        push_path(&mut out, &self.transaction_path);
        out.push(self.transaction_leaf.variant);
        out.extend_from_slice(&self.transaction_leaf.index.to_le_bytes());
        push_fr(&mut out, &self.transaction_leaf.id);
        push_fr(&mut out, &self.transition_root);
        push_fr(&mut out, &self.tcm);
        push_path(&mut out, &self.transition_path);
        out.push(self.transition_leaf.version);
        out.push(self.transition_leaf.index);
        out.push(self.transition_leaf.variant);
        push_fr(&mut out, &self.transition_leaf.id);
        out
    }





    pub fn from_bytes_le(bytes: &[u8]) -> Result<Self, ExecError> {
        let mut reader = Reader { buf: bytes, pos: 0 };
        if reader.u8()? != STATE_PATH_VERSION {
            return Err(ExecError::Parse);
        }
        let value = Self {
            global_state_root: reader.fr()?,
            block_path: reader.path(BLOCKS_DEPTH)?,
            block_hash: reader.fr()?,
            previous_block_hash: reader.fr()?,
            header_root: reader.fr()?,
            header_path: reader.path(HEADER_DEPTH)?,
            header_leaf: reader.header_leaf()?,
            transactions_path: reader.path(TRANSACTIONS_DEPTH)?,
            transaction_id: reader.fr()?,
            transaction_path: reader.path(TRANSACTION_DEPTH)?,
            transaction_leaf: reader.transaction_leaf()?,
            transition_root: reader.fr()?,
            tcm: reader.fr()?,
            transition_path: reader.path(TRANSITION_DEPTH)?,
            transition_leaf: reader.transition_leaf()?,
        };
        if reader.pos != bytes.len() {
            return Err(ExecError::Parse);
        }
        Ok(value)
    }



    pub fn to_string_path(&self) -> String {


        bech32m::encode(STATE_PATH_HRP, &self.to_bytes_le()).expect("valid hrp")
    }



    pub fn from_string_path(s: &str) -> Result<Self, ExecError> {
        let (hrp, data) = bech32m::decode(s)?;
        if hrp != STATE_PATH_HRP || data.is_empty() {
            return Err(ExecError::Parse);
        }
        Self::from_bytes_le(&data)
    }







    #[allow(clippy::too_many_arguments)]
    pub fn new_local(
        global_state_root: Fr,
        local_state_root: Fr,
        transaction_path: MerklePathValue,
        transaction_leaf: TransactionLeafValue,
        transition_root: Fr,
        tcm: Fr,
        transition_path: MerklePathValue,
        transition_leaf: TransitionLeafValue,
    ) -> Result<Self, ExecError> {
        validate_path(&transaction_path, TRANSACTION_DEPTH)?;
        validate_path(&transition_path, TRANSITION_DEPTH)?;

        let local_bits = field_bits_le(&local_state_root);
        let transactions_root = merkle_root_bhp(TRANSACTIONS_DEPTH, &[local_bits]);
        let transactions_path = singleton_merkle_path(TRANSACTIONS_DEPTH);

        let header_leaf = HeaderLeafValue {
            index: 0,
            id: transactions_root,
        };
        let header_root = merkle_root_bhp(HEADER_DEPTH, &[header_leaf_bits(&header_leaf)]);
        let header_path = singleton_merkle_path(HEADER_DEPTH);

        let block_path = singleton_merkle_path(BLOCKS_DEPTH);

        Ok(Self {
            global_state_root,
            block_path,
            block_hash: Fr::zero(),
            previous_block_hash: Fr::zero(),
            header_root,
            header_path,
            header_leaf,
            transactions_path,
            transaction_id: local_state_root,
            transaction_path,
            transaction_leaf,
            transition_root,
            tcm,
            transition_path,
            transition_leaf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::transaction_leaf_bits;

    fn sample_global() -> StatePathValue {
        use crate::bhp1024::bhp1024_hash_value;

        let mut value = sample_local();
        let filler = field_bits_le(&Fr::from_u64(101));
        value.header_leaf.index = 1;
        value.header_root = merkle_root_bhp(
            HEADER_DEPTH,
            &[filler.clone(), header_leaf_bits(&value.header_leaf)],
        );
        value.header_path.leaf_index = 1;
        value.header_path.path[0] = merkle_root_bhp(0, &[filler]);

        value.previous_block_hash = Fr::from_u64(102);
        let mut block_bits = field_bits_le(&value.previous_block_hash);
        block_bits.extend(field_bits_le(&value.header_root));
        value.block_hash = bhp1024_hash_value(&block_bits);
        value.global_state_root = merkle_root_bhp(BLOCKS_DEPTH, &[field_bits_le(&value.block_hash)]);
        value
    }
    fn fr_u64(v: u64) -> Fr {
        Fr::from_u64(v)
    }

    fn sample_local() -> StatePathValue {
        let transition_leaf = TransitionLeafValue::new_static(0, 3, fr_u64(111));
        let transition_path = singleton_merkle_path(TRANSITION_DEPTH);
        let transition_root = merkle_root_bhp(
            TRANSITION_DEPTH,
            &[transition_leaf_bits_for(&transition_leaf)],
        );
        let tcm = fr_u64(222);
        let mut preimage = field_bits_le(&transition_root);
        preimage.extend(field_bits_le(&tcm));
        let transition_id = bhp512_hash_value(&preimage);
        let transaction_leaf = TransactionLeafValue {
            variant: 1,
            index: 0,
            id: transition_id,
        };
        let transaction_path = singleton_merkle_path(TRANSACTION_DEPTH);
        let local_root = merkle_root_bhp(
            TRANSACTION_DEPTH,
            &[transaction_leaf_bits(1, 0, &transition_id)],
        );
        StatePathValue::new_local(
            fr_u64(333),
            local_root,
            transaction_path,
            transaction_leaf,
            transition_root,
            tcm,
            transition_path,
            transition_leaf,
        )
        .unwrap()
    }

    fn assert_circuit_state_path(
        value: &StatePathValue,
        is_global: bool,
        local_state_root: Fr,
        expected: bool,
    ) {
        use crate::builder::Builder;
        use crate::state_path_circuit::CStatePath;

        let mut b = Builder::new();
        let is_global = b.new_private_bool(is_global).unwrap();
        let local_state_root = b.new_private(local_state_root);
        let path = CStatePath::new(&mut b, value).unwrap();
        let valid = path.verify(&mut b, &is_global, &local_state_root).unwrap();
        assert_eq!(valid.value(), expected);


        assert_eq!(b.num_public_excl_one(), 1);
        assert_eq!(b.num_private(), 131_319);
        assert_eq!(b.num_constraints(), 131_522);

        b.enforce_equal(&valid.to_field(), &b.one()).unwrap();
        let built = b.finish();
        assert_eq!(built.r1cs.is_satisfied(&built.assignment), expected);
    }

    #[test]
    #[ignore = "synthesizes full state paths"]
    fn state_path_circuit_verify_local() {
        let value = sample_local();
        assert_circuit_state_path(&value, false, value.transaction_id, true);
        assert_circuit_state_path(&value, false, value.transaction_id.add(&Fr::one()), false);
        assert_circuit_state_path(&value, true, value.transaction_id, false);
    }

    #[test]
    #[ignore = "synthesizes full state paths"]
    fn state_path_circuit_verify_global() {
        let mut value = StatePathValue::from_string_path(&sample_global().to_string_path()).unwrap();
        assert_circuit_state_path(&value, true, Fr::zero(), true);
        value.header_path.path[0] = value.header_path.path[0].add(&Fr::one());
        assert_circuit_state_path(&value, true, Fr::zero(), false);
    }
}
