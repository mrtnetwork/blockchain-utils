

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;

use crate::builder::{acc_from_bits_le, Builder, BuiltCircuit, CBool, ExecError};
use crate::record_circuit::serial_number_from_gamma;
use crate::state_path::StatePathValue;
use crate::state_path_circuit::CStatePath;
use crate::values::{CGroup, CU64};


pub struct InclusionV1Inputs<'a> {
    pub state_path: &'a StatePathValue,
    pub commitment: Fr,
    pub gamma: EdwardsBls12Point,
    pub serial_number: Fr,
    pub is_record_block_height_reached: bool,
    pub upgrade_block_height: u32,
    pub local_state_root: Fr,
    pub is_global: bool,
}






pub fn build_inclusion_v1(inputs: &InclusionV1Inputs<'_>) -> Result<BuiltCircuit, ExecError> {
    let mut b = Builder::new();
    let state_path = CStatePath::new(&mut b, inputs.state_path)?;
    let commitment = b.new_private(inputs.commitment);
    let gamma = CGroup::new_private(&mut b, &inputs.gamma)?;
    let local_state_root = b.new_public(inputs.local_state_root);
    let is_global = b.new_private_bool(inputs.is_global)?;
    let serial_number = b.new_public(inputs.serial_number);
    let height_reached = b.new_public_bool(inputs.is_record_block_height_reached)?;
    let upgrade_height = b.new_public(Fr::from_u64(u64::from(inputs.upgrade_block_height)));
    let upgrade_height_bits = b.field_to_lower_bits_le(&upgrade_height, u32::BITS as usize)?;

    let candidate_serial = serial_number_from_gamma(&mut b, &gamma, &commitment)?;
    b.enforce_equal(&candidate_serial, &serial_number)?;
    b.enforce_equal(state_path.transition_leaf_id(), &commitment)?;
    let valid_path = state_path.verify(&mut b, &is_global, &local_state_root)?;
    b.enforce_equal(&valid_path.to_field(), &b.one())?;

    enforce_block_height(
        &mut b,
        state_path.block_leaf_index(),
        &upgrade_height_bits,
        &height_reached,
        &is_global,
    )?;

    Ok(b.finish())
}

fn enforce_block_height(
    b: &mut Builder,
    record_height: &CU64,
    upgrade_height_bits: &[CBool],
    height_reached: &CBool,
    is_global: &CBool,
) -> Result<(), ExecError> {
    let record_height_bits = record_height.to_bits_le();
    let (record_height_bits, excess_bits) = record_height_bits.split_at(u32::BITS as usize);
    b.assert_bits_are_zero(excess_bits)?;



    let record_height = acc_from_bits_le(record_height_bits);
    let upgrade_height = acc_from_bits_le(upgrade_height_bits);
    let comparison = b
        .constant(Fr::from_u64(u64::from(u32::MAX)))
        .add(&record_height)
        .sub(&upgrade_height)
        .add(&b.one());
    let comparison_bits = b.field_to_lower_bits_le(&comparison, u32::BITS as usize + 1)?;
    let correct_height_reached = &comparison_bits[u32::BITS as usize];
    let valid = b.bool_xor(height_reached, correct_height_reached)?.not();
    let required = b.bool_or(&is_global.not(), &valid)?;
    b.enforce_equal(&required.to_field(), &b.one())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "synthesizes a full inclusion assignment"]
    fn inclusion_v1_local_assignment() {
        use bu_curves::curve::edwards_bls12::EdwardsBls12Scalar;
        use bu_curves::curve::traits::CurvePoint;

        use crate::bhp512_hash_value;
        use crate::ids::{
            field_bits_le, merkle_root_bhp, transaction_leaf_execution_bits, transition_leaf_bits,
            TRANSACTION_DEPTH, TRANSITION_DEPTH,
        };
        use crate::state_path::{singleton_merkle_path, TransactionLeafValue, TransitionLeafValue};

        let commitment = Fr::from_u64(42);
        let gamma = EdwardsBls12Point::generator().mul(&EdwardsBls12Scalar::from_u64(5));
        let serial_number = Fr::from_bytes_be(&[
            0x0a, 0xd3, 0xb4, 0xf6, 0x06, 0xbe, 0x96, 0x8b, 0xe0, 0x9c, 0xbe, 0x0a, 0xc6, 0x36,
            0x5c, 0xe5, 0xd9, 0x5d, 0xe3, 0x14, 0x04, 0xfb, 0x49, 0x51, 0x02, 0xb0, 0x87, 0x92,
            0x3f, 0xa0, 0x80, 0x66,
        ])
        .unwrap();

        let transition_leaf = TransitionLeafValue::new_static(0, 3, commitment);
        let transition_root =
            merkle_root_bhp(TRANSITION_DEPTH, &[transition_leaf_bits(0, 3, &commitment)]);
        let tcm = Fr::from_u64(17);
        let mut transition_id_bits = field_bits_le(&transition_root);
        transition_id_bits.extend(field_bits_le(&tcm));
        let transition_id = bhp512_hash_value(&transition_id_bits);
        let local_state_root = merkle_root_bhp(
            TRANSACTION_DEPTH,
            &[transaction_leaf_execution_bits(0, &transition_id)],
        );
        let global_state_root = Fr::from_u64(77);
        let state_path = StatePathValue::new_local(
            global_state_root,
            local_state_root,
            singleton_merkle_path(TRANSACTION_DEPTH),
            TransactionLeafValue {
                variant: 1,
                index: 0,
                id: transition_id,
            },
            transition_root,
            tcm,
            singleton_merkle_path(TRANSITION_DEPTH),
            transition_leaf,
        )
        .unwrap();

        let mut built = build_inclusion_v1(&InclusionV1Inputs {
            state_path: &state_path,
            commitment,
            gamma,
            serial_number,
            is_record_block_height_reached: false,
            upgrade_block_height: 1,
            local_state_root,
            is_global: false,
        })
        .unwrap();

        assert_eq!(built.r1cs.num_public, 5);
        let expected_publics = [
            Fr::one(),
            global_state_root,
            local_state_root,
            serial_number,
            Fr::zero(),
            Fr::one(),
        ];
        for (actual, expected) in built.assignment[..expected_publics.len()]
            .iter()
            .zip(&expected_publics)
        {
            assert_eq!(actual.ct_eq(expected), 1);
        }
        assert!(built.r1cs.is_satisfied(&built.assignment));

        built.assignment[3] = serial_number.add(&Fr::one());
        assert!(!built.r1cs.is_satisfied(&built.assignment));
    }
}
