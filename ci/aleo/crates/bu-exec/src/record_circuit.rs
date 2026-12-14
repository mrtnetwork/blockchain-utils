


















use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_varuna::hash::aleo_poseidon_tables::{mds_matrix, round_constants};

use crate::bhp_circuit::bhp512_commit_circuit;
use crate::builder::{Builder, CField, ExecError};
use crate::elligator2::elligator2_encode;
use crate::poseidon::{hash_to_scalar_psd2, network_domain_separator_fr, sbox17};
use crate::values::CGroup;





fn serial_number_domain_fr() -> Fr {
    let mut value = Fr::zero();
    let mut place = Fr::one();
    let base = Fr::from_u64(256);
    for &byte in b"AleoSerialNumber0" {
        value = value.add(&Fr::from_u64(u64::from(byte)).mul(&place));
        place = place.mul(&base);
    }
    value
}






fn permute2(b: &mut Builder, state: &mut [CField]) -> Result<(), ExecError> {
    const R_F: usize = 8;
    const R_P: usize = 31;
    let t = 3usize;
    let rc = round_constants(t);
    let mds = mds_matrix(t);
    if rc.is_empty() || mds.is_empty() {
        return Err(ExecError::InvalidLength);
    }
    for round in 0..(R_F + R_P) {
        let full = round < R_F / 2 || round >= R_F / 2 + R_P;
        for i in 0..t {
            let shifted = state[i].add(&b.constant(Fr::from_mont_limbs(rc[round * t + i])));
            state[i] = shifted;
        }
        if full {
            for i in 0..t {
                let v = sbox17(b, &state[i])?;
                state[i] = v;
            }
        } else {
            let v = sbox17(b, &state[0])?;
            state[0] = v;
        }
        let mut new_state: Vec<CField> = Vec::with_capacity(t);
        for i in 0..t {
            let mut acc = b.zero();
            for j in 0..t {
                let term = state[j].scale(Fr::from_mont_limbs(mds[i * t + j]));
                acc = acc.add(&term);
            }
            new_state.push(acc);
        }
        state.clone_from_slice(&new_state);
    }
    Ok(())
}





fn hash_many_psd2(b: &mut Builder, inputs: &[CField]) -> Result<(CField, CField), ExecError> {
    if round_constants(3).is_empty() {
        return Err(ExecError::InvalidLength);
    }
    let mut state: Vec<CField> = (0..3).map(|_| b.zero()).collect();
    let mut pos = 0usize;
    let absorb_one = |b: &mut Builder,
                      state: &mut Vec<CField>,
                      pos: &mut usize,
                      input: &CField|
     -> Result<(), ExecError> {
        state[*pos + 1] = state[*pos + 1].add(input);
        *pos += 1;
        if *pos == 2 {
            permute2(b, state)?;
            *pos = 0;
        }
        Ok(())
    };
    let domain = b.constant(network_domain_separator_fr::<2>());
    absorb_one(b, &mut state, &mut pos, &domain)?;
    let len_field = b.constant(Fr::from_u64(inputs.len() as u64));
    absorb_one(b, &mut state, &mut pos, &len_field)?;



    debug_assert_eq!(pos, 0);
    for input in inputs {
        absorb_one(b, &mut state, &mut pos, input)?;
    }


    if pos != 0 {
        permute2(b, &mut state)?;
    }
    Ok((state[1].clone(), state[2].clone()))
}







pub fn hash_to_group_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CGroup, ExecError> {
    if inputs.is_empty() {
        return Err(ExecError::InvalidLength);
    }
    let (h0, h1) = hash_many_psd2(b, inputs)?;
    let encode_h1 = elligator2_encode(b, &h1)?;
    let encode_h0 = elligator2_encode(b, &h0)?;
    encode_h1.add(b, &encode_h0)
}




pub fn serial_number_from_gamma(
    b: &mut Builder,
    gamma: &CGroup,
    commitment: &CField,
) -> Result<CField, ExecError> {
    let domain = b.constant(serial_number_domain_fr());
    let cofactor_gamma = gamma.mul_by_cofactor(b)?;
    let sn_nonce = hash_to_scalar_psd2(b, &[domain.clone(), cofactor_gamma.to_x_coordinate()])?;
    let mut bits = b.field_to_bits_le(&domain)?;
    bits.extend(b.field_to_bits_le(commitment)?);
    let serial_group = bhp512_commit_circuit(b, &bits, &sn_nonce)?;
    Ok(serial_group.to_x_coordinate())
}
