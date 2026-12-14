











use crate::bhp_circuit::bhp512_commit_circuit;
use crate::builder::{Builder, CField, ExecError};
use crate::elligator2::elligator2_encode;
use crate::poseidon::{domain_fr_from_bytes, hash_many_psd, hash_to_scalar_psd2};
use crate::values::CGroup;

pub(crate) const SERIAL_NUMBER_DOMAIN: &[u8] = b"AleoSerialNumber0";







pub fn hash_to_group_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CGroup, ExecError> {
    if inputs.is_empty() {
        return Err(ExecError::InvalidLength);
    }
    let hashes = hash_many_psd::<2>(b, inputs, 2)?;
    let encode_h1 = elligator2_encode(b, &hashes[1])?;
    let encode_h0 = elligator2_encode(b, &hashes[0])?;
    encode_h1.add(b, &encode_h0)
}




pub fn serial_number_from_gamma(
    b: &mut Builder,
    gamma: &CGroup,
    commitment: &CField,
) -> Result<CField, ExecError> {
    let domain = b.constant(domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN));
    let cofactor_gamma = gamma.mul_by_cofactor(b)?;
    let sn_nonce = hash_to_scalar_psd2(b, &[domain.clone(), cofactor_gamma.to_x_coordinate()])?;
    let mut bits = b.field_to_bits_le(&domain)?;
    bits.extend(b.field_to_bits_le(commitment)?);
    let serial_group = bhp512_commit_circuit(b, &bits, &sn_nonce)?;
    Ok(serial_group.to_x_coordinate())
}
