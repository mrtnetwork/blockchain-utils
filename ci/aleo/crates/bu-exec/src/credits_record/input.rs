use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point};

use crate::builder::{Builder, CBool, CField, ExecError};
use crate::poseidon::{domain_fr_from_bytes, hash_psd2};
use crate::record_circuit::{hash_to_group_psd2, serial_number_from_gamma, SERIAL_NUMBER_DOMAIN};
use crate::values::{CAddress, CGroup, CScalar};

use super::{validate_point, CCreditsRecord};

/// Record input ID supplied by credits authorization.
#[derive(Clone)]
pub struct CreditsRecordInputId {
    pub commitment: Fr,
    pub gamma: EdwardsBls12Point,
    pub record_view_key: Fr,
    pub serial_number: Fr,
    pub tag: Fr,
}

/// Credits record input ID with private commitment, gamma, and record view key,
/// and public serial number and tag.
#[derive(Clone)]
pub struct CCreditsRecordInputId {
    commitment: CField,
    gamma: CGroup,
    record_view_key: CField,
    serial_number: CField,
    tag: CField,
}

impl CCreditsRecordInputId {
    /// Injects the record input ID in request allocation order.
    pub fn new(b: &mut Builder, input: &CreditsRecordInputId) -> Result<Self, ExecError> {
        validate_point(&input.gamma)?;
        Ok(Self {
            commitment: b.new_private(input.commitment),
            gamma: CGroup::new_private(b, &input.gamma)?,
            record_view_key: b.new_private(input.record_view_key),
            serial_number: b.new_public(input.serial_number),
            tag: b.new_public(input.tag),
        })
    }

    pub fn serial_number(&self) -> &CField {
        &self.serial_number
    }

    pub fn tag(&self) -> &CField {
        &self.tag
    }

    /// Recomputes the input ID and evaluates whether it matches an owned record.
    /// The caller must assert the returned boolean or include it in the request checks.
    pub fn check(
        &self,
        b: &mut Builder,
        record: &CCreditsRecord,
        signer: &CAddress,
        sk_tag: &CField,
    ) -> Result<CBool, ExecError> {
        let candidate = self.candidate(b, record, sk_tag)?;
        self.check_candidate(b, record, signer, &candidate)
    }

    /// Checks the input ID and builds the four record fields of the signature message.
    /// The caller must use the fields in the signature check and enforce the returned boolean.
    pub fn check_with_signature(
        &self,
        b: &mut Builder,
        record: &CCreditsRecord,
        signer: &CAddress,
        sk_tag: &CField,
        challenge: &CScalar,
        response: &CScalar,
    ) -> Result<(CBool, [CField; 4]), ExecError> {
        let candidate = self.candidate(b, record, sk_tag)?;
        let domain = b.constant(domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN));
        let h = hash_to_group_psd2(b, &[domain, candidate.commitment.clone()])?;
        let gamma_challenge = self.gamma.mul_scalar(b, challenge)?;
        let h_response = h.mul_scalar(b, response)?;
        let h_r = gamma_challenge.add(b, &h_response)?;
        let message = [
            h.to_x_coordinate(),
            h_r.to_x_coordinate(),
            self.gamma.to_x_coordinate(),
            candidate.tag.clone(),
        ];
        let valid = self.check_candidate(b, record, signer, &candidate)?;
        Ok((valid, message))
    }

    fn candidate(
        &self,
        b: &mut Builder,
        record: &CCreditsRecord,
        sk_tag: &CField,
    ) -> Result<Candidate, ExecError> {
        let commitment = record.to_commitment(b, &self.record_view_key)?;
        let serial_number = serial_number_from_gamma(b, &self.gamma, &commitment)?;
        let tag = hash_psd2(b, &[sk_tag.clone(), commitment.clone()])?;
        Ok(Candidate {
            commitment,
            serial_number,
            tag,
        })
    }

    fn check_candidate(
        &self,
        b: &mut Builder,
        record: &CCreditsRecord,
        signer: &CAddress,
        candidate: &Candidate,
    ) -> Result<CBool, ExecError> {
        let serial_equal = b.is_equal(&self.serial_number, &candidate.serial_number)?;
        let commitment_equal = b.is_equal(&self.commitment, &candidate.commitment)?;
        let valid = b.bool_and(&serial_equal, &commitment_equal)?;
        let tag_equal = b.is_equal(&self.tag, &candidate.tag)?;
        let valid = b.bool_and(&valid, &tag_equal)?;
        let owner_equal = record.owner().is_equal(b, signer)?;
        b.bool_and(&valid, &owner_equal)
    }
}

struct Candidate {
    commitment: CField,
    serial_number: CField,
    tag: CField,
}
