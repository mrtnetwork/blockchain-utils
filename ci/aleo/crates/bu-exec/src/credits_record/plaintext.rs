use alloc::vec::Vec;

use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
    CurvePoint,
};

use crate::bhp::bhp512_commit_value;
use crate::bhp1024::bhp1024_hash_value;
use crate::builder::ExecError;
use crate::elligator2::hash_to_group_value;
use crate::ids::field_bits_le;
use crate::poseidon::{
    domain_fr_from_bytes, network_hash_to_scalar_value, network_hash_value, scalar_to_field,
};
use crate::record_circuit::{serial_number_from_gamma_value, SERIAL_NUMBER_DOMAIN};
use crate::request::literal_prefix_bits;

use super::{
    identifier_bits_le, integer_bits_le, record_bits_le, validate_point, CreditsRecordInputId,
    CreditsRecordVersion, COMMITMENT_DOMAIN, CREDITS_RECORD_PREFIX, U64_VARIANT,
};

/// A native plaintext credits record owned by a private address.
#[derive(Clone)]
pub struct CreditsPlaintextRecord {
    pub owner: EdwardsBls12Point,
    pub microcredits: u64,
    pub nonce: EdwardsBls12Point,
    pub version: CreditsRecordVersion,
}

impl CreditsPlaintextRecord {
    /// Computes the credits record commitment under its record view key.
    pub fn commitment(&self, record_view_key: &Fr) -> Result<Fr, ExecError> {
        let ((owner_x, _), nonce_x) = self.checked_coordinates()?;
        self.commitment_from_coordinates(&owner_x, &nonce_x, record_view_key)
    }

    pub(crate) fn authorize_input(
        &self,
        signer: &(Fr, Fr),
        view_key: &EdwardsBls12Scalar,
        sk_sig: &EdwardsBls12Scalar,
        sk_tag: &Fr,
    ) -> Result<(CreditsRecordInputId, EdwardsBls12Point), ExecError> {
        let ((owner_x, owner_y), nonce_x) = self.checked_coordinates()?;
        if (owner_x.ct_eq(&signer.0) & owner_y.ct_eq(&signer.1)) == 0 {
            return Err(ExecError::ConstraintUnsatisfied);
        }
        let record_view_key = point_x(&self.nonce.mul(view_key))?;
        let commitment = self.commitment_from_coordinates(&owner_x, &nonce_x, &record_view_key)?;
        let domain = domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN);
        let generator = hash_to_group_value::<2>(&[domain, commitment])?;
        let gamma = generator.mul(sk_sig);
        let serial_number = serial_number_from_gamma_value(&gamma, &commitment)?;
        let tag = network_hash_value::<2>(&[*sk_tag, commitment])?;
        let id = CreditsRecordInputId {
            commitment,
            gamma,
            record_view_key,
            serial_number,
            tag,
        };
        Ok((id, generator))
    }

    pub(super) fn checked_coordinates(&self) -> Result<((Fr, Fr), Fr), ExecError> {
        validate_point(&self.owner)?;
        validate_point(&self.nonce)?;
        Ok((point_coordinates(&self.owner)?, point_x(&self.nonce)?))
    }

    pub(super) fn commitment_from_coordinates(
        &self,
        owner_x: &Fr,
        nonce_x: &Fr,
        record_view_key: &Fr,
    ) -> Result<Fr, ExecError> {
        let hiding = self.version == CreditsRecordVersion::V1;
        let amount_bits = microcredits_bits_le(self.microcredits).collect();
        let mut preimage: Vec<_> = identifier_bits_le(CREDITS_RECORD_PREFIX).collect();
        preimage.extend(record_bits_le(
            field_bits_le(owner_x),
            amount_bits,
            hiding,
            field_bits_le(nonce_x),
            [],
            |bit| bit,
        ));
        let digest = bhp1024_hash_value(&preimage);
        let mut preimage = field_bits_le(&digest);
        preimage.extend(self.version.bits_le());
        let randomizer = network_hash_to_scalar_value::<2>(&[
            domain_fr_from_bytes(COMMITMENT_DOMAIN),
            *record_view_key,
        ])?;
        let commitment = bhp512_commit_value(&preimage, &randomizer);
        Ok(Fr::ct_select(u8::from(hiding), &commitment, &digest))
    }
}

pub(super) fn microcredits_bits_le(value: u64) -> impl Iterator<Item = bool> {
    literal_prefix_bits(U64_VARIANT, 64).chain(integer_bits_le(value, 64))
}

pub(crate) fn sk_tag_from_view_key(view_key: &EdwardsBls12Scalar) -> Result<Fr, ExecError> {
    network_hash_value::<4>(&[
        domain_fr_from_bytes(b"AleoGraphKey0"),
        scalar_to_field(view_key)?,
        Fr::zero(),
    ])
}

pub(crate) fn point_x(point: &EdwardsBls12Point) -> Result<Fr, ExecError> {
    point_coordinates(point).map(|(x, _)| x)
}

pub(crate) fn point_coordinates(point: &EdwardsBls12Point) -> Result<(Fr, Fr), ExecError> {
    point
        .affine_xy()
        .map_err(|_| ExecError::ConstraintUnsatisfied)
}
