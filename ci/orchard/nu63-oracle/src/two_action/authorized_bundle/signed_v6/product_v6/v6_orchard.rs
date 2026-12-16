//! Wire-bound authorization verification for the Orchard-only NU6.3 V6 profile.

extern crate alloc;

use alloc::{vec, vec::Vec};
use bu_core::error::{Error, Result};
use bu_curves::curve::{
    pallas::{to_bytes_pasta, PallasPoint, Scalar},
    traits::CurvePoint,
};
use bu_halo2::orchard_halo2::{
    bridge::CIRCUIT_K,
    crypto_context::DefaultCryptoContext,
    field::PallasFp,
    orchard::{
        circuit::OrchardProtocolVersion,
        constants::fixed_bases::{FixedBase, ValueCommitV},
    },
    plonk::key::KNOWN_REPR_POST_NU6_3,
    proof::verifier::PlonkVerifier,
};

use crate::two_action::product_redpallas::{pallas_binding_generator, pallas_orchard_verify, pallas_spend_auth_generator};

use super::{parse_v6_digests, take_array, OrchardV6Bundle, ORCHARD_ACTION_BYTES};

/// Reusable verifier for one canonical NU6.3 V6 transaction with a nonempty
/// Orchard bundle and empty transparent, Sapling and Ironwood sections.
pub struct V6OrchardVerifier {
    verifier: PlonkVerifier,
}

impl V6OrchardVerifier {
    /// Prepare the fixed post-NU6.3 Orchard verifying key. Reuse the result
    /// across transactions. Preparation errors return [Error::Failure].
    pub fn new() -> Result<Self> {
        let verifier =
            PlonkVerifier::build(&DefaultCryptoContext, OrchardProtocolVersion::V3, CIRCUIT_K)
                .map_err(|_| Error::Failure("Orchard V3 verifier preparation"))?;
        if verifier.vk.transcript_repr.to_le_bytes() != KNOWN_REPR_POST_NU6_3 {
            return Err(Error::Failure("Orchard V3 verifier fingerprint"));
        }
        Ok(Self { verifier })
    }

    /// Verify the proof and all Orchard authorizations against this wire.
    ///
    /// Unsupported versions, branches or pool combinations, including an absent
    /// Orchard bundle, return [Error::Unsupported]. Malformed transaction
    /// framing or Action encodings use the digest parser's errors. A rejected
    /// proof or signature returns [Error::VerificationFailed].
    ///
    /// Ledger validation requires separate trusted anchor, nullifier uniqueness
    /// and other chain-state checks.
    pub fn verify(&self, transaction: &[u8]) -> Result<()> {
        let (shielded_digest, orchard) = parse_v6_digests(transaction)?;
        let orchard = orchard.ok_or(Error::Unsupported)?;
        let instances = orchard.verify_authorizations(&shielded_digest)?;
        match self.verifier.verify_sync(orchard.proof, &instances) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(Error::VerificationFailed),
        }
    }
}

impl OrchardV6Bundle<'_> {
    pub(super) fn verify_authorizations(
        &self,
        message: &[u8; 32],
    ) -> Result<Vec<Vec<Vec<PallasFp>>>> {
        let effects = &self.effects;
        let anchor = PallasFp::from_le_array(effects.anchor).map_err(|_| Error::InvalidEncoding)?;
        let spend_enabled = PallasFp::from_u64(u64::from(effects.flags[0] & 1));
        let output_enabled = PallasFp::from_u64(u64::from((effects.flags[0] >> 1) & 1));
        // Orchard V3 always restricts cross-address transfers. The public
        // circuit input is disableCrossAddress, the inverse of the wire bit.
        let cross_address_disabled = PallasFp::one();
        let spend_generator = pallas_spend_auth_generator();
        let binding_generator = pallas_binding_generator();
        let mut sum_cv = PallasPoint::identity();
        let mut signatures = self.signatures;
        let mut instances = Vec::with_capacity(effects.bodies.len() / ORCHARD_ACTION_BYTES);
        for mut action in effects.bodies.chunks_exact(ORCHARD_ACTION_BYTES) {
            let cv = PallasPoint::from_compressed(take_array::<32>(&mut action)?)
                .map_err(|_| Error::InvalidEncoding)?;
            let nf = PallasFp::from_le_array(take_array(&mut action)?)
                .map_err(|_| Error::InvalidEncoding)?;
            let rk_bytes = take_array(&mut action)?;
            let rk = PallasPoint::from_compressed(rk_bytes).map_err(|_| Error::InvalidEncoding)?;
            let cmx = PallasFp::from_le_array(take_array(&mut action)?)
                .map_err(|_| Error::InvalidEncoding)?;
            // A zero value commitment maps to (0,0) in the pinned circuit.
            let (cv_x, cv_y) = if cv.is_identity() {
                (PallasFp::zero(), PallasFp::zero())
            } else {
                cv.to_affine_coords().map_err(|_| Error::InvalidEncoding)?
            };
            let (rk_x, rk_y) = rk.to_affine_coords().map_err(|_| Error::InvalidEncoding)?;
            let spend_signature = take_array(&mut signatures)?;
            if !pallas_orchard_verify(rk_bytes, message, spend_signature, &spend_generator) {
                return Err(Error::VerificationFailed);
            }
            sum_cv = sum_cv.add(&cv);
            instances.push(vec![vec![
                anchor,
                cv_x,
                cv_y,
                nf,
                rk_x,
                rk_y,
                cmx,
                spend_enabled,
                output_enabled,
                cross_address_disabled,
            ]]);
        }

        let balance = i64::from_le_bytes(*effects.balance);
        let (value_x, value_y) = ValueCommitV.generator_le();
        let value_generator = PallasPoint::from_affine_le(&value_x, &value_y)
            .map_err(|_| Error::Failure("Orchard value generator"))?;
        let magnitude = Scalar::from_u64(balance.unsigned_abs());
        // The binding key is sum(cv) - [valueBalance]V.
        let correction = if balance.is_negative() {
            magnitude
        } else {
            magnitude.neg()
        };
        let binding_key = to_bytes_pasta(&sum_cv.add(&value_generator.mul(&correction)));
        let binding_signature = take_array(&mut signatures)?;
        if !pallas_orchard_verify(&binding_key, message, binding_signature, &binding_generator) {
            return Err(Error::VerificationFailed);
        }
        Ok(instances)
    }
}
