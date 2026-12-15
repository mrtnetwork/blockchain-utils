//! Pasta curve points for orchard_halo2.
//!
//! No local point arithmetic is generated here: affine and projective point
//! types are the existing `bu_curves::curve::{pallas,vesta}` points
//! (`PallasPoint`/`VestaPoint`, Jacobian/var-time/Pippenger inside).
//! Wire encodings and debug strings match `toBytes`/`fromBytes`.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use bu_curves::curve::pallas::try_pippenger_msm_vartime as try_pallas_msm_vartime;
use bu_curves::curve::vesta::try_pippenger_msm_vartime as try_vesta_msm_vartime;
use crate::orchard_halo2::error::{Halo2Error, Halo2Result};
use crate::orchard_halo2::field::{PallasFp, VestaFq};

pub use bu_curves::curve::pallas::PallasPoint as PallasAffine;
pub use bu_curves::curve::pallas::PallasPoint as PallasProjective;
pub use bu_curves::curve::pallas::Scalar as PallasScalar;
pub use bu_curves::curve::vesta::Scalar as VestaScalar;
pub use bu_curves::curve::vesta::VestaPoint as VestaAffine;
pub use bu_curves::curve::vesta::VestaPoint as VestaProjective;

fn scalar_le_bytes(fe_to_le: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b.copy_from_slice(fe_to_le);
    b
}

/// Variable-time Pippenger MSM over Pallas.
/// Scalars live mod q (`VestaFq`); converted once to `pallas::Scalar`.
pub fn msm_pallas(scalars: &[VestaFq], bases: &[PallasAffine]) -> Halo2Result<PallasProjective> {
    if scalars.len() != bases.len() {
        return Err(Halo2Error::operation_failed(
            "msm_pallas",
            "length mismatch",
        ));
    }
    if scalars.is_empty() {
        return Ok(PallasAffine::identity());
    }
    let mut sc: Vec<PallasScalar> = Vec::with_capacity(scalars.len());
    for s in scalars.iter() {
        sc.push(PallasScalar::from_bytes_le(&scalar_le_bytes(
            &s.to_le_bytes(),
        ))?);
    }
    try_pallas_msm_vartime(bases, &sc)
        .map_err(|_| Halo2Error::operation_failed("msm_pallas", "length mismatch"))
}

/// Variable-time Pippenger MSM over Vesta.
/// Scalars live mod p (`PallasFp`); converted once to `vesta::Scalar`.
pub fn msm_vesta(scalars: &[PallasFp], bases: &[VestaAffine]) -> Halo2Result<VestaProjective> {
    if scalars.len() != bases.len() {
        return Err(Halo2Error::operation_failed("msm_vesta", "length mismatch"));
    }
    if scalars.is_empty() {
        return Ok(VestaAffine::identity());
    }
    let mut sc: Vec<VestaScalar> = Vec::with_capacity(scalars.len());
    for s in scalars.iter() {
        sc.push(VestaScalar::from_bytes_le(&scalar_le_bytes(
            &s.to_le_bytes(),
        ))?);
    }
    try_vesta_msm_vartime(bases, &sc)
        .map_err(|_| Halo2Error::operation_failed("msm_vesta", "length mismatch"))
}
