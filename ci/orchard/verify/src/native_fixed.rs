use std::ptr::{null, null_mut, NonNull};

use anyhow::{ensure, Context, Result};
use bu_halo2::orchard_halo2::bridge::{INSTANCE_BLOB_LEN, PROOF_LEN};
use group::ff::PrimeField;
use pasta_curves::pallas;

use super::native_fixed_ffi::{
    bu_orchard_pk_free, bu_orchard_pk_new_for_version, bu_orchard_verify_proof, BuOrchardPk,
    BU_ORCHARD_ERR_LENGTH, BU_ORCHARD_ERR_NULL, BU_ORCHARD_ERR_PARSE, BU_ORCHARD_ERR_VERIFY,
    BU_ORCHARD_OK,
};

const FIXED: u32 = 1;

struct Key(NonNull<BuOrchardPk>);

impl Key {
    fn fixed() -> Result<Self> {
        let mut raw = null_mut();
        expect_status(
            unsafe { bu_orchard_pk_new_for_version(&mut raw, FIXED) },
            BU_ORCHARD_OK,
            "build fixed Orchard key",
        )?;
        Ok(Self(
            NonNull::new(raw).context("missing fixed Orchard key")?,
        ))
    }

    fn verify(&self, proof: &[u8], instance: &[u8], version: u32, flag: u32) -> i32 {
        unsafe {
            bu_orchard_verify_proof(
                self.0.as_ptr(),
                proof.as_ptr(),
                proof.len(),
                instance.as_ptr(),
                instance.len(),
                version,
                flag,
            )
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { bu_orchard_pk_free(self.0.as_ptr()) };
    }
}

fn expect_status(actual: i32, expected: i32, check: &str) -> Result<()> {
    ensure!(
        actual == expected,
        "{check}: status {actual}, expected {expected}"
    );
    Ok(())
}

pub(crate) fn verify(proof: &[u8], instance: &[u8; INSTANCE_BLOB_LEN]) -> Result<()> {
    ensure!(proof.len() == PROOF_LEN, "wrong fixed Orchard proof width");
    expect_status(
        unsafe { bu_orchard_pk_new_for_version(null_mut(), FIXED) },
        BU_ORCHARD_ERR_NULL,
        "missing Orchard key output",
    )?;
    let mut invalid = null_mut();
    expect_status(
        unsafe { bu_orchard_pk_new_for_version(&mut invalid, 3) },
        BU_ORCHARD_ERR_PARSE,
        "unknown Orchard key version",
    )?;
    ensure!(
        invalid.is_null(),
        "unknown version changed the Orchard key output"
    );

    let key = Key::fixed()?;
    expect_status(
        key.verify(proof, instance, FIXED, 0),
        BU_ORCHARD_OK,
        "verify official fixed Orchard proof",
    )?;

    let mut changed = *instance;
    let anchor = Option::<pallas::Base>::from(pallas::Base::from_repr(changed[..32].try_into()?))
        .context("noncanonical fixed Orchard anchor")?;
    changed[..32].copy_from_slice(&(anchor + pallas::Base::from(1)).to_repr());
    expect_status(
        key.verify(proof, &changed, FIXED, 0),
        BU_ORCHARD_ERR_VERIFY,
        "reject changed canonical Orchard anchor",
    )?;

    changed[..32].fill(0xff);
    expect_status(
        key.verify(proof, &changed, FIXED, 0),
        BU_ORCHARD_ERR_PARSE,
        "noncanonical Orchard anchor",
    )?;
    for (version, flag, check) in [
        (2, 0, "wrong Orchard key version"),
        (3, 0, "unknown Orchard wire version"),
        (FIXED, 1, "cross-address flag on fixed Orchard key"),
        (FIXED, 2, "nonboolean Orchard flag"),
    ] {
        expect_status(
            key.verify(proof, instance, version, flag),
            BU_ORCHARD_ERR_PARSE,
            check,
        )?;
    }
    for (proof, instance, check) in [
        (
            &proof[..PROOF_LEN - 1],
            instance.as_slice(),
            "short Orchard proof",
        ),
        (&proof[..0], instance.as_slice(), "empty Orchard proof"),
        (
            proof,
            &instance[..INSTANCE_BLOB_LEN - 1],
            "short Orchard instance",
        ),
    ] {
        expect_status(
            key.verify(proof, instance, FIXED, 0),
            BU_ORCHARD_ERR_LENGTH,
            check,
        )?;
    }

    for (check, pk, proof_ptr, instance_ptr) in [
        (
            "null Orchard key",
            null(),
            proof.as_ptr(),
            instance.as_ptr(),
        ),
        (
            "null Orchard proof",
            key.0.as_ptr(),
            null(),
            instance.as_ptr(),
        ),
        (
            "null Orchard instance",
            key.0.as_ptr(),
            proof.as_ptr(),
            null(),
        ),
    ] {
        expect_status(
            unsafe {
                bu_orchard_verify_proof(
                    pk,
                    proof_ptr,
                    proof.len(),
                    instance_ptr,
                    instance.len(),
                    FIXED,
                    0,
                )
            },
            BU_ORCHARD_ERR_NULL,
            check,
        )?;
    }
    Ok(())
}
