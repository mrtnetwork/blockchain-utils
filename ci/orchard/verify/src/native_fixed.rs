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

#[cfg(feature = "native-fixed-verify")]
const FIXED: u32 = 1;

struct Key(NonNull<BuOrchardPk>);

impl Key {
    fn new(version: u32) -> Result<Self> {
        let mut raw = null_mut();
        expect_status(
            unsafe { bu_orchard_pk_new_for_version(&mut raw, version) },
            BU_ORCHARD_OK,
            "build Orchard verification key",
        )?;
        Ok(Self(
            NonNull::new(raw).context("missing Orchard verification key")?,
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

#[cfg(feature = "native-fixed-verify")]
pub(crate) fn verify(proof: &[u8], instance: &[u8; INSTANCE_BLOB_LEN]) -> Result<()> {
    verify_version(proof, instance, FIXED).map(drop)
}

fn verify_version(
    proof: &[u8],
    instance: &[u8; INSTANCE_BLOB_LEN],
    wire_version: u32,
) -> Result<Key> {
    ensure!(proof.len() == PROOF_LEN, "wrong Orchard proof width");
    expect_status(
        unsafe { bu_orchard_pk_new_for_version(null_mut(), wire_version) },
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

    let key = Key::new(wire_version)?;
    expect_status(
        key.verify(proof, instance, wire_version, 0),
        BU_ORCHARD_OK,
        "verify official Orchard proof",
    )?;

    let mut changed = *instance;
    let anchor = Option::<pallas::Base>::from(pallas::Base::from_repr(changed[..32].try_into()?))
        .context("noncanonical Orchard anchor")?;
    changed[..32].copy_from_slice(&(anchor + pallas::Base::from(1)).to_repr());
    expect_status(
        key.verify(proof, &changed, wire_version, 0),
        BU_ORCHARD_ERR_VERIFY,
        "reject changed canonical Orchard anchor",
    )?;

    changed[..32].fill(0xff);
    expect_status(
        key.verify(proof, &changed, wire_version, 0),
        BU_ORCHARD_ERR_PARSE,
        "noncanonical Orchard anchor",
    )?;
    for (version, flag, check) in [
        (2, 0, "wrong Orchard key version"),
        (3, 0, "unknown Orchard wire version"),
        (wire_version, 1, "cross-address flag on fixed Orchard key"),
        (wire_version, 2, "nonboolean Orchard flag"),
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
            key.verify(proof, instance, wire_version, 0),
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
                    wire_version,
                    0,
                )
            },
            BU_ORCHARD_ERR_NULL,
            check,
        )?;
    }
    Ok(key)
}

#[cfg(feature = "historical-transports")]
pub(crate) fn verify_historical(
    proof: &[u8],
    instance: &[u8; INSTANCE_BLOB_LEN],
    packet: &[u8; bu_halo2::orchard_halo2::bridge::CIRCUIT_BLOB_LEN],
) -> Result<()> {
    use super::native_fixed_ffi::{bu_orchard_create_proof, BU_ORCHARD_ERR_PROVE};
    use bu_halo2::orchard_halo2::bridge::{CIRCUIT_BLOB_LEN, SEED_LEN};

    let key = verify_version(proof, instance, 0)?;
    let seed = [0x5d; SEED_LEN];
    let sentinel = [0xa5; PROOF_LEN];
    let mut output = sentinel;
    let mut output_len = output.len();
    for (circuit_len, instance_len, version, flag, expected, check) in [
        (
            CIRCUIT_BLOB_LEN - 1,
            INSTANCE_BLOB_LEN,
            0,
            0,
            BU_ORCHARD_ERR_LENGTH,
            "short circuit",
        ),
        (
            CIRCUIT_BLOB_LEN,
            INSTANCE_BLOB_LEN - 1,
            0,
            0,
            BU_ORCHARD_ERR_LENGTH,
            "short instance",
        ),
        (
            CIRCUIT_BLOB_LEN,
            INSTANCE_BLOB_LEN,
            1,
            0,
            BU_ORCHARD_ERR_PARSE,
            "mismatched key version",
        ),
        (
            CIRCUIT_BLOB_LEN,
            INSTANCE_BLOB_LEN,
            0,
            1,
            BU_ORCHARD_ERR_PARSE,
            "historical flag",
        ),
        (
            CIRCUIT_BLOB_LEN,
            INSTANCE_BLOB_LEN,
            0,
            0,
            BU_ORCHARD_ERR_PROVE,
            "historical verify-only",
        ),
    ] {
        expect_status(
            unsafe {
                bu_orchard_create_proof(
                    key.0.as_ptr(),
                    packet.as_ptr(),
                    circuit_len,
                    instance.as_ptr(),
                    instance_len,
                    version,
                    flag,
                    seed.as_ptr(),
                    output.as_mut_ptr(),
                    &mut output_len,
                )
            },
            expected,
            check,
        )?;
        ensure!(
            output == sentinel && output_len == output.len(),
            "historical create changed output storage"
        );
    }
    Ok(())
}
