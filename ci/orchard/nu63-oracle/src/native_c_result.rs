use std::ptr::{null, null_mut};

use anyhow::{ensure, Context, Result};

#[path = "native_c_result_ffi.rs"]
mod ffi;

use crate::{DISABLE_CROSS_ADDRESS, WIRE_VERSION};

struct Key(*mut ffi::BuOrchardPk);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { ffi::bu_orchard_pk_free(self.0) }
    }
}

struct OwnedProof(*mut ffi::BuOrchardProofResult);

impl Drop for OwnedProof {
    fn drop(&mut self) {
        unsafe { ffi::bu_orchard_proof_result_free(self.0) }
    }
}

fn create(
    key: &Key,
    packet: &[u8],
    instances: &[u8],
    flag: u32,
    seed: Option<&[u8]>,
    out: &mut *mut ffi::BuOrchardProofResult,
) -> i32 {
    let (seed_ptr, seed_len) = seed.map_or((null(), 0), |seed| (seed.as_ptr(), seed.len()));
    unsafe {
        ffi::bu_orchard_create_proof_result(
            key.0,
            packet.as_ptr(),
            packet.len(),
            instances.as_ptr(),
            instances.len(),
            WIRE_VERSION,
            flag,
            seed_ptr,
            seed_len,
            out,
        )
    }
}

fn check_rejected_requests(
    key: &Key,
    proof: &OwnedProof,
    packet: &[u8; ffi::BU_ORCHARD_INPUT_LEN],
    instances: &[u8; ffi::BU_ORCHARD_INSTANCE_LEN],
    seed: &[u8; ffi::BU_ORCHARD_SEED_LEN],
) -> Result<()> {
    let flag = u32::from(DISABLE_CROSS_ADDRESS);
    let mut invalid_packet = *packet;
    invalid_packet[..32].fill(0xff);
    let guards = [
        (
            &packet[..],
            &instances[..],
            flag,
            None,
            ffi::BU_ORCHARD_ERR_NULL,
            "null seed",
        ),
        (
            &packet[..],
            &instances[..],
            flag,
            Some(&seed[..seed.len() - 1]),
            ffi::BU_ORCHARD_ERR_LENGTH,
            "short seed",
        ),
        (
            &packet[..packet.len() - 1],
            &instances[..],
            flag,
            Some(&seed[..]),
            ffi::BU_ORCHARD_ERR_LENGTH,
            "short witness",
        ),
        (
            &packet[..],
            &instances[..instances.len() - 1],
            flag,
            Some(&seed[..]),
            ffi::BU_ORCHARD_ERR_LENGTH,
            "short statement",
        ),
        (
            &packet[..],
            &instances[..],
            0,
            Some(&seed[..]),
            ffi::BU_ORCHARD_ERR_PARSE,
            "inconsistent flag",
        ),
        (
            &invalid_packet[..],
            &instances[..],
            flag,
            Some(&seed[..]),
            ffi::BU_ORCHARD_ERR_PARSE,
            "noncanonical witness field",
        ),
    ];
    for (packet, instances, flag, seed, expected, name) in guards {
        let mut slot = proof.0;
        let status = create(key, packet, instances, flag, seed, &mut slot);
        ensure!(
            status == expected && slot == proof.0,
            "wrong C rejection or output changed for {name}"
        );
    }
    Ok(())
}

fn copy_proof(proof: &OwnedProof) -> Result<Vec<u8>> {
    let mut need = 0;
    let status = unsafe { ffi::bu_orchard_proof_result_len(proof.0, &mut need) };
    ensure!(
        status == ffi::BU_ORCHARD_OK && need > 0,
        "invalid C result length"
    );

    let mut length = 0;
    let status = unsafe { ffi::bu_orchard_proof_result_copy(proof.0, null_mut(), &mut length) };
    ensure!(
        status == ffi::BU_ORCHARD_ERR_LENGTH && length == need,
        "C result null copy disagrees with its reported length"
    );

    let capacity = need
        .checked_add(2)
        .context("C result allocation overflow")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .context("allocate C proof buffer")?;
    const GUARD: u8 = 0xa5;
    bytes.resize(capacity, GUARD);

    length = need - 1;
    let status =
        unsafe { ffi::bu_orchard_proof_result_copy(proof.0, bytes[1..].as_mut_ptr(), &mut length) };
    ensure!(
        status == ffi::BU_ORCHARD_ERR_LENGTH
            && length == need
            && bytes.iter().all(|&byte| byte == GUARD),
        "C result short copy touched output or reported the wrong length"
    );

    for declared_capacity in [need, need + 1] {
        length = declared_capacity;
        let status = unsafe {
            ffi::bu_orchard_proof_result_copy(proof.0, bytes[1..].as_mut_ptr(), &mut length)
        };
        ensure!(
            status == ffi::BU_ORCHARD_OK
                && length == need
                && bytes[0] == GUARD
                && bytes[need + 1] == GUARD,
            "C result copy touched a guard or reported the wrong length"
        );
    }
    bytes.copy_within(1..=need, 0);
    bytes.truncate(need);
    Ok(bytes)
}

pub(super) fn prove_once(
    packet: &[u8; ffi::BU_ORCHARD_INPUT_LEN],
    instances: &[u8; ffi::BU_ORCHARD_INSTANCE_LEN],
) -> Result<Vec<u8>> {
    let mut key = Key(null_mut());
    let status = unsafe { ffi::bu_orchard_pk_new_for_version(&mut key.0, WIRE_VERSION) };
    ensure!(
        status == ffi::BU_ORCHARD_OK && !key.0.is_null(),
        "unable to build the Orchard C proving key"
    );

    let mut proof = OwnedProof(null_mut());
    // A distinct fixed seed is used for the synthetic C proof fixture.
    let seed = [0x91; ffi::BU_ORCHARD_SEED_LEN];
    let status = create(
        &key,
        packet,
        instances,
        u32::from(DISABLE_CROSS_ADDRESS),
        Some(&seed),
        &mut proof.0,
    );
    ensure!(
        status == ffi::BU_ORCHARD_OK && !proof.0.is_null(),
        "Orchard C result prove failed"
    );
    check_rejected_requests(&key, &proof, packet, instances, &seed)?;
    drop(key);
    let bytes = copy_proof(&proof)?;
    drop(proof);
    Ok(bytes)
}
