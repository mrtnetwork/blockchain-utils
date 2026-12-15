use std::ptr::{null, null_mut};

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::{Fr, G1Point, G2Point};
use bu_varuna::aleo::{
    api::{AleoParams, AleoVersion},
    codec::params_to_bytes,
};
use snarkvm_utilities::FromBytes;

use crate::connector::ffi::{
    bu_aleo_params_free, bu_aleo_prove_upgrade_transaction, bu_aleo_set_params,
    bu_aleo_transaction_result_copy, bu_aleo_transaction_result_free,
    bu_aleo_transaction_result_len, BuAleoParams, BuAleoTransactionResult, BU_ALEO_ERR_KIND,
    BU_ALEO_ERR_LENGTH, BU_ALEO_ERR_NULL, BU_ALEO_ERR_PARSE, BU_ALEO_OK,
};

use super::{
    authenticated_params, canonical, check_keys, encode_packet, fixture, verify_package, Process,
    Transaction, N, SHIFT_BOUNDS,
};

const PARAMS_WIRE_BYTES: usize = 72_353_156;
const TRANSACTION_WIRE_BYTES: usize = 2_019;

struct Params(*mut BuAleoParams);

impl Params {
    fn load(bytes: &[u8]) -> Result<Self> {
        let mut params = Self(null_mut());
        let status = unsafe { bu_aleo_set_params(bytes.as_ptr(), bytes.len(), &mut params.0) };
        ensure!(status == BU_ALEO_OK && !params.0.is_null(), "load C params");
        Ok(params)
    }

    fn prove(
        &self,
        packet: &[u8],
        verifiers: &[u8],
        entropy: Option<&[u8]>,
        out: &mut *mut BuAleoTransactionResult,
    ) -> i32 {
        let (entropy_ptr, entropy_len) =
            entropy.map_or((null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
        unsafe {
            bu_aleo_prove_upgrade_transaction(
                self.0,
                packet.as_ptr(),
                packet.len(),
                verifiers.as_ptr(),
                verifiers.len(),
                entropy_ptr,
                entropy_len,
                out,
            )
        }
    }
}

impl Drop for Params {
    fn drop(&mut self) {
        unsafe { bu_aleo_params_free(self.0) }
    }
}

struct OwnedTransaction(*mut BuAleoTransactionResult);

impl OwnedTransaction {
    fn copy(&self) -> Result<Vec<u8>> {
        let mut length = 0;
        let status = unsafe { bu_aleo_transaction_result_len(self.0, &mut length) };
        ensure!(status == BU_ALEO_OK && length == TRANSACTION_WIRE_BYTES);

        let mut short = vec![0x2a; TRANSACTION_WIRE_BYTES - 1];
        let mut length = short.len();
        let status =
            unsafe { bu_aleo_transaction_result_copy(self.0, short.as_mut_ptr(), &mut length) };
        ensure!(status == BU_ALEO_ERR_LENGTH && length == TRANSACTION_WIRE_BYTES);
        ensure!(short.iter().all(|&byte| byte == 0x2a));

        let mut bytes = vec![0; length];
        let status =
            unsafe { bu_aleo_transaction_result_copy(self.0, bytes.as_mut_ptr(), &mut length) };
        ensure!(status == BU_ALEO_OK && length == bytes.len());
        Ok(bytes)
    }
}

impl Drop for OwnedTransaction {
    fn drop(&mut self) {
        unsafe { bu_aleo_transaction_result_free(self.0) }
    }
}

fn check_rejected(
    params: &Params,
    result: &OwnedTransaction,
    packet: &[u8],
    verifiers: &[u8],
    entropy: &[u8; 32],
) -> Result<()> {
    let mut trailing_packet = packet.to_vec();
    trailing_packet.push(0);
    let mut trailing_verifiers = verifiers.to_vec();
    trailing_verifiers.push(0);
    let fail =
        |params: &Params, packet: &[u8], verifiers: &[u8], entropy: Option<&[u8]>, expected| {
            let mut out = result.0;
            ensure!(params.prove(packet, verifiers, entropy, &mut out) == expected);
            ensure!(out == result.0);
            Ok(())
        };
    for (packet, verifiers, entropy, expected) in [
        (packet, verifiers, None, BU_ALEO_ERR_NULL),
        (
            &packet[..2_617],
            verifiers,
            Some(&entropy[..]),
            BU_ALEO_ERR_LENGTH,
        ),
        (
            &trailing_packet,
            verifiers,
            Some(&entropy[..]),
            BU_ALEO_ERR_LENGTH,
        ),
        (
            packet,
            &verifiers[..1_345],
            Some(&entropy[..]),
            BU_ALEO_ERR_LENGTH,
        ),
        (
            packet,
            &trailing_verifiers,
            Some(&entropy[..]),
            BU_ALEO_ERR_LENGTH,
        ),
        (packet, verifiers, Some(&entropy[..31]), BU_ALEO_ERR_LENGTH),
        (packet, verifiers, Some(&[1; 33][..]), BU_ALEO_ERR_LENGTH),
        (packet, verifiers, Some(&[0; 32][..]), BU_ALEO_ERR_PARSE),
    ] {
        fail(params, packet, verifiers, entropy, expected)?;
    }

    let mut changed = packet.to_vec();
    changed[0] = 2;
    fail(params, &changed, verifiers, Some(entropy), BU_ALEO_ERR_KIND)?;
    changed[0] = packet[0];
    changed[33..65].fill(0xff);
    fail(
        params,
        &changed,
        verifiers,
        Some(entropy),
        BU_ALEO_ERR_PARSE,
    )?;
    changed[33..65].copy_from_slice(&packet[33..65]);

    // Keep the record and membership fixed while changing the canonical account seed.
    Fr::from_u64(2).to_bytes_le((&mut changed[1..33]).try_into()?);
    fail(
        params,
        &changed,
        verifiers,
        Some(entropy),
        BU_ALEO_ERR_PARSE,
    )?;
    changed[1..33].copy_from_slice(&packet[1..33]);

    // Keep the path fixed while supplying a different canonical trusted root.
    Fr::one().to_bytes_le((&mut changed[65..97]).try_into()?);
    ensure!(changed[65..97] != packet[65..97]);
    fail(
        params,
        &changed,
        verifiers,
        Some(entropy),
        BU_ALEO_ERR_PARSE,
    )?;

    let v2 = AleoParams::new(vec![G1Point::generator(); 2], vec![G2Point::generator(); 2])
        .map_err(|_| anyhow!("build small V2 carrier"))?
        .with_version(AleoVersion::V2);
    let v2 = Params::load(&params_to_bytes(&v2))?;
    fail(&v2, packet, verifiers, Some(entropy), BU_ALEO_ERR_KIND)
}

pub(crate) fn run() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let (prepared, unproved, unproved_transaction, packet) = fixture(&process, encode_packet)?;
    ensure!(packet[97] == 0);
    println!("UPGRADE_NATIVE_C pinned V0 fixture matched");

    let keys = check_keys(&process, unproved.peek()?)?;
    ensure!(keys.upgrade_bytes.len() == 673 && keys.inclusion_bytes.len() == 673);
    let mut verifiers = keys.upgrade_bytes;
    verifiers.extend_from_slice(&keys.inclusion_bytes);
    let params = authenticated_params(&prepared, &keys.upgrade, &keys.inclusion)?;
    drop(prepared);
    ensure!(params.version == AleoVersion::V3 && params.gamma_powers_g1.len() == 3);
    ensure!(params
        .shifted_powers_g1
        .iter()
        .all(|(bound, powers)| powers.len() == bound + 1));
    ensure!(params
        .shifted_gamma_powers_g1
        .iter()
        .map(|(bound, powers)| (*bound, powers.len()))
        .eq(SHIFT_BOUNDS.map(|bound| (bound, 3))));
    ensure!(params.sonic_verifier_key.negative_shifted_h.len() == SHIFT_BOUNDS.len());
    let carrier = params_to_bytes(&params);
    ensure!(carrier.len() == PARAMS_WIRE_BYTES);
    drop(params);
    let params = Params::load(&carrier)?;
    drop(carrier);
    println!("UPGRADE_NATIVE_C authenticated SRS loaded");

    let entropy: [u8; 32] = rand::random();
    ensure!(entropy != [0; 32]);
    let mut result = OwnedTransaction(null_mut());
    let status = params.prove(&packet, &verifiers, Some(&entropy), &mut result.0);
    ensure!(
        status == BU_ALEO_OK && !result.0.is_null(),
        "prove through C"
    );
    check_rejected(&params, &result, &packet, &verifiers, &entropy)?;
    drop(params);
    let bytes = result.copy()?;
    drop(result);
    println!("UPGRADE_NATIVE_C statuses and owned result matched");

    let transaction = Transaction::<N>::read_le(bytes.as_slice())?;
    let execution = transaction
        .execution()
        .context("missing upgrade execution")?;
    verify_package(
        &process,
        &unproved,
        &unproved_transaction,
        &canonical(execution)?,
        &bytes,
    )?;
    println!("UPGRADE_NATIVE_C canonical fee-absent upgrade proof verified");
    Ok(())
}
