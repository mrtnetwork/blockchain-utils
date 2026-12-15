use std::{fs, io::Read, path::Path};

use anyhow::{ensure, Context, Result};
use bu_varuna::aleo::{api::AleoVersion, codec::params_to_bytes};
use snarkvm_utilities::FromBytes;

use super::{
    authenticated_params, canonical, check_keys, encode_packet, fixture, verify_package, Process,
    Transaction, N, SHIFT_BOUNDS,
};

const PARAMS_WIRE_BYTES: usize = 72_353_156;
const TRANSACTION_WIRE_BYTES: usize = 2_019;

pub(crate) fn material(directory: &Path) -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let (prepared, unproved, _, packet) = fixture(&process, encode_packet)?;
    ensure!(packet[97] == 0);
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
    fs::write(directory.join("packet.bin"), packet)?;
    fs::write(directory.join("verifiers.bin"), verifiers)?;
    fs::write(directory.join("params.bin"), carrier)?;
    println!("UPGRADE_NODE pinned V0 fixture and authenticated SRS material prepared");
    Ok(())
}

pub(crate) fn verify(directory: &Path) -> Result<()> {
    let mut bytes = Vec::with_capacity(TRANSACTION_WIRE_BYTES);
    fs::File::open(directory.join("transaction.bin"))?
        .take(TRANSACTION_WIRE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() == TRANSACTION_WIRE_BYTES);
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let (_, unproved, unproved_transaction, ()) = fixture(&process, |_| Ok(()))?;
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
    println!("UPGRADE_NODE native verifier accepted canonical fee-absent transaction");
    Ok(())
}
