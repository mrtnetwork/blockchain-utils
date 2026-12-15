//! Bounded, job-local transport for the synthetic generated-WASM batch.

use std::{
    env,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{ensure, Context, Result};
use bu_halo2::orchard_halo2::bridge::{CIRCUIT_BLOB_LEN, INSTANCE_BLOB_LEN, SEED_LEN};

pub(super) fn prove(
    witnesses: &[u8],
    statements: &[u8],
    changed_commitment: &[u8; 32],
    official_proof: &[u8],
    expected_bytes: usize,
) -> Result<Vec<u8>> {
    ensure!(
        witnesses.len() == 2 * CIRCUIT_BLOB_LEN
            && statements.len() == 2 * INSTANCE_BLOB_LEN
            && official_proof.len() == expected_bytes,
        "wrong two-Action WASM request widths"
    );
    let module = env::var_os("ORCHARD_WASM_VERIFY_MODULE")
        .context("set ORCHARD_WASM_VERIFY_MODULE to the generated Node module")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasm-verify/prove-two-action.cjs");
    let mut child = Command::new("timeout")
        .args(["--kill-after=5s", "300s", "node"])
        .arg(script)
        .arg(module)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("start bounded Orchard WASM prover")?;

    let mut seed = [0xb7; SEED_LEN];
    let written = {
        let mut stdin = child.stdin.take().expect("piped Orchard WASM input");
        [
            b"OAP1".as_slice(),
            witnesses,
            statements,
            changed_commitment,
            official_proof,
            &seed,
        ]
        .iter()
        .try_for_each(|part| stdin.write_all(part))
    };
    seed.fill(0);

    // The child writes only after consuming EOF, and only when all checks pass.
    let mut proof = Vec::with_capacity(expected_bytes + 1);
    let read = child
        .stdout
        .take()
        .expect("piped Orchard WASM output")
        .take((expected_bytes + 1) as u64)
        .read_to_end(&mut proof);
    let status = child.wait().context("wait for Orchard WASM prover")?;
    ensure!(status.success(), "Orchard WASM prover process failed");
    written.context("send bounded Orchard WASM request")?;
    read.context("read bounded Orchard WASM response")?;
    ensure!(
        proof.len() == expected_bytes,
        "wrong two-Action WASM proof width"
    );
    Ok(proof)
}
