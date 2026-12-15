//! Bounded job-local transport of the authenticated fixed Orchard fixture.

use std::{
    env,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{ensure, Context, Result};
use bu_halo2::orchard_halo2::bridge::{INSTANCE_BLOB_LEN, PROOF_LEN};
use group::ff::PrimeField;
use pasta_curves::pallas;

#[cfg(feature = "wasm-fixed-verify")]
pub(crate) const MARKER: &str = "Verified pinned fixed Orchard proof and input guards through WASM";

#[cfg(feature = "wasm-fixed-verify")]
pub(crate) fn verify(proof: &[u8], instance: &[u8; INSTANCE_BLOB_LEN]) -> Result<()> {
    verify_fixture(proof, instance, b"OAV1", None, &[], MARKER)
}

#[cfg(feature = "historical-transports")]
pub(crate) const HISTORICAL_MARKER: &str =
    "Verified pinned historical Orchard proof and verify-only guard through WASM";

#[cfg(feature = "historical-transports")]
pub(crate) fn verify_historical(
    proof: &[u8],
    instance: &[u8; INSTANCE_BLOB_LEN],
    packet: &[u8; bu_halo2::orchard_halo2::bridge::CIRCUIT_BLOB_LEN],
) -> Result<()> {
    verify_fixture(
        proof,
        instance,
        b"OHV1",
        Some(packet),
        &["--historical"],
        HISTORICAL_MARKER,
    )
}

fn verify_fixture(
    proof: &[u8],
    instance: &[u8; INSTANCE_BLOB_LEN],
    frame: &[u8; 4],
    packet: Option<&[u8]>,
    args: &[&str],
    marker: &str,
) -> Result<()> {
    ensure!(proof.len() == PROOF_LEN, "wrong Orchard proof width");
    let anchor = Option::<pallas::Base>::from(pallas::Base::from_repr(instance[..32].try_into()?))
        .context("noncanonical Orchard anchor")?;
    let changed_anchor = (anchor + pallas::Base::from(1)).to_repr();
    let glue = env::var_os("ORCHARD_WASM_VERIFY_MODULE")
        .context("set ORCHARD_WASM_VERIFY_MODULE to the generated Node module")?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasm-verify/verify-fixed.cjs");
    let mut child = Command::new("timeout")
        .args(["--kill-after=5s", "300s", "node"])
        .arg(script)
        .arg(glue)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("start bounded Orchard WASM verifier")?;
    let written = {
        let mut stdin = child.stdin.take().expect("piped verifier input");
        [frame.as_slice(), proof, instance, &changed_anchor]
            .into_iter()
            .chain(packet)
            .try_for_each(|part| stdin.write_all(part))
    };
    let expected = format!("{marker}\n");
    let mut output = Vec::with_capacity(expected.len() + 1);
    let read = child
        .stdout
        .take()
        .expect("piped verifier output")
        .take((expected.len() + 1) as u64)
        .read_to_end(&mut output);
    let status = child.wait().context("wait for Orchard WASM verifier")?;
    ensure!(
        status.success(),
        "Orchard WASM verifier exited with {status}"
    );
    written.context("send Orchard public fixture")?;
    read.context("read Orchard WASM completion marker")?;
    ensure!(
        output == expected.as_bytes(),
        "unexpected Orchard WASM verifier output"
    );
    Ok(())
}
