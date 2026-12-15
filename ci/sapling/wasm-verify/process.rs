//! Bounded job-local stdin/stdout transport for Sapling WASM.

use std::env;
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::path::Path;
use std::process::{Command, Stdio};

pub(super) fn node_command(script: &str) -> Result<Command> {
    let glue = env::var_os("SAPLING_WASM_VERIFY_MODULE").ok_or_else(|| {
        Error::new(
            ErrorKind::NotFound,
            "set SAPLING_WASM_VERIFY_MODULE to the generated Node module",
        )
    })?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../wasm-verify")
        .join(script);
    // The separate watchdog can interrupt blocked transfer or synchronous WASM.
    let mut command = Command::new("timeout");
    command.args(["--kill-after=5s", "300s", "node"]);
    command.arg(script).arg(glue);
    Ok(command)
}

pub(super) fn exchange(
    command: &mut Command,
    parts: &[&[u8]],
    expected_bytes: usize,
    role: &str,
) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let written = {
        let mut input = child.stdin.take().expect("piped child stdin");
        parts.iter().try_for_each(|part| input.write_all(part))
    };
    // The child writes its result only after consuming stdin at EOF.
    let mut output = Vec::with_capacity(expected_bytes + 1);
    let read = child
        .stdout
        .take()
        .expect("piped child stdout")
        .take((expected_bytes + 1) as u64)
        .read_to_end(&mut output);
    let status = child.wait()?;
    if !status.success() {
        return Err(Error::other(format!(
            "Sapling WASM {role} exited with {status}"
        )));
    }
    written?;
    read?;
    Ok(output)
}
