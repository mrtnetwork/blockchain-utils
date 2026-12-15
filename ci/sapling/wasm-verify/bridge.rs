//! Bounded job-local transport to the compiled WASM proof verifier.

use std::env;
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const PROOF_BYTES: usize = 192;
const FIELD_BYTES: usize = 32;
const OUTPUT_PARAMETER_BYTES: usize = 3_592_860;
const SPEND_PARAMETER_BYTES: usize = 47_958_396;

#[cfg(any(all(feature = "wasm-verify", not(feature = "published-bridges")), test))]
pub(crate) fn verify<const N: usize>(
    parameters: &[u8],
    official: &[u8; PROOF_BYTES],
    product: &[u8; PROOF_BYTES],
    public: &[[u8; FIELD_BYTES]; N],
) -> Result<()> {
    verify_with_setter(parameters, official, product, public, false)
}

#[cfg(feature = "published-bridges")]
pub(crate) fn verify_published<const N: usize>(
    parameters: &[u8],
    official: &[u8; PROOF_BYTES],
    product: &[u8; PROOF_BYTES],
    public: &[[u8; FIELD_BYTES]; N],
) -> Result<()> {
    verify_with_setter(parameters, official, product, public, true)
}

fn verify_with_setter<const N: usize>(
    parameters: &[u8],
    official: &[u8; PROOF_BYTES],
    product: &[u8; PROOF_BYTES],
    public: &[[u8; FIELD_BYTES]; N],
    published: bool,
) -> Result<()> {
    let (parameter_bytes, header, circuit) = match N {
        5 => (OUTPUT_PARAMETER_BYTES, b"SAV1\x01", "Output"),
        7 => (SPEND_PARAMETER_BYTES, b"SAV1\x00", "Spend"),
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "unknown Sapling public input width",
            ))
        }
    };
    if parameters.len() != parameter_bytes {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "WASM verifier parameter length mismatch",
        ));
    }
    let glue = env::var_os("SAPLING_WASM_VERIFY_MODULE").ok_or_else(|| {
        Error::new(
            ErrorKind::NotFound,
            "set SAPLING_WASM_VERIFY_MODULE to the generated Node module",
        )
    })?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasm-verify/verify.cjs");
    // The separate watchdog can interrupt blocked transfer or synchronous WASM.
    let mut command = Command::new("timeout");
    command.args(["--kill-after=5s", "300s", "node"]);
    command.arg(script).arg(glue);
    let description = if published {
        command.arg("--published");
        "published parameters and both proofs"
    } else {
        "ceremony proof bytes"
    };
    let marker = format!("Verified Sapling {circuit} {description} through WASM");
    relay(
        &mut command,
        &[header, parameters, official, product, public.as_flattened()],
        &format!("{marker}\n"),
    )?;
    println!("{marker}");
    Ok(())
}

fn relay(command: &mut Command, parts: &[&[u8]], expected: &str) -> Result<()> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let written = {
        let mut input = child.stdin.take().expect("piped child stdin");
        parts.iter().try_for_each(|part| input.write_all(part))
    };
    // The child emits only its completion marker, after consuming stdin at EOF.
    let mut output = Vec::with_capacity(expected.len() + 1);
    let read = child
        .stdout
        .take()
        .expect("piped child stdout")
        .take((expected.len() + 1) as u64)
        .read_to_end(&mut output);
    let status = child.wait()?;
    if !status.success() {
        return Err(Error::other(format!(
            "Sapling WASM verifier exited with {status}"
        )));
    }
    written?;
    read?;
    if output != expected.as_bytes() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "unexpected Sapling WASM verifier output",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_exact_marker_after_input_eof() {
        let mut child = Command::new("timeout");
        child.args(["--kill-after=1s", "2s", "cat"]);
        relay(&mut child, &[b"one", b" two\n"], "one two\n").unwrap();

        let mut child = Command::new("timeout");
        child.args(["--kill-after=1s", "2s", "cat"]);
        assert_eq!(
            relay(&mut child, &[b"one", b" two\nextra"], "one two\n")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData,
        );
    }

    #[test]
    fn checks_frame_widths_before_starting_child() {
        let proof = [0; PROOF_BYTES];
        for error in [
            verify(&[], &proof, &proof, &[[0; FIELD_BYTES]; 5]).unwrap_err(),
            verify(&[], &proof, &proof, &[[0; FIELD_BYTES]; 7]).unwrap_err(),
        ] {
            assert_eq!(error.to_string(), "WASM verifier parameter length mismatch");
        }
        assert_eq!(
            verify(&[], &proof, &proof, &[[0; FIELD_BYTES]; 6])
                .unwrap_err()
                .to_string(),
            "unknown Sapling public input width",
        );
    }

    #[test]
    fn deadline_covers_child_that_never_reads() {
        let mut child = Command::new("timeout");
        child.args(["--kill-after=1s", "0.2s", "sleep", "20"]);
        let input = vec![0u8; 2 * 1024 * 1024];
        let error = relay(&mut child, &[&input], "done\n").unwrap_err();
        assert!(error.to_string().contains("124"), "{error}");
    }

    #[test]
    fn deadline_covers_child_after_input_eof() {
        let mut child = Command::new("timeout");
        child.args([
            "--kill-after=1s",
            "0.2s",
            "sh",
            "-c",
            "cat >/dev/null; exec sleep 20",
        ]);
        let error = relay(&mut child, &[b"input"], "done\n").unwrap_err();
        assert!(error.to_string().contains("124"), "{error}");
    }
}
