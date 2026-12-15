# RedDSA generated WASM transport check

Use the `[test-reddsa-wasm]` commit marker on the `dev` branch. The job builds
the standalone library, runs the official pinned wasm-bindgen CLI with its
Node.js target, then checks all twelve generated RedDSA exports. Run the
same check from this directory with `bash prepare-node.sh /absolute/temp/path`.

The fixture has four rows in Jubjub SpendAuth, Jubjub Binding, Pallas
SpendAuth and Pallas Binding order. Each row contains a domain label,
the compressed public key, a signature, the zero-secret public key, and
an empty-message signature. All inputs are synthetic. The ordinary key
is the canonical little-endian encoding of one. Fixed ASCII messages and
caller-provided 80-byte test randomness are in the Node check. The fixture
rows matched both the baseline and updated native C transport. These are
transport regression vectors from the same product implementation.

The isolated source includes the MIT-licensed RedDSA WASM wrapper and leaf,
Jubjub and Pallas arithmetic and codecs, and the required core primitives.
It keeps the wrapper's WASM and allocation feature gates. Test-only Rust
modules and the unused Pallas Pippenger and hash-to-curve blocks are absent.
The Pallas curve coefficient shared with compressed decoding is retained.
The check covers byte parity, public error behavior, and caller-owned JS
inputs. It makes no claim about WASM heap contents or execution timing.
