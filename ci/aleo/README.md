# Aleo inclusion tests

This Cargo workspace contains the source needed for Aleo state-path and V1 inclusion tests.
The tests construct synthetic local and global state paths.

To list the available tests:

```sh
cargo test --locked --offline -p bu-exec --lib -- --list
```

The independent matrix and official proof checks each use a locked Cargo
workspace and synthetic inputs. The proof check loads public mainnet SRS parts
through snarkVM and does not write proof artifacts.

The credits oracle compares the four transfer functions, join, split, and both
fees against snarkVM 4.12.0. Operations spending records exercise both V0 and
V1 inputs. Join spends two distinct records. Each case checks the request,
function, and response constraints, the complete assignment, and the public
inputs. The public transfer and fee parse the program rendered by snarkVM
at runtime.

```sh
cargo run --locked --release --manifest-path transfer-oracle/Cargo.toml
```

The proof harness sizes the authenticated public SRS with the BU prover and
the official verifying key. It proves both local and global inclusion cases
with distinct deterministic randomness for the synthetic fixtures.

```sh
cargo run --locked --release --manifest-path inclusion-proof/Cargo.toml
cargo run --locked --release --manifest-path mixed-proof/Cargo.toml
```

The mixed proof pairs a private transfer with proof of inclusion for the
same spent record. It orders circuits by the official circuit IDs and
checks the proof and a tampered public input with snarkVM.
