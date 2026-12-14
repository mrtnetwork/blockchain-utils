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

The transfer oracle compares synthetic V0 and V1 cases with snarkVM 4.12.0.
Each case checks the request, function, and response constraints, the complete
assignment, and the public inputs.

```sh
cargo run --locked --release --manifest-path transfer-private-to-public-oracle/Cargo.toml
```
