# Sapling Output ceremony interoperability

This standalone Rust runner uses a deterministic ZIP32 default payment address and fixed synthetic note values shared by the reference and product Output circuits. The producers draw distinct Groth16 blinders from separate deterministic streams for this fixture. Each verifier decodes both 192-byte proofs and verifies them against the same five canonical public fields in order. Each verifier also rejects both proofs after the note commitment field changes.

The job runs on a push to `dev` with `[test-sapling-output]` in the commit message. It fetches the published Sapling Output parameter file into the runner's temporary directory. The runner verifies the exact 3,592,860-byte size and the full BLAKE2b-512 digest from published zcash_proofs 0.31.0 before either checked parameter decoder runs. The digest covers the ceremony transcript at the end of the file. The job removes the file on exit. Proof encodings stay in process memory.

The reference uses `sapling-crypto` 0.9.0 with its Bellman 0.15.0 circuit API, Jubjub 0.11.1 and BLS12-381 0.9.0. Its prover and verifier use `groth16` 0.2.0. The Cargo lockfile records these versions and the registry archive checksums.

## Check the build

Run from the repository root.

```bash
cargo +stable check --locked --manifest-path ci/sapling/output-oracle/Cargo.toml
```

The build check performs no parameter acquisition or proof operations.

## Product source projection

The workspace under `ci/sapling/output-oracle` uses the local crates under `ci/sapling/crates` and the accompanying MIT license. It retains the product's checked Zcash parameter and proof codecs, native BLS12-381 Groth16 proving and verification, and Sapling Output synthesis. Projected crate facades expose only the needed modules. The Sapling witness and prover modules retain the existing Output items from files shared with Spend. The fixed-base circuit keeps the original generated Pedersen segment table. The projection omits unrelated curve and chain modules, the Orchard and Sinsemilla tables, synthetic setup helpers and inline tests.
