# Sapling Spend ceremony interoperability

This standalone Rust runner reuses the exact position-5, depth-32 ZIP32
fixture from the Spend synthesis oracle through the sibling
`spend-oracle/src/fixture.rs`. The fixture supplies seven independent
public fields in the order `rk.u, rk.v, cv.u, cv.v, anchor, nf0, nf1`.
The One allocation is checked and omitted from the verification input
slice.

## Check the build

From the repository root, type-check the pinned standalone package.

```bash
cargo +stable check --locked --manifest-path ci/sapling/spend-ceremony-oracle/Cargo.toml
```

The build check performs no parameter, fixture, or proof operations.

## Ceremony key and verification

The dev job runs on a push to `dev` with `[test-sapling-spend-ceremony]` in the commit message. It fetches
`https://download.z.cash/downloads/sapling-spend.params.part.1` over HTTPS
into job-local temporary storage with a bounded transfer. The published
zcash_proofs 0.31.0 downloader identifies part 2 as empty. The runner
requires exactly 47,958,396 bytes and the published BLAKE2b-512 digest
`8270785a1a0d0bc77196f000ee6d221c9c9894f55307bd9357c3f0105d31ca63991ab91324160d8f53e2bbd3c2633a6eb8bdf5205d822e7f3f73edac51b2b70c`
before processing any parameter header.

The uncompressed key tables contain IC 8, H 131,071, L 98,638, A 85,390,
B1 61,300 and B2 61,300 entries. These counts are checked in the authenticated
wire and again with both checked loaders before either proof starts. The
full digest covers the trailing ceremony transcript.

The reference uses the Sapling 0.9.0 Spend circuit and Groth16 0.2.0
through the Bellman 0.15.0 circuit API. The native runner uses the existing
explicit-randomness Spend ceremony entry point and scalar verifier. Both
provers use distinct deterministic blinding streams for this public
synthetic fixture. Both proof codecs round-trip each 192-byte encoding.
Each implementation verifies both proof encodings against the same seven
public fields and rejects both when only the anchor changes.
The job retains neither parameter nor proof artifacts.

The shared native source projection retains the existing Spend
`prove_spend_under_ceremony_params_with_randomness` and
`verify_with_scalars` bodies and the existing Sapling API names. The package uses the local
Rust crates under `ci/sapling/crates` and the accompanying MIT license.

## Expected dev output

```text
Authenticated Sapling Spend ceremony parameters
Matched Sapling Spend query tables IC=8 H=131071 L=98638 A=85390 B1=61300 B2=61300
Matched 7 canonical Sapling Spend public inputs
Verified 192-byte official Sapling Spend proof with official verifier
Verified 192-byte official Sapling Spend proof with product verifier
Verified 192-byte product Sapling Spend proof with official verifier
Verified 192-byte product Sapling Spend proof with product verifier
Rejected altered Sapling Spend anchor with both verifiers for both proofs
Verified Sapling Spend ceremony interoperability
```
