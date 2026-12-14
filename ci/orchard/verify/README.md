# Orchard verification interoperability

This standalone package verifies four serialized single-action proofs from the published Orchard 0.16.0 crate under the corresponding Orchard/Halo2 and product verification keys. It loads each fixture from the resolved registry package and checks its SHA-256, length and flags. The repository contains no fixture copies.

The pinned Orchard source is revision `8190e4d9b7e9c0140964e88b71f95276d2b50470` and is available under MIT or Apache-2.0. Its fixture writer, reader and verification tests are in `src/circuit.rs`, and all four files are in the published archive. The pinned Halo2 0.4.1 source is revision `8fa89d972dab7ee7314b5e1564e35edb5086f955`.

Run from `ci/orchard/verify`. The manifest path passed to the runner comes from the locked registry dependency graph.

```bash
reference_manifest="$(
  cargo metadata --locked --format-version 1 |
    python3 -c 'import json, sys; matches = [p for p in json.load(sys.stdin)["packages"] if p["name"] == "orchard" and p["version"] == "0.16.0" and (p["source"] or "").startswith("registry+")]; assert len(matches) == 1; print(matches[0]["manifest_path"])'
)"
cargo run --locked --release -- "$reference_manifest"
```

The runner reports each proof only after both verification implementations accept it. Success concludes with `Verified 4 pinned Orchard proofs with official and product verifiers`. The run covers the fixed circuit, both NU6.3 circuit-level cross-address flags, and the archived pre-NU6.2 proof under the historical verifier and product wire version 0.

The historical registry fixture is separate from the product's two archived Orchard KATs. Its instance row 9 is zero, while the product's `orchard_test2_vectors` KAT pairs row 9 equal to one with its original proof.

## Product source projection

The harness is a separate Cargo workspace. Its local `bu-halo2`,
`bu-curves`, and `bu-core` packages are under `../crates` and carry
the product MIT license in `../LICENSE-MIT`.

The projection preserves the product verifier, circuit and key synthesis,
transcript, Pasta arithmetic and codecs, and generated tables. The instance
bridge keeps the product version and public-input decoders. The Orchard
verifier wrapper comes from the product's shared prover/verifier module and
keeps its existing verifier path.

Crate roots expose the modules needed to compile this verifier. The
projection omits the separate prover, proof-production assignment,
witness bridge and RNG implementations, unused Pasta hash-to-curve routines,
and local unit tests. Shared PLONK, polynomial and arithmetic modules remain
where the verifier uses them.
