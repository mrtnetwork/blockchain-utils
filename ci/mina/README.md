# Archived Mina M4c Step verification

The runner checks the exact public Step proof, verification key and public
input in `tests/kats/mina`. Their lengths and SHA-256 digests are pinned in the
runner. The proof and key come from the existing archived external capture.
The capture's exact producer revision and command, and an independently
runnable official verifier for this same archived statement, are unconfirmed.

The archive describes a base Step proof with one public field, domain size
2,048, maximum polynomial size 65,536, three zero-knowledge rows, and no
prior challenges. The recorded proof has 16 IPA rounds. The fixture's public
input is a big-endian field encoding. The original archive parsers and the
test's original evaluation reader handle the remaining wire layout.

The historical product test runs with the existing deterministic reference
Vesta SRS of 65,536 points, generated from the reference hash-to-group rules.
It checks the opening and recomputes the linearization commitment and
evaluation and the combined inner product with the native Step transcript. It then feeds those
values to the existing native Step verifier. A missing and an altered
canonical public input exercise its existing rejection paths. This covers
the archived base Step statement. Recursive Wrap verification, independent
official proof acceptance and network SRS compatibility are outside this
test's scope.

Run the isolated package from the repository root with:

```sh
cargo run --locked --release --manifest-path ci/mina/step-oracle/Cargo.toml
```

The runtime derives the reference SRS and verifies the archived proof.
There is no bundled SRS, proving operation, signing operation, or other proof
fixture. See NOTICE for retained MIT and Apache-2.0 attribution.
