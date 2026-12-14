# Sapling Spend synthesis interoperability

This runner compares a single synthetic depth-32 Sapling Spend witness
between the product and the published Sapling 0.9.0 circuit with Bellman
0.15.0. The fixed ZIP32 seed, external default address, and explicit note
values define eight notes in a tree prefix. The selected note is at
position 5. The official path root is checked against a separate fold
from the full prefix. Both implementations receive the same canonical
witness and depth.

The runner checks satisfaction and compares all eight independently
derived input values, indexed auxiliary assignments, the ordered
constraint matrices, and sparse A and B query support. It validates the
input-density padding in the product export separately. The reference
expects 98,777 synthesis rows. The product's sizes are measured from its
returned circuit.

Raw term order is reported for diagnosis. The normalized comparison
keeps the original input and auxiliary allocation indices and preserves
the row and A/B/C side order. It sums repeated coefficients in the field,
omits zero coefficients, and compares canonical 32-byte little-endian
coefficients in allocation order. A mismatch reports the first
differing row and side or the first differing auxiliary index.

The dev workflow runs on `[test-sapling-spend]` and synthesizes one
witness in each implementation. It uses no ceremony parameters or proof
generation. The runner leaves no serialized witness or proof artifacts.

From the repository root, type-check the pinned standalone package.

```bash
cargo +stable check --locked --manifest-path ci/sapling/spend-oracle/Cargo.toml
```

The Spend runner shares the native Rust source projection under
`ci/sapling/crates` with the Sapling Output runner. The additions retain
the product's existing Spend synthesis, its BLAKE2s and Merkle gadgets,
and the existing witness and query density interfaces.
