# Fixed Mina Schnorr verification

This projection runs the product Rust verifier and the native C and generated
Node WASM verify exports against one fixed public testnet tuple. The canonical
changed message `[1,2,4]` and Mainnet domain both fail verification. Rust and
Node check short and long public-key and signature slices. The C export accepts
fixed-size key and signature pointers. Its test supplies full backing and checks
the length error on the separately sized fields blob.

The fixture is an existing known answer attributed to official `o1js@3.1.0`,
with the Berkeley test-vector provenance pinned at
[`a428f9b97817177ef4b5868cf148c0ac67a1048d`](https://github.com/o1-labs/o1js/blob/a428f9b97817177ef4b5868cf148c0ac67a1048d/src/mina-signer/src/test-vectors/berkeley.ts).
The signature bytes come from `MODERN_FIELDS_SIG_HEX` in the product
`crates/bu-kimchi/src/mina_schnorr.rs` test. The compressed public key is the
little-endian conversion of that test's published Montgomery x-coordinate
with the recorded even y parity. The npm implementation is not rerun here.

`fixtures/o1js-testnet-fields.bin` contains a 32-byte compressed key, 96 bytes
encoding `[1,2,3]` as three little-endian Pallas fields, then the 64-byte
signature (`r` LE followed by `s` LE). The packed input is empty, the wire
network is `0`, and the legacy selector is `0`. The fixture SHA-256 is
`f72d385ff786c6dd0c28a4183e17c60d15105dc742590737b55505c0bc64ed08`.

The projection reuses the existing Mina Poseidon and RedDSA Pallas sources
and retains the product's legacy challenge branch. The test exercises the
modern signature mode. See the [Mina NOTICE](../NOTICE),
[MIT license](../LICENSE-MIT), and [Apache-2.0 license](../LICENSES/Apache-2.0.txt).
