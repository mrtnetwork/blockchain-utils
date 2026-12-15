# Sapling streaming verifying keys

The opt-in dev test streams the complete Spend and Output parameter files
through the product loader, then compares the result with the authenticated
slice loader. It checks the entire streamed byte count, bounded reads, the EOF
probe, the IC count, and the canonical typed key encoding. The comparison
holds one full file in memory on the slice side. Neither route parses proving
queries during this test.

The download URL, HTTP status and size checks reuse the settings in
[`sapling-joint-signatures.yml`](../../../.github/workflows/sapling-joint-signatures.yml).
`src/published.rs` retains the whole-file BLAKE2b-512 pins from `zcash_proofs`
0.31.0. The SHA-256 checks below pin only the typed key encoding after each
loader has authenticated the complete file.

| Kind | Complete file bytes | IC entries | Compressed typed key bytes | Typed key SHA-256 |
| --- | ---: | ---: | ---: | --- |
| Spend | 47,958,396 | 8 | 724 | `757afa4414ef38ba82bed2d44baa32719f221f09f1e0b0e142af269cca405e04` |
| Output | 3,592,860 | 6 | 628 | `e402f5c5f0498b4ec732263a31d079dcfe58196b0d9195bbd38e2dbfb5106fdb` |

The typed pins come from the product's public ceremony VK prefix fixtures
`tests/vectors/spend_ceremony_vk.bin` and `tests/vectors/output_ceremony_vk.bin`.
Their uncompressed Bellman widths are 1,636 and 1,444 bytes, with respective
SHA-256 values
`e0e847a3937ce78989e3416e908439a1d853287863645095d5e2bbadeeec9869` and
`d7a655f6f58745f17bf5344682d25d15967e39b575d072335e14ace0a871bd0c`.

The projection uses the existing Sapling `bu-core`, `bu-curves` and
`bu-groth16` packages. It retains the installed Rust streaming and slice
loader bodies, the checked Bellman VK decode, and the existing typed key
encoder. See the [Sapling projection license](../LICENSE-MIT).
