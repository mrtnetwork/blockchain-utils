# Bare Wasm FFI capability probe

This local cdylib calls nine existing Rust FFI functions through Node’s
WebAssembly API. The selected exports and their scalar reduction, allocation,
feature reporting, and checked global RNG bodies come directly from product
source. The local features preserve the selected FFI build’s
`ffi → std → alloc` chain. The standard-library RNG path uses the original
Mutex-backed state. Cargo resolves three local packages and zero registry
packages.

This projection checks the isolated ABI seam. The product umbrella’s
`blockchain_utils.wasm` dependency linkage, remaining exports, and browser
integration require separate verification. The runtime check allows the
standard Rust linker globals `__data_end` and `__heap_base` alongside the
nine exports and the exported memory.

The harness uses fixed synthetic bytes. It compares Ed25519 reduction with
Node BigInt, checks statuses with correctly backed buffers, and checks the
first two checked RNG fills from a fixed synthetic seed. Positive allocations
are bounded, disjoint, and owned by the Wasm allocator. The JavaScript harness
validates the current buffer on every view, including after a one-page grow.
It copies results out of Wasm memory and clears each owned buffer before
freeing it once using its original pointer and size.

From this directory, metadata and source checks are available offline.

```sh
cargo +stable metadata --offline --locked --format-version 1 --filter-platform wasm32-unknown-unknown --no-default-features --features ffi
cargo +stable check --offline --locked --release --lib --target wasm32-unknown-unknown --no-default-features --features ffi
node --check smoke.mjs
```

The runtime check is reserved for the approved dev runner.

```sh
cargo +stable build --offline --locked --release --lib --target wasm32-unknown-unknown --no-default-features --features ffi
node smoke.mjs
```
