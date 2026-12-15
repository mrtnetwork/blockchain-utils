
## Optional RedDSA check

The separate `[test-bare-wasm-reddsa]` dev check enables the `reddsa`
feature. It adds the twelve RedDSA C ABI exports to the existing nine
functions. The same three local packages are locked, and the compiled
module is required to have zero imports. Shared curve, hash, signing
source and synthetic fixtures come from `ci/reddsa/wasm-verify`.

The Node check passes widths and live linear-memory buffers through the
existing raw ABI, copies exact public key and signature results and
releases its own allocations. It uses a non-null buffer for empty
messages, checks unsigned pointer bounds and reacquires views after
memory growth. The fixed-width C parameters rely on caller validation.
The check covers the isolated artifact and the generated WASM runner
continues to have its own workflow.
