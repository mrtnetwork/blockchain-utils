//! Selected connector exports.

pub mod ffi;
/// Backend interface version (increments on breaking connector changes).
///
/// Reported by `bu_build_version` (FFI) and `backendVersion` (WASM) so callers
/// can refuse artifacts older than it understands.
#[cfg(any(feature = "ffi", feature = "wasm"))]
pub const BU_BUILD_VERSION: u32 = 1;
#[cfg(any(feature = "ffi", feature = "wasm"))]
pub const fn build_features() -> u32 {
    let mut f = 0u32;
    if cfg!(feature = "std") {
        f |= 1 << 0;
    }
    if cfg!(feature = "alloc") {
        f |= 1 << 1;
    }
    if cfg!(feature = "ffi") {
        f |= 1 << 2;
    }
    if cfg!(feature = "wasm") {
        f |= 1 << 3;
    }
    if cfg!(feature = "groth16") {
        f |= 1 << 4;
    }
    if cfg!(feature = "groth16-prover") {
        f |= 1 << 5;
    }
    if cfg!(feature = "poseidon-bn254") {
        f |= 1 << 6;
    }
    if cfg!(feature = "multicore") {
        f |= 1 << 7;
    }
    if cfg!(feature = "solana-zk") {
        f |= 1 << 8;
    }
    if cfg!(feature = "orchard-halo2") {
        f |= 1 << 9;
    }
    if cfg!(feature = "zcash-sapling") {
        f |= 1 << 10;
    }
    if cfg!(feature = "zcash-halo2") {
        f |= 1 << 11;
    }
    if cfg!(feature = "zcash-incrementalmerkle") {
        f |= 1 << 12;
    }
    if cfg!(feature = "hw") {
        f |= 1 << 13;
    }
    if cfg!(feature = "monero") {
        f |= 1 << 14;
    }
    if cfg!(feature = "aleo") {
        f |= 1 << 15;
    }
    if cfg!(feature = "aleo-prover") {
        f |= 1 << 16;
    }
    if cfg!(feature = "mina-verify") {
        f |= 1 << 17;
    }
    if cfg!(feature = "test-fixtures") {
        f |= 1 << 18;
    }
    f
}
