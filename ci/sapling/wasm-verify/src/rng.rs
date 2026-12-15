//! Global RNG seeding for wasm-bindgen.
#![cfg(all(feature = "wasm", feature = "output-prove"))]

use bu_core::rng::{is_global_seeded, seed_global, try_global_fill};
use wasm_bindgen::prelude::*;

/// Seed global ChaCha20 once with a nonzero 32-byte seed.
#[wasm_bindgen(js_name = rngSeed)]
pub fn wasm_rng_seed(seed: &[u8]) -> bool {
    let Ok(seed) = seed.try_into() else {
        return false;
    };
    seed_global(seed)
}

/// True once the global RNG has been seeded.
#[wasm_bindgen(js_name = rngIsSeeded)]
pub fn wasm_rng_is_seeded() -> bool {
    is_global_seeded()
}

/// Fill `len` bytes from the initialized global RNG.
/// Throws if the RNG is unavailable.
#[wasm_bindgen(js_name = rngFill)]
pub fn wasm_rng_fill(len: usize) -> Result<Vec<u8>, JsValue> {
    let unavailable = || JsValue::from_str("rng is not seeded");
    if !is_global_seeded() {
        return Err(unavailable());
    }
    let mut out = vec![0u8; len];
    if try_global_fill(&mut out) {
        Ok(out)
    } else {
        Err(unavailable())
    }
}
