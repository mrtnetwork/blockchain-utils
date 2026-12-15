//! RNG trait referenced by shared polynomial types.

use crate::orchard_halo2::field::PallasFp;

pub trait BlindRng {
    fn next_pallas(&mut self) -> PallasFp;
}

/// ChaCha-backed blinding RNG (deterministic stream).
#[cfg(feature = "native-prove-oracle")]
pub struct ChaChaBlindRng {
    inner: bu_core::rng::ChaCha20Rng,
}

#[cfg(feature = "native-prove-oracle")]
impl ChaChaBlindRng {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            inner: bu_core::rng::ChaCha20Rng::from_seed(seed),
        }
    }

    /// Skip `n` bytes (fast-forward past witness-generation draws).
    pub fn skip_bytes(&mut self, n: usize) {
        let mut chunk = [0u8; 256];
        let mut left = n;
        while left > 0 {
            let take = core::cmp::min(left, 256);
            self.inner.next_bytes(take, &mut chunk[..take]);
            left -= take;
        }
    }
}

#[cfg(feature = "native-prove-oracle")]
impl BlindRng for ChaChaBlindRng {
    fn next_pallas(&mut self) -> PallasFp {
        let mut bytes = [0u8; 64];
        self.inner.next_bytes(64, &mut bytes);
        match PallasFp::from_le_bytes64_wrapping(&bytes) {
            Ok(v) => v,
            Err(_) => PallasFp::one(),
        }
    }
}
