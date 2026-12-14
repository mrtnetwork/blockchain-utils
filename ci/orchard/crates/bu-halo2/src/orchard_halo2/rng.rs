//! RNG trait referenced by shared polynomial types.

use crate::orchard_halo2::field::PallasFp;

pub trait BlindRng {
    fn next_pallas(&mut self) -> PallasFp;
}
