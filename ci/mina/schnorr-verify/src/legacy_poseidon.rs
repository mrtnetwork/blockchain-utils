//! Legacy (pre-Kimchi) Mina Poseidon over the Pallas base field.
//!
//! Mirrors the Dart `MinaPoseidonHash` legacy parameter set
//! (`lib/crypto/crypto/hash/mina/mina_poseidon.dart`): width 3, rate 2,
//! `x^5` S-box, 63 full rounds, no partial rounds, full MDS, and an
//! initial ARK (offset = 1). The permutation adds round-constant row 0
//! before the first round, then each round applies S-box -> MDS -> ARK
//! with row `round + 1` (Dart `permute(legacy: true)`).
//!
//! The sponge mirrors Dart `_update`: absorb rate-sized blocks (zero
//! padded) into lanes 0..2, permuting after every block (including a
//! final partial block); an empty input permutes the initial state
//! once. The digest is lane 0.

use super::spec_const::{LEGACY_FULL_ROUNDS, LEGACY_MDS_FP, LEGACY_RC_FP};
use bu_curves::curve::pallas::Fe;

/// Legacy signature prefix state for `MinaSignatureMainnet`
/// (Montgomery limbs, from Dart `prefixHashesLegacy`).
pub(crate) const LEGACY_MAINNET_PREFIX_STATE: [[u64; 4]; 3] = [
    [0x0c21e7c13c81e894, 0x710189d783717f27, 0x7825ac132f04e050, 0x06fd140c96a52f28],
    [0x25611817aeec99d8, 0x24e1697f7e63d4b4, 0x13dabc79c3b8bba9, 0x232c7b1c778fbd08],
    [0x70bff575f3c9723c, 0x96818a1c2ae2e7ef, 0x2eec149ee0aacb0c, 0x0ecf6e7248a576ad],
];

/// Legacy signature prefix state for `CodaSignature*******`
/// (Montgomery limbs, from Dart `prefixHashesLegacy`).
pub(crate) const LEGACY_NONMAINNET_PREFIX_STATE: [[u64; 4]; 3] = [
    [0x67097c15f1a46d64, 0xc76fd61db3c20173, 0x0bdf9f393b220a17, 0x10c0e352378ab1fd],
    [0x057dbbe3a20c2a32, 0x486f1b93a41e04c7, 0xa21341e97da1bdc1, 0x24a095608e4bf2e9],
    [0xd4559679d839ff92, 0x577371d495f4d71b, 0x3227c7db607b3ded, 0x2ca212648a12291e],
];

/// Legacy Mina Poseidon parameters over Fp (63 rounds, `x^5`).
#[derive(Clone, Copy)]
pub(crate) struct LegacyPoseidon {
    mds: [[Fe; 3]; 3],
    rc: [[Fe; 3]; 64],
}

impl LegacyPoseidon {
    /// Build parameters from the Montgomery tables in [`super::spec_const`].
    pub(crate) fn new() -> Self {
        let mut mds = [[Fe::zero(); 3]; 3];
        for (row, src) in mds.iter_mut().zip(LEGACY_MDS_FP.iter()) {
            for (dst, limbs) in row.iter_mut().zip(src.iter()) {
                *dst = Fe::from_raw_mont(*limbs);
            }
        }
        let mut rc = [[Fe::zero(); 3]; 64];
        for (round, src) in rc.iter_mut().zip(LEGACY_RC_FP.iter()) {
            for (dst, limbs) in round.iter_mut().zip(src.iter()) {
                *dst = Fe::from_raw_mont(*limbs);
            }
        }
        Self { mds, rc }
    }

    /// Apply the legacy 63-round permutation in place.
    ///
    /// Initial ARK with row 0, then for each of the 63 rounds: `x^5` on
    /// every lane, `state = MDS * state`, then ARK with row `round + 1`.
    pub(crate) fn permute(&self, state: &mut [Fe; 3]) {
        for i in 0..3 {
            state[i] = state[i].add(&self.rc[0][i]);
        }
        for round in 0..LEGACY_FULL_ROUNDS {
            for x in state.iter_mut() {
                // x^5 = (x^2)^2 * x.
                let x2 = x.square();
                *x = x2.square().mul(&*x);
            }
            let previous = *state;
            let mut next = [Fe::zero(); 3];
            for i in 0..3 {
                let mut acc = Fe::zero();
                for j in 0..3 {
                    acc = acc.add(&self.mds[i][j].mul(&previous[j]));
                }
                next[i] = acc.add(&self.rc[round + 1][i]);
            }
            *state = next;
        }
    }
}

/// Dart `_update`: absorb `input` into `initial` in rate-2 blocks
/// (zero padded), permuting after each block; return lane 0.
pub(crate) fn hash_with_prefix_state(initial: [Fe; 3], input: &[Fe]) -> Fe {
    let params = LegacyPoseidon::new();
    hash_with_prefix_state_params(&params, initial, input)
}

fn hash_with_prefix_state_params(params: &LegacyPoseidon, initial: [Fe; 3], input: &[Fe]) -> Fe {
    let mut state = initial;
    if input.is_empty() {
        params.permute(&mut state);
        return state[0];
    }
    let blocks = ((input.len() + 1) / 2) * 2;
    let mut block = 0usize;
    while block < blocks {
        for i in 0..2 {
            let index = block + i;
            let value = if index < input.len() {
                input[index]
            } else {
                Fe::zero()
            };
            state[i] = state[i].add(&value);
        }
        params.permute(&mut state);
        block += 2;
    }
    state[0]
}
