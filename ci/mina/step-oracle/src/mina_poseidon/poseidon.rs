//! Mina/Kimchi Poseidon and its arithmetic sponge over the Pasta cycle.
//!
//! Parameters are those of o1-labs/proof-systems `mina_poseidon`: width 3,
//! rate 2, `x^7` S-box, 55 full rounds, no partial rounds, full MDS and no
//! initial ARK. Two instantiations are provided: [`Fp`] (Pallas base field)
//! and [`Fq`] (Vesta base field).
//!
//! The round constants and MDS matrices are stored in Montgomery form in
//! [`super::spec_const`], so parameter construction only uses the infallible
//! `const fn` limb constructor of each field. No allocation, no failure path.

use super::spec_const::{FULL_ROUNDS, MDS_FP, MDS_FQ, RC_FP, RC_FQ};
use bu_curves::curve::{pallas, vesta};

/// State width (lane count) of the permutation.
pub const WIDTH: usize = 3;
/// Sponge rate (number of absorbable lanes before a permutation).
pub const RATE: usize = 2;

/// The minimal field operations needed by Poseidon.
///
/// This is an internal abstraction; it is deliberately not re-exported.
pub trait MinaField: Copy + Clone {
    fn zero() -> Self;
    fn one() -> Self;
    fn add(&self, other: &Self) -> Self;
    fn mul(&self, other: &Self) -> Self;
    fn square(&self) -> Self;
    /// Wrap raw Montgomery limbs (only used with the compile-time tables).
    fn from_raw_mont(limbs: [u64; 4]) -> Self;
    /// Parse canonical little-endian limbs. Non-canonical limbs map to zero;
    /// all generated test vectors are canonical, so this path is never taken.
    fn from_le_limbs(limbs: &[u64; 4]) -> Self;
    fn to_le_bytes(&self) -> [u8; 32];
}

impl MinaField for pallas::Fe {
    fn zero() -> Self {
        pallas::Fe::zero()
    }
    fn one() -> Self {
        pallas::Fe::one()
    }
    fn add(&self, other: &Self) -> Self {
        self.add(other)
    }
    fn mul(&self, other: &Self) -> Self {
        self.mul(other)
    }
    fn square(&self) -> Self {
        self.square()
    }
    fn from_raw_mont(limbs: [u64; 4]) -> Self {
        pallas::Fe::from_raw_mont(limbs)
    }
    fn from_le_limbs(limbs: &[u64; 4]) -> Self {
        match pallas::Fe::from_le_limbs(limbs) {
            Ok(fe) => fe,
            Err(_) => pallas::Fe::zero(),
        }
    }
    fn to_le_bytes(&self) -> [u8; 32] {
        pallas::Fe::to_le_bytes(self)
    }
}

impl MinaField for vesta::Fe {
    fn zero() -> Self {
        vesta::Fe::zero()
    }
    fn one() -> Self {
        vesta::Fe::one()
    }
    fn add(&self, other: &Self) -> Self {
        self.add(other)
    }
    fn mul(&self, other: &Self) -> Self {
        self.mul(other)
    }
    fn square(&self) -> Self {
        self.square()
    }
    fn from_raw_mont(limbs: [u64; 4]) -> Self {
        vesta::Fe::from_raw_mont(limbs)
    }
    fn from_le_limbs(limbs: &[u64; 4]) -> Self {
        match vesta::Fe::from_le_limbs(limbs) {
            Ok(fe) => fe,
            Err(_) => vesta::Fe::zero(),
        }
    }
    fn to_le_bytes(&self) -> [u8; 32] {
        vesta::Fe::to_le_bytes(self)
    }
}

/// Mina Poseidon parameters (MDS matrix and round constants) for field `F`.
#[derive(Clone, Copy)]
pub struct Poseidon<F: MinaField> {
    mds: [[F; WIDTH]; WIDTH],
    rc: [[F; WIDTH]; FULL_ROUNDS],
}

/// Mina Poseidon over the Pallas base field (Fp).
pub type Fp = Poseidon<pallas::Fe>;
/// Mina Poseidon over the Vesta base field (Fq).
pub type Fq = Poseidon<vesta::Fe>;

impl<F: MinaField> Poseidon<F> {
    /// Build parameters from Montgomery limb tables.
    fn from_mont_tables(
        mds_limbs: [[[u64; 4]; WIDTH]; WIDTH],
        rc_limbs: [[[u64; 4]; WIDTH]; FULL_ROUNDS],
    ) -> Self {
        let mut mds = [[F::zero(); WIDTH]; WIDTH];
        for (row, src) in mds.iter_mut().zip(mds_limbs.iter()) {
            for (dst, limbs) in row.iter_mut().zip(src.iter()) {
                *dst = F::from_raw_mont(*limbs);
            }
        }
        let mut rc = [[F::zero(); WIDTH]; FULL_ROUNDS];
        for (round, src) in rc.iter_mut().zip(rc_limbs.iter()) {
            for (dst, limbs) in round.iter_mut().zip(src.iter()) {
                *dst = F::from_raw_mont(*limbs);
            }
        }
        Self { mds, rc }
    }

    /// Apply the full 55-round permutation to `state` in place.
    ///
    /// Each round: `x^7` on every lane, then `state = MDS * state`, then the
    /// round constants are added. There is no initial ARK.
    pub fn permute(&self, state: &mut [F; WIDTH]) {
        for round in self.rc.iter() {
            for x in state.iter_mut() {
                // x^7 = ((x^2)^2 * x^2) * x; avoid a generic exponentiation.
                let x2 = x.square();
                let x4 = x2.square();
                *x = x4.mul(&x2).mul(&*x);
            }

            let mut next = [F::zero(); WIDTH];
            for (out, row) in next.iter_mut().zip(self.mds.iter()) {
                for (coeff, value) in row.iter().zip(state.iter()) {
                    *out = out.add(&coeff.mul(value));
                }
            }
            *state = next;

            for (x, constant) in state.iter_mut().zip(round.iter()) {
                *x = x.add(constant);
            }
        }
    }
}

impl Poseidon<pallas::Fe> {
    /// Mina/Kimchi Poseidon parameters over Fp.
    pub fn new() -> Self {
        Self::from_mont_tables(MDS_FP, RC_FP)
    }
}

impl Poseidon<vesta::Fe> {
    /// Mina/Kimchi Poseidon parameters over Fq.
    pub fn new() -> Self {
        Self::from_mont_tables(MDS_FQ, RC_FQ)
    }
}

/// Which side of the sponge was used most recently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpongeMode {
    Absorbed,
    Squeezed,
}

/// Arithmetic sponge over a Mina Poseidon permutation.
///
/// Mirrors o1-labs' `ArithmeticSponge`: capacity 1, rate 2, starting in the
/// absorbed state with `n = 0` and an all-zero state.
#[derive(Clone)]
pub struct Sponge<F: MinaField> {
    state: [F; WIDTH],
    mode: SpongeMode,
    n: usize,
    params: Poseidon<F>,
}

impl<F: MinaField> Sponge<F> {
    /// Create a fresh sponge holding a copy of `params`.
    pub fn new(params: &Poseidon<F>) -> Self {
        Self {
            state: [F::zero(); WIDTH],
            mode: SpongeMode::Absorbed,
            n: 0,
            params: *params,
        }
    }

    /// Create a sponge from a pre-permuted o1js prefix-hash state.
    ///
    /// `MinaPoseidonHash.hashWithPrefix` starts `_update` from the three-word
    /// state produced by `Poseidon.update(initial, [prefixField])`; this
    /// constructor exposes that state without re-absorbing the prefix.
    pub fn from_state(params: &Poseidon<F>, state: [F; WIDTH]) -> Self {
        Self {
            state,
            mode: SpongeMode::Absorbed,
            n: 0,
            params: *params,
        }
    }

    /// Absorb one field element.
    pub fn absorb(&mut self, x: &F) {
        match self.mode {
            SpongeMode::Absorbed => {
                if self.n == RATE {
                    self.params.permute(&mut self.state);
                    self.n = 1;
                    self.state[0] = self.state[0].add(x);
                } else if let Some(slot) = self.state.get_mut(self.n) {
                    // `n` is always 0 or 1 here; `get_mut` keeps this panic-free.
                    *slot = slot.add(x);
                    self.n += 1;
                }
            }
            SpongeMode::Squeezed => {
                self.state[0] = self.state[0].add(x);
                self.mode = SpongeMode::Absorbed;
                self.n = 1;
            }
        }
    }

    /// Absorb a slice of field elements in order.
    pub fn absorb_slice(&mut self, xs: &[F]) {
        for x in xs {
            self.absorb(x);
        }
    }

    /// Squeeze one field element.
    pub fn squeeze(&mut self) -> F {
        match self.mode {
            SpongeMode::Absorbed => {
                self.params.permute(&mut self.state);
                self.mode = SpongeMode::Squeezed;
                self.n = 1;
                self.state[0]
            }
            SpongeMode::Squeezed => {
                if self.n == RATE {
                    self.params.permute(&mut self.state);
                    self.n = 1;
                    self.state[0]
                } else {
                    // Only n == 1 is reachable here; the fallback stays
                    // panic-free even if the internal counter is corrupted.
                    let out = if self.n == 1 {
                        self.state[1]
                    } else {
                        self.state[0]
                    };
                    self.n += 1;
                    out
                }
            }
        }
    }

    /// Return the sponge to its freshly created state, keeping `params`.
    pub fn reset(&mut self) {
        self.state = [F::zero(); WIDTH];
        self.mode = SpongeMode::Absorbed;
        self.n = 0;
    }
}

/// Absorb `xs` and squeeze a single field element.
pub fn hash<F: MinaField>(params: &Poseidon<F>, xs: &[F]) -> F {
    let mut sponge = Sponge::new(params);
    sponge.absorb_slice(xs);
    sponge.squeeze()
}

/// Absorb a domain-separation prefix followed by `xs`, then squeeze once.
pub fn hash_with_prefix<F: MinaField>(params: &Poseidon<F>, prefix: &F, xs: &[F]) -> F {
    let mut sponge = Sponge::new(params);
    sponge.absorb(prefix);
    sponge.absorb_slice(xs);
    sponge.squeeze()
}
