//! Gate constraints used by the archived base Step circuit.

pub mod complete_add;
pub mod endo_mul;
pub mod endo_mul_scalar;
pub mod generic;
pub mod poseidon;
pub mod var_base_mul;

#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::vec::Vec;

use super::{expr::Expr, F};

/// The gate types of Kimchi (Berkeley version).
///
/// The discriminants are also used as selector-column indices, matching the
/// order in which the verifier indexes gate selectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateType {
    /// Double generic arithmetic gate.
    Generic = 1,
    /// Complete affine curve addition.
    CompleteAdd = 2,
    /// Variable-base scalar multiplication.
    VarBaseMul = 3,
    /// Endomorphism-optimised scalar multiplication.
    EndoMul = 4,
    /// Endomorphism scalar decomposition.
    EndoMulScalar = 5,
    /// Poseidon permutation (five rounds per row).
    Poseidon = 6,
}

impl GateType {
    /// Selector column index of this gate.
    pub const fn selector_index(self) -> usize {
        self as usize
    }

    /// Number of gates with an associated selector column.
    pub const SELECTOR_COUNT: usize = 15;
}

/// Constants and helpers shared by gate constraint builders.
#[derive(Clone, Copy, Debug)]
pub struct Cells {
    /// Curve endomorphism coefficient, used by the `EndoMul` gate.
    pub endo: F,
}

impl Default for Cells {
    fn default() -> Self {
        Self::new(F::zero())
    }
}

impl Cells {
    /// Create a gate context with the given endomorphism coefficient.
    pub fn new(endo: F) -> Self {
        Self { endo }
    }

    /// Current-row witness cell.
    pub fn w(&self, col: usize) -> Expr {
        Expr::witness(col, super::expr::Row::Curr)
    }

    /// Next-row witness cell.
    pub fn wn(&self, col: usize) -> Expr {
        Expr::witness(col, super::expr::Row::Next)
    }

    /// Gate coefficient cell.
    pub fn c(&self, index: usize) -> Expr {
        Expr::coeff(index)
    }

    /// Selector of a gate.
    pub fn selector(&self, gate: GateType) -> Expr {
        Expr::selector(gate.selector_index())
    }

    /// Transcript challenge.
    pub fn challenge(&self, ch: super::expr::Challenge) -> Expr {
        Expr::challenge(ch)
    }

    /// Booleanity constraint `x^2 - x`.
    pub fn boolean(&self, x: &Expr) -> Expr {
        x.square().sub(x)
    }

    /// Crumb constraint `x(x-1)(x-2)(x-3)` (a value in `{0,1,2,3}`).
    pub fn crumb(&self, x: &Expr) -> Expr {
        x.mul(&x.sub(&Expr::constant(F::from_u64(1))))
            .mul(&x.sub(&Expr::constant(F::from_u64(2))))
            .mul(&x.sub(&Expr::constant(F::from_u64(3))))
    }

    /// `2^exponent` as a field constant.
    pub fn two_pow(exponent: u32) -> F {
        F::from_u64(2).pow_u64(u64::from(exponent))
    }

    /// `2^88`, the foreign-field limb base.
    pub fn two_to_limb() -> F {
        Self::two_pow(88)
    }

    /// `2^176`.
    pub fn two_to_2limb() -> F {
        Self::two_pow(176)
    }

    /// `2^264`.
    pub fn two_to_3limb() -> F {
        Self::two_pow(264)
    }
}

/// All constraints of a gate, without selector multiplication.
pub fn constraints(gate: GateType, cells: &Cells) -> Vec<Expr> {
    match gate {
        GateType::Generic => generic::constraints(cells),
        GateType::CompleteAdd => complete_add::constraints(cells),
        GateType::VarBaseMul => var_base_mul::constraints(cells),
        GateType::EndoMul => endo_mul::constraints(cells),
        GateType::EndoMulScalar => endo_mul_scalar::constraints(cells),
        GateType::Poseidon => poseidon::constraints(cells),
    }
}

/// The selector-weighted, α-combined constraint polynomial of a gate.
///
/// It vanishes on every satisfying assignment of the gate.
pub fn constraint(gate: GateType, cells: &Cells) -> Expr {
    cells
        .selector(gate)
        .mul(&Expr::combine_alpha(&constraints(gate, cells)))
}
