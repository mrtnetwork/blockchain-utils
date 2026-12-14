//! Double generic gate (two vanilla-PLONK fan-in-2 gates per row).
//!
//! Witness layout: `(l1, r1, o1, l2, r2, o2)` in columns 0..5.
//! Coefficient layout: `(ql1, qr1, qo1, qm1, qc1, ql2, qr2, qo2, qm2, qc2)`
//! in columns 0..9. Each half enforces
//! `ql*l + qr*r + qo*o + qm*l*r + qc = 0`.

#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::vec::Vec;

use super::Cells;
use crate::kimchi::expr::Expr;

/// Selector column of the generic gate.
pub const SELECTOR: usize = super::GateType::Generic.selector_index();
/// Number of constraints produced by the gate.
pub const CONSTRAINTS: usize = 2;

/// Build the two generic-gate constraints.
pub fn constraints(cells: &Cells) -> Vec<Expr> {
    let mut out = Vec::with_capacity(CONSTRAINTS);
    for (base, witness_base) in [(0usize, 0usize), (5, 3)] {
        let left = cells.c(base);
        let right = cells.c(base + 1);
        let out_coeff = cells.c(base + 2);
        let mul = cells.c(base + 3);
        let constant = cells.c(base + 4);
        let l = cells.w(witness_base);
        let r = cells.w(witness_base + 1);
        let o = cells.w(witness_base + 2);
        out.push(
            left.mul(&l)
                .add(&right.mul(&r))
                .add(&out_coeff.mul(&o))
                .add(&mul.mul(&l).mul(&r))
                .add(&constant),
        );
    }
    out
}

/// The selector-weighted, α-combined constraint.
pub fn constraint(cells: &Cells) -> Expr {
    Expr::selector(SELECTOR).mul(&Expr::combine_alpha(&constraints(cells)))
}
