//! CompleteAdd gate constraints.
//!
//! Clean-room reconstruction from oracle Expr-tree dumps
//! (sentinel-varied execution captures; see K1 report).

use alloc::vec::Vec;

use super::{Cells, GateType};
use crate::kimchi::expr::{Challenge, Column, Expr, Row};
use crate::kimchi::F;

/// Selector column of the CompleteAdd gate.
pub const SELECTOR: usize = GateType::CompleteAdd.selector_index();
/// Number of constraints produced by the gate.
pub const CONSTRAINTS: usize = 7;

/// Build the 7 CompleteAdd constraints.
pub fn constraints(cells: &Cells) -> Vec<Expr> {
    alloc::vec![
        ((cells.w(10)).mul(&(cells.w(2)).add(&(cells.w(0)).neg()))).add(&((Expr::constant(F::from_u64(1))).add(&(cells.w(7)).neg())).neg()),
        (cells.w(7)).mul(&(cells.w(2)).add(&(cells.w(0)).neg())),
        ((cells.w(7)).mul(&(((cells.w(8)).mul(&Expr::constant(F::from_u64(2)))).mul(&cells.w(1))).add(&(((cells.w(0)).mul(&cells.w(0))).mul(&Expr::constant(F::from_u64(3)))).neg()))).add(&((Expr::constant(F::from_u64(1))).add(&(cells.w(7)).neg())).mul(&(((cells.w(2)).add(&(cells.w(0)).neg())).mul(&cells.w(8))).add(&((cells.w(3)).add(&(cells.w(1)).neg())).neg()))),
        (((cells.w(0)).add(&cells.w(2))).add(&cells.w(4))).add(&((cells.w(8)).mul(&cells.w(8))).neg()),
        (((cells.w(8)).mul(&(cells.w(0)).add(&(cells.w(4)).neg()))).add(&(cells.w(1)).neg())).add(&(cells.w(5)).neg()),
        ((cells.w(3)).add(&(cells.w(1)).neg())).mul(&(cells.w(7)).add(&(cells.w(6)).neg())),
        (((cells.w(3)).add(&(cells.w(1)).neg())).mul(&cells.w(9))).add(&(cells.w(6)).neg())
    ]
}

/// The selector-weighted, α-combined constraint.
pub fn constraint(cells: &Cells) -> Expr {
    Expr::selector(SELECTOR).mul(&Expr::combine_alpha(&constraints(cells)))
}
