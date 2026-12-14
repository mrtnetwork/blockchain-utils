//! EndoMul gate constraints.
//!
//! Clean-room reconstruction from oracle Expr-tree dumps
//! (sentinel-varied execution captures; see K1 report).

use alloc::vec::Vec;

use super::{Cells, GateType};
use crate::kimchi::expr::{Challenge, Column, Expr, Row};
use crate::kimchi::F;

/// Selector column of the EndoMul gate.
pub const SELECTOR: usize = GateType::EndoMul.selector_index();
/// Number of constraints produced by the gate.
pub const CONSTRAINTS: usize = 12;

/// Build the 12 EndoMul constraints.
pub fn constraints(cells: &Cells) -> Vec<Expr> {
    alloc::vec![
        ((cells.w(11)).pow(2)).add(&(cells.w(11)).neg()),
        ((cells.w(12)).pow(2)).add(&(cells.w(12)).neg()),
        ((cells.w(13)).pow(2)).add(&(cells.w(13)).neg()),
        ((cells.w(14)).pow(2)).add(&(cells.w(14)).neg()),
        (((((Expr::constant(F::from_u64(1))).add(&(cells.w(11)).mul(&(Expr::constant(cells.endo)).add(&(Expr::constant(F::from_u64(1))).neg())))).mul(&cells.w(0))).add(&(cells.w(4)).neg())).mul(&cells.w(9))).add(&(((((cells.w(12)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).add(&(cells.w(5)).neg())).neg()),
        (((((cells.w(4)).mul(&Expr::constant(F::from_u64(2)))).add(&((cells.w(9)).mul(&cells.w(9))).neg())).add(&((Expr::constant(F::from_u64(1))).add(&(cells.w(11)).mul(&(Expr::constant(cells.endo)).add(&(Expr::constant(F::from_u64(1))).neg())))).mul(&cells.w(0)))).mul(&(((cells.w(4)).add(&(cells.w(7)).neg())).mul(&cells.w(9))).add(&(cells.w(8)).add(&cells.w(5))))).add(&(((cells.w(5)).mul(&Expr::constant(F::from_u64(2)))).mul(&(cells.w(4)).add(&(cells.w(7)).neg()))).neg()),
        (((cells.w(8)).add(&cells.w(5))).mul(&(cells.w(8)).add(&cells.w(5)))).add(&((((cells.w(4)).add(&(cells.w(7)).neg())).mul(&(cells.w(4)).add(&(cells.w(7)).neg()))).mul(&(((cells.w(9)).mul(&cells.w(9))).add(&(((Expr::constant(F::from_u64(1))).add(&(cells.w(11)).mul(&(Expr::constant(cells.endo)).add(&(Expr::constant(F::from_u64(1))).neg())))).mul(&cells.w(0))).neg())).add(&cells.w(7)))).neg()),
        (((((Expr::constant(F::from_u64(1))).add(&(cells.w(13)).mul(&(Expr::constant(cells.endo)).add(&(Expr::constant(F::from_u64(1))).neg())))).mul(&cells.w(0))).add(&(cells.w(7)).neg())).mul(&cells.w(10))).add(&(((((cells.w(14)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).add(&(cells.w(8)).neg())).neg()),
        (((((cells.w(7)).mul(&Expr::constant(F::from_u64(2)))).add(&((cells.w(10)).mul(&cells.w(10))).neg())).add(&((Expr::constant(F::from_u64(1))).add(&(cells.w(13)).mul(&(Expr::constant(cells.endo)).add(&(Expr::constant(F::from_u64(1))).neg())))).mul(&cells.w(0)))).mul(&(((cells.w(7)).add(&(cells.wn(4)).neg())).mul(&cells.w(10))).add(&(cells.wn(5)).add(&cells.w(8))))).add(&(((cells.w(8)).mul(&Expr::constant(F::from_u64(2)))).mul(&(cells.w(7)).add(&(cells.wn(4)).neg()))).neg()),
        (((cells.wn(5)).add(&cells.w(8))).mul(&(cells.wn(5)).add(&cells.w(8)))).add(&((((cells.w(7)).add(&(cells.wn(4)).neg())).mul(&(cells.w(7)).add(&(cells.wn(4)).neg()))).mul(&(((cells.w(10)).mul(&cells.w(10))).add(&(((Expr::constant(F::from_u64(1))).add(&(cells.w(13)).mul(&(Expr::constant(cells.endo)).add(&(Expr::constant(F::from_u64(1))).neg())))).mul(&cells.w(0))).neg())).add(&cells.wn(4)))).neg()),
        (((((((((cells.w(6)).mul(&Expr::constant(F::from_u64(2)))).add(&cells.w(11))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.w(12))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.w(13))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.w(14))).add(&(cells.wn(6)).neg()),
        ((((cells.w(4)).add(&(cells.w(7)).neg())).mul(&(cells.w(7)).add(&(cells.wn(4)).neg()))).mul(&cells.w(2))).add(&(Expr::constant(F::from_u64(1))).neg())
    ]
}

/// The selector-weighted, α-combined constraint.
pub fn constraint(cells: &Cells) -> Expr {
    Expr::selector(SELECTOR).mul(&Expr::combine_alpha(&constraints(cells)))
}
