//! VarBaseMul gate constraints.
//!
//! Clean-room reconstruction from oracle Expr-tree dumps
//! (sentinel-varied execution captures; see K1 report).

use alloc::vec::Vec;

use super::{Cells, GateType};
use crate::kimchi::expr::{Challenge, Column, Expr, Row};
use crate::kimchi::F;

/// Selector column of the VarBaseMul gate.
pub const SELECTOR: usize = GateType::VarBaseMul.selector_index();
/// Number of constraints produced by the gate.
pub const CONSTRAINTS: usize = 21;

/// Build the 21 VarBaseMul constraints.
pub fn constraints(cells: &Cells) -> Vec<Expr> {
    alloc::vec![
        (((((((((((cells.w(4)).mul(&Expr::constant(F::from_u64(2)))).add(&cells.wn(2))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.wn(3))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.wn(4))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.wn(5))).mul(&Expr::constant(F::from_u64(2)))).add(&cells.wn(6))).add(&(cells.w(5)).neg()),
        ((cells.wn(2)).pow(2)).add(&(cells.wn(2)).neg()),
        (((cells.w(2)).add(&(cells.w(0)).neg())).mul(&cells.wn(7))).add(&((cells.w(3)).add(&((((cells.wn(2)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).neg())).neg()),
        ((((cells.w(3)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(2)).add(&((((cells.wn(7)).mul(&cells.wn(7))).add(&(cells.w(2)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(7))).neg())).mul(&((cells.w(3)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(2)).add(&((((cells.wn(7)).mul(&cells.wn(7))).add(&(cells.w(2)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(7))).neg()))).add(&((((cells.w(2)).add(&((((cells.wn(7)).mul(&cells.wn(7))).add(&(cells.w(2)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&(cells.w(2)).add(&((((cells.wn(7)).mul(&cells.wn(7))).add(&(cells.w(2)).neg())).add(&(cells.w(0)).neg())).neg()))).mul(&((cells.w(7)).add(&(cells.w(0)).neg())).add(&(cells.wn(7)).mul(&cells.wn(7))))).neg()),
        (((cells.w(8)).add(&cells.w(3))).mul(&(cells.w(2)).add(&((((cells.wn(7)).mul(&cells.wn(7))).add(&(cells.w(2)).neg())).add(&(cells.w(0)).neg())).neg()))).add(&(((cells.w(2)).add(&(cells.w(7)).neg())).mul(&((cells.w(3)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(2)).add(&((((cells.wn(7)).mul(&cells.wn(7))).add(&(cells.w(2)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(7))).neg()))).neg()),
        ((cells.wn(3)).pow(2)).add(&(cells.wn(3)).neg()),
        (((cells.w(7)).add(&(cells.w(0)).neg())).mul(&cells.wn(8))).add(&((cells.w(8)).add(&((((cells.wn(3)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).neg())).neg()),
        ((((cells.w(8)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(7)).add(&((((cells.wn(8)).mul(&cells.wn(8))).add(&(cells.w(7)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(8))).neg())).mul(&((cells.w(8)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(7)).add(&((((cells.wn(8)).mul(&cells.wn(8))).add(&(cells.w(7)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(8))).neg()))).add(&((((cells.w(7)).add(&((((cells.wn(8)).mul(&cells.wn(8))).add(&(cells.w(7)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&(cells.w(7)).add(&((((cells.wn(8)).mul(&cells.wn(8))).add(&(cells.w(7)).neg())).add(&(cells.w(0)).neg())).neg()))).mul(&((cells.w(9)).add(&(cells.w(0)).neg())).add(&(cells.wn(8)).mul(&cells.wn(8))))).neg()),
        (((cells.w(10)).add(&cells.w(8))).mul(&(cells.w(7)).add(&((((cells.wn(8)).mul(&cells.wn(8))).add(&(cells.w(7)).neg())).add(&(cells.w(0)).neg())).neg()))).add(&(((cells.w(7)).add(&(cells.w(9)).neg())).mul(&((cells.w(8)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(7)).add(&((((cells.wn(8)).mul(&cells.wn(8))).add(&(cells.w(7)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(8))).neg()))).neg()),
        ((cells.wn(4)).pow(2)).add(&(cells.wn(4)).neg()),
        (((cells.w(9)).add(&(cells.w(0)).neg())).mul(&cells.wn(9))).add(&((cells.w(10)).add(&((((cells.wn(4)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).neg())).neg()),
        ((((cells.w(10)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(9)).add(&((((cells.wn(9)).mul(&cells.wn(9))).add(&(cells.w(9)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(9))).neg())).mul(&((cells.w(10)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(9)).add(&((((cells.wn(9)).mul(&cells.wn(9))).add(&(cells.w(9)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(9))).neg()))).add(&((((cells.w(9)).add(&((((cells.wn(9)).mul(&cells.wn(9))).add(&(cells.w(9)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&(cells.w(9)).add(&((((cells.wn(9)).mul(&cells.wn(9))).add(&(cells.w(9)).neg())).add(&(cells.w(0)).neg())).neg()))).mul(&((cells.w(11)).add(&(cells.w(0)).neg())).add(&(cells.wn(9)).mul(&cells.wn(9))))).neg()),
        (((cells.w(12)).add(&cells.w(10))).mul(&(cells.w(9)).add(&((((cells.wn(9)).mul(&cells.wn(9))).add(&(cells.w(9)).neg())).add(&(cells.w(0)).neg())).neg()))).add(&(((cells.w(9)).add(&(cells.w(11)).neg())).mul(&((cells.w(10)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(9)).add(&((((cells.wn(9)).mul(&cells.wn(9))).add(&(cells.w(9)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(9))).neg()))).neg()),
        ((cells.wn(5)).pow(2)).add(&(cells.wn(5)).neg()),
        (((cells.w(11)).add(&(cells.w(0)).neg())).mul(&cells.wn(10))).add(&((cells.w(12)).add(&((((cells.wn(5)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).neg())).neg()),
        ((((cells.w(12)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(11)).add(&((((cells.wn(10)).mul(&cells.wn(10))).add(&(cells.w(11)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(10))).neg())).mul(&((cells.w(12)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(11)).add(&((((cells.wn(10)).mul(&cells.wn(10))).add(&(cells.w(11)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(10))).neg()))).add(&((((cells.w(11)).add(&((((cells.wn(10)).mul(&cells.wn(10))).add(&(cells.w(11)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&(cells.w(11)).add(&((((cells.wn(10)).mul(&cells.wn(10))).add(&(cells.w(11)).neg())).add(&(cells.w(0)).neg())).neg()))).mul(&((cells.w(13)).add(&(cells.w(0)).neg())).add(&(cells.wn(10)).mul(&cells.wn(10))))).neg()),
        (((cells.w(14)).add(&cells.w(12))).mul(&(cells.w(11)).add(&((((cells.wn(10)).mul(&cells.wn(10))).add(&(cells.w(11)).neg())).add(&(cells.w(0)).neg())).neg()))).add(&(((cells.w(11)).add(&(cells.w(13)).neg())).mul(&((cells.w(12)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(11)).add(&((((cells.wn(10)).mul(&cells.wn(10))).add(&(cells.w(11)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(10))).neg()))).neg()),
        ((cells.wn(6)).pow(2)).add(&(cells.wn(6)).neg()),
        (((cells.w(13)).add(&(cells.w(0)).neg())).mul(&cells.wn(11))).add(&((cells.w(14)).add(&((((cells.wn(6)).mul(&Expr::constant(F::from_u64(2)))).add(&(Expr::constant(F::from_u64(1))).neg())).mul(&cells.w(1))).neg())).neg()),
        ((((cells.w(14)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(13)).add(&((((cells.wn(11)).mul(&cells.wn(11))).add(&(cells.w(13)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(11))).neg())).mul(&((cells.w(14)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(13)).add(&((((cells.wn(11)).mul(&cells.wn(11))).add(&(cells.w(13)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(11))).neg()))).add(&((((cells.w(13)).add(&((((cells.wn(11)).mul(&cells.wn(11))).add(&(cells.w(13)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&(cells.w(13)).add(&((((cells.wn(11)).mul(&cells.wn(11))).add(&(cells.w(13)).neg())).add(&(cells.w(0)).neg())).neg()))).mul(&((cells.wn(0)).add(&(cells.w(0)).neg())).add(&(cells.wn(11)).mul(&cells.wn(11))))).neg()),
        (((cells.wn(1)).add(&cells.w(14))).mul(&(cells.w(13)).add(&((((cells.wn(11)).mul(&cells.wn(11))).add(&(cells.w(13)).neg())).add(&(cells.w(0)).neg())).neg()))).add(&(((cells.w(13)).add(&(cells.wn(0)).neg())).mul(&((cells.w(14)).mul(&Expr::constant(F::from_u64(2)))).add(&(((cells.w(13)).add(&((((cells.wn(11)).mul(&cells.wn(11))).add(&(cells.w(13)).neg())).add(&(cells.w(0)).neg())).neg())).mul(&cells.wn(11))).neg()))).neg())
    ]
}

/// The selector-weighted, α-combined constraint.
pub fn constraint(cells: &Cells) -> Expr {
    Expr::selector(SELECTOR).mul(&Expr::combine_alpha(&constraints(cells)))
}
