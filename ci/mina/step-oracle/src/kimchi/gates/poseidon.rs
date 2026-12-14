//! Poseidon gate constraints.
//!
//! Clean-room reconstruction from oracle Expr-tree dumps
//! (sentinel-varied execution captures; see K3 report).

use alloc::vec::Vec;

use super::{Cells, GateType};
use crate::kimchi::expr::{Challenge, Column, Expr, Row};
use crate::kimchi::F;
use crate::mina_poseidon::spec_const::MDS_FP;

/// Selector column of the Poseidon gate.
pub const SELECTOR: usize = GateType::Poseidon.selector_index();
/// Number of constraints produced by the gate.
pub const CONSTRAINTS: usize = 15;

/// Build the 15 Poseidon constraints.
/// The Poseidon MDS matrix over the circuit field.
pub fn mds() -> [[F; 3]; 3] {
    let mut out = [[F::zero(); 3]; 3];
    for (i, row) in out.iter_mut().enumerate() {
        for (j, value) in row.iter_mut().enumerate() {
            *value = F::from_raw_mont(MDS_FP[i][j]);
        }
    }
    out
}

/// Witness columns holding the state lanes for `round` (0..5).
pub fn state_columns(round: usize) -> [usize; 3] {
    const COLUMNS: [[usize; 3]; 5] = [[0, 1, 2], [6, 7, 8], [9, 10, 11], [12, 13, 14], [3, 4, 5]];
    COLUMNS[round]
}

pub fn constraints(cells: &Cells) -> Vec<Expr> {
    alloc::vec![
        (cells.w(6)).add(&((((cells.c(0)).add(&((cells.w(0)).pow(7)).mul(&Expr::constant(F::from_raw_mont([2532690775589609205, 7938116364903370193, 16554869426714908946, 677630821195493100]))))).add(&((cells.w(1)).pow(7)).mul(&Expr::constant(F::from_raw_mont([942815583242695711, 15399508171021167436, 3807719456837435525, 4227390243597387851]))))).add(&((cells.w(2)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3293390807502678304, 15418680726663390651, 10598262429826243791, 1571066160102103735]))))).neg()),
        (cells.w(7)).add(&((((cells.c(1)).add(&((cells.w(0)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3663983376091127252, 5643375183679686432, 7990436143682341330, 3503737996793712618]))))).add(&((cells.w(1)).pow(7)).mul(&Expr::constant(F::from_raw_mont([4117691600026676822, 6105727324204350339, 1814404200267065770, 4025513558180788390]))))).add(&((cells.w(2)).pow(7)).mul(&Expr::constant(F::from_raw_mont([10391879036030682437, 11386137296196087899, 8244118096231685512, 1810660198662575241]))))).neg()),
        (cells.w(8)).add(&((((cells.c(2)).add(&((cells.w(0)).pow(7)).mul(&Expr::constant(F::from_raw_mont([15218009002022180921, 13429481963513644484, 1946613907195701257, 220607880612937655]))))).add(&((cells.w(1)).pow(7)).mul(&Expr::constant(F::from_raw_mont([6931295970754823485, 573270156658500833, 13170902311039766554, 3744393984891391700]))))).add(&((cells.w(2)).pow(7)).mul(&Expr::constant(F::from_raw_mont([14868836402690638109, 11936728070856635422, 6758007995642767086, 4139298735191211318]))))).neg()),
        (cells.w(9)).add(&((((cells.c(3)).add(&((cells.w(6)).pow(7)).mul(&Expr::constant(F::from_raw_mont([2532690775589609205, 7938116364903370193, 16554869426714908946, 677630821195493100]))))).add(&((cells.w(7)).pow(7)).mul(&Expr::constant(F::from_raw_mont([942815583242695711, 15399508171021167436, 3807719456837435525, 4227390243597387851]))))).add(&((cells.w(8)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3293390807502678304, 15418680726663390651, 10598262429826243791, 1571066160102103735]))))).neg()),
        (cells.w(10)).add(&((((cells.c(4)).add(&((cells.w(6)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3663983376091127252, 5643375183679686432, 7990436143682341330, 3503737996793712618]))))).add(&((cells.w(7)).pow(7)).mul(&Expr::constant(F::from_raw_mont([4117691600026676822, 6105727324204350339, 1814404200267065770, 4025513558180788390]))))).add(&((cells.w(8)).pow(7)).mul(&Expr::constant(F::from_raw_mont([10391879036030682437, 11386137296196087899, 8244118096231685512, 1810660198662575241]))))).neg()),
        (cells.w(11)).add(&((((cells.c(5)).add(&((cells.w(6)).pow(7)).mul(&Expr::constant(F::from_raw_mont([15218009002022180921, 13429481963513644484, 1946613907195701257, 220607880612937655]))))).add(&((cells.w(7)).pow(7)).mul(&Expr::constant(F::from_raw_mont([6931295970754823485, 573270156658500833, 13170902311039766554, 3744393984891391700]))))).add(&((cells.w(8)).pow(7)).mul(&Expr::constant(F::from_raw_mont([14868836402690638109, 11936728070856635422, 6758007995642767086, 4139298735191211318]))))).neg()),
        (cells.w(12)).add(&((((cells.c(6)).add(&((cells.w(9)).pow(7)).mul(&Expr::constant(F::from_raw_mont([2532690775589609205, 7938116364903370193, 16554869426714908946, 677630821195493100]))))).add(&((cells.w(10)).pow(7)).mul(&Expr::constant(F::from_raw_mont([942815583242695711, 15399508171021167436, 3807719456837435525, 4227390243597387851]))))).add(&((cells.w(11)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3293390807502678304, 15418680726663390651, 10598262429826243791, 1571066160102103735]))))).neg()),
        (cells.w(13)).add(&((((cells.c(7)).add(&((cells.w(9)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3663983376091127252, 5643375183679686432, 7990436143682341330, 3503737996793712618]))))).add(&((cells.w(10)).pow(7)).mul(&Expr::constant(F::from_raw_mont([4117691600026676822, 6105727324204350339, 1814404200267065770, 4025513558180788390]))))).add(&((cells.w(11)).pow(7)).mul(&Expr::constant(F::from_raw_mont([10391879036030682437, 11386137296196087899, 8244118096231685512, 1810660198662575241]))))).neg()),
        (cells.w(14)).add(&((((cells.c(8)).add(&((cells.w(9)).pow(7)).mul(&Expr::constant(F::from_raw_mont([15218009002022180921, 13429481963513644484, 1946613907195701257, 220607880612937655]))))).add(&((cells.w(10)).pow(7)).mul(&Expr::constant(F::from_raw_mont([6931295970754823485, 573270156658500833, 13170902311039766554, 3744393984891391700]))))).add(&((cells.w(11)).pow(7)).mul(&Expr::constant(F::from_raw_mont([14868836402690638109, 11936728070856635422, 6758007995642767086, 4139298735191211318]))))).neg()),
        (cells.w(3)).add(&((((cells.c(9)).add(&((cells.w(12)).pow(7)).mul(&Expr::constant(F::from_raw_mont([2532690775589609205, 7938116364903370193, 16554869426714908946, 677630821195493100]))))).add(&((cells.w(13)).pow(7)).mul(&Expr::constant(F::from_raw_mont([942815583242695711, 15399508171021167436, 3807719456837435525, 4227390243597387851]))))).add(&((cells.w(14)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3293390807502678304, 15418680726663390651, 10598262429826243791, 1571066160102103735]))))).neg()),
        (cells.w(4)).add(&((((cells.c(10)).add(&((cells.w(12)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3663983376091127252, 5643375183679686432, 7990436143682341330, 3503737996793712618]))))).add(&((cells.w(13)).pow(7)).mul(&Expr::constant(F::from_raw_mont([4117691600026676822, 6105727324204350339, 1814404200267065770, 4025513558180788390]))))).add(&((cells.w(14)).pow(7)).mul(&Expr::constant(F::from_raw_mont([10391879036030682437, 11386137296196087899, 8244118096231685512, 1810660198662575241]))))).neg()),
        (cells.w(5)).add(&((((cells.c(11)).add(&((cells.w(12)).pow(7)).mul(&Expr::constant(F::from_raw_mont([15218009002022180921, 13429481963513644484, 1946613907195701257, 220607880612937655]))))).add(&((cells.w(13)).pow(7)).mul(&Expr::constant(F::from_raw_mont([6931295970754823485, 573270156658500833, 13170902311039766554, 3744393984891391700]))))).add(&((cells.w(14)).pow(7)).mul(&Expr::constant(F::from_raw_mont([14868836402690638109, 11936728070856635422, 6758007995642767086, 4139298735191211318]))))).neg()),
        (cells.wn(0)).add(&((((cells.c(12)).add(&((cells.w(3)).pow(7)).mul(&Expr::constant(F::from_raw_mont([2532690775589609205, 7938116364903370193, 16554869426714908946, 677630821195493100]))))).add(&((cells.w(4)).pow(7)).mul(&Expr::constant(F::from_raw_mont([942815583242695711, 15399508171021167436, 3807719456837435525, 4227390243597387851]))))).add(&((cells.w(5)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3293390807502678304, 15418680726663390651, 10598262429826243791, 1571066160102103735]))))).neg()),
        (cells.wn(1)).add(&((((cells.c(13)).add(&((cells.w(3)).pow(7)).mul(&Expr::constant(F::from_raw_mont([3663983376091127252, 5643375183679686432, 7990436143682341330, 3503737996793712618]))))).add(&((cells.w(4)).pow(7)).mul(&Expr::constant(F::from_raw_mont([4117691600026676822, 6105727324204350339, 1814404200267065770, 4025513558180788390]))))).add(&((cells.w(5)).pow(7)).mul(&Expr::constant(F::from_raw_mont([10391879036030682437, 11386137296196087899, 8244118096231685512, 1810660198662575241]))))).neg()),
        (cells.wn(2)).add(&((((cells.c(14)).add(&((cells.w(3)).pow(7)).mul(&Expr::constant(F::from_raw_mont([15218009002022180921, 13429481963513644484, 1946613907195701257, 220607880612937655]))))).add(&((cells.w(4)).pow(7)).mul(&Expr::constant(F::from_raw_mont([6931295970754823485, 573270156658500833, 13170902311039766554, 3744393984891391700]))))).add(&((cells.w(5)).pow(7)).mul(&Expr::constant(F::from_raw_mont([14868836402690638109, 11936728070856635422, 6758007995642767086, 4139298735191211318]))))).neg())
    ]
}

/// The selector-weighted, α-combined constraint.
pub fn constraint(cells: &Cells) -> Expr {
    Expr::selector(SELECTOR).mul(&Expr::combine_alpha(&constraints(cells)))
}
