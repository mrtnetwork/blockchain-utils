//! Arithmetic expressions used by the Kimchi constraint system.
//!
//! The expression tree is intentionally small: field constants, column atoms,
//! challenges, negation, addition, multiplication and (constant-exponent)
//! powers. It is rich enough for every Kimchi gate and for the permutation,
//! lookup and quotient arguments, while staying easy to evaluate in
//! `no_std` + `alloc`.

#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::boxed::Box;
#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::boxed::Box;
#[cfg(feature = "std")]
use std::vec::Vec;

use super::{value_or_zero, F, COLUMNS};

/// Row relative to the proof's evaluation point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// The current row, `x`.
    Curr,
    /// The next row, `ω x`.
    Next,
}

impl Row {
    /// Index into a two-element `[Curr, Next]` array.
    pub const fn index(self) -> usize {
        match self {
            Row::Curr => 0,
            Row::Next => 1,
        }
    }
}

/// Challenges used by the Berkeley version of Kimchi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// Constraint aggregation challenge.
    Alpha,
    /// Permutation/lookup challenge.
    Beta,
    /// Permutation/lookup additive challenge.
    Gamma,
    /// Joint-lookup column combiner.
    JointCombiner,
    /// Joint-lookup table-id combiner (`joint^k`).
    TableIdCombiner,
}

impl Challenge {
    /// Position in the challenge array of [`EvalEnv`].
    pub const fn index(self) -> usize {
        match self {
            Challenge::Alpha => 0,
            Challenge::Beta => 1,
            Challenge::Gamma => 2,
            Challenge::JointCombiner => 3,
            Challenge::TableIdCombiner => 4,
        }
    }
}

/// An atom that can appear in a Kimchi constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    /// Witness column `w_i`.
    Witness(usize),
    /// Gate coefficient column `c_i` (also holds Poseidon round constants).
    Coefficient(usize),
    /// Gate selector column.
    Selector(usize),
    /// Permutation polynomial `σ_i`.
    Sigma(usize),
    /// Permutation grand-product accumulator `z`.
    Z,
    /// Sorted lookup column `s_i`.
    LookupSorted(usize),
    /// Lookup grand-product accumulator.
    LookupAggreg,
    /// Joint lookup table column.
    LookupTable,
    /// Lookup-pattern selector.
    LookupKind(usize),
    /// The evaluation point `x`.
    X,
    /// The (unnormalised) first-row Lagrange basis `L_1`.
    L1,
    /// The (unnormalised) last-row Lagrange basis.
    Last,
}

/// A Kimchi constraint expression over [`F`].
#[derive(Clone, Debug)]
pub enum Expr {
    /// Field constant.
    Const(F),
    /// A column atom at a row.
    Atom(Column, Row),
    /// A transcript challenge.
    ChallengeTerm(Challenge),
    /// Unary negation.
    Neg(Box<Expr>),
    /// Binary addition.
    Sum(Box<Expr>, Box<Expr>),
    /// Binary multiplication.
    Prod(Box<Expr>, Box<Expr>),
    /// Raise to a constant exponent.
    Pow(Box<Expr>, u32),
}

impl Expr {
    /// The zero expression.
    pub fn zero() -> Self {
        Self::Const(F::zero())
    }

    /// The one expression.
    pub fn one() -> Self {
        Self::Const(F::one())
    }

    /// A literal field element.
    pub fn constant(v: F) -> Self {
        Self::Const(v)
    }

    /// A column at the current row.
    pub fn col(col: Column) -> Self {
        Self::Atom(col, Row::Curr)
    }

    /// A column at an explicit row.
    pub fn at(col: Column, row: Row) -> Self {
        Self::Atom(col, row)
    }

    /// Witness cell at a row.
    pub fn witness(col: usize, row: Row) -> Self {
        Self::Atom(Column::Witness(col), row)
    }

    /// Gate coefficient.
    pub fn coeff(index: usize) -> Self {
        Self::Atom(Column::Coefficient(index), Row::Curr)
    }

    /// Gate selector.
    pub fn selector(index: usize) -> Self {
        Self::Atom(Column::Selector(index), Row::Curr)
    }

    /// Transcript challenge.
    pub fn challenge(ch: Challenge) -> Self {
        Self::ChallengeTerm(ch)
    }

    /// Negation.
    pub fn neg(&self) -> Self {
        Self::Neg(Box::new(self.clone()))
    }

    /// Addition.
    pub fn add(&self, rhs: &Self) -> Self {
        Self::Sum(Box::new(self.clone()), Box::new(rhs.clone()))
    }

    /// Subtraction.
    pub fn sub(&self, rhs: &Self) -> Self {
        self.add(&rhs.neg())
    }

    /// Multiplication.
    pub fn mul(&self, rhs: &Self) -> Self {
        Self::Prod(Box::new(self.clone()), Box::new(rhs.clone()))
    }

    /// Multiplication by a field constant.
    pub fn scale(&self, c: F) -> Self {
        self.mul(&Self::constant(c))
    }

    /// Squaring.
    pub fn square(&self) -> Self {
        Self::Pow(Box::new(self.clone()), 2)
    }

    /// Constant-exponent power.
    pub fn pow(&self, exponent: u32) -> Self {
        Self::Pow(Box::new(self.clone()), exponent)
    }

    /// Sum a slice of expressions.
    pub fn sum(exprs: &[Self]) -> Self {
        let mut acc = Self::zero();
        for e in exprs {
            acc = acc.add(e);
        }
        acc
    }

    /// Product of a slice of expressions.
    pub fn product(exprs: &[Self]) -> Self {
        let mut acc = Self::one();
        for e in exprs {
            acc = acc.mul(e);
        }
        acc
    }

    /// Combine constraints with successive powers of `alpha`.
    pub fn combine_alpha(constraints: &[Self]) -> Self {
        Self::combine_with(constraints, Challenge::Alpha)
    }

    /// Combine constraints with successive powers of a named challenge.
    pub fn combine_with(constraints: &[Self], ch: Challenge) -> Self {
        let alpha = Self::challenge(ch);
        let mut acc = Self::zero();
        let mut power = Self::one();
        for c in constraints {
            acc = acc.add(&c.mul(&power));
            power = power.mul(&alpha);
        }
        acc
    }

    /// Evaluate the expression against an environment.
    pub fn evaluate<E: Env>(&self, env: &E) -> F {
        match self {
            Self::Const(v) => *v,
            Self::Atom(col, row) => env.column(*col, *row),
            Self::ChallengeTerm(ch) => env.challenge(*ch),
            Self::Neg(e) => e.evaluate(env).neg(),
            Self::Sum(a, b) => a.evaluate(env).add(&b.evaluate(env)),
            Self::Prod(a, b) => a.evaluate(env).mul(&b.evaluate(env)),
            Self::Pow(base, exponent) => base.evaluate(env).pow_u64(u64::from(*exponent)),
        }
    }
}

/// Environment used when evaluating an [`Expr`].
///
/// Missing columns evaluate to zero, which keeps gate tests simple: a test
/// only needs to populate the columns its gate actually reads.
pub trait Env {
    /// Value of a column atom.
    fn column(&self, col: Column, row: Row) -> F;
    /// Value of a transcript challenge.
    fn challenge(&self, ch: Challenge) -> F;
    /// Domain size (used by the Lagrange atoms).
    fn domain_size(&self) -> usize;
    /// Row index of the current row inside the domain.
    fn row_index(&self) -> usize;
    /// Evaluation point (used by the `X` atom).
    fn x(&self) -> F;

    /// `L_1(x)`: 1 on the first row, 0 elsewhere.
    fn l1(&self) -> F {
        if self.row_index() == 0 {
            F::one()
        } else {
            F::zero()
        }
    }

    /// Unnormalised `L_last(x)`: 1 on the final row, 0 elsewhere.
    fn last(&self) -> F {
        let n = self.domain_size();
        if n > 0 && self.row_index() == n - 1 {
            F::one()
        } else {
            F::zero()
        }
    }
}

/// A straightforward environment holding values in `Vec`s and arrays.
///
/// It is used by the gate tests and by the polynomial construction in
/// [`super::quotient`].
pub struct EvalEnv {
    /// Current-row witness.
    pub curr: [F; COLUMNS],
    /// Next-row witness.
    pub next: [F; COLUMNS],
    /// Gate coefficients.
    pub coeffs: Vec<F>,
    /// Gate selector values, indexed by selector column.
    pub selectors: Vec<F>,
    /// Permutation polynomials, indexed by column then row.
    pub sigma: Vec<Vec<F>>,
    /// `z(x)` and `z(ω x)`.
    pub z: [F; 2],
    /// `s_i(x)` and `s_i(ω x)`.
    pub lookup_sorted: Vec<[F; 2]>,
    /// Lookup accumulator at `x` and `ω x`.
    pub lookup_aggreg: [F; 2],
    /// Lookup table at `x` and `ω x`.
    pub lookup_table: [F; 2],
    /// Lookup pattern selectors.
    pub lookup_kinds: Vec<F>,
    /// Challenge values, indexed by [`Challenge::index`].
    pub challenges: [F; 5],
    /// Evaluation point.
    pub x: F,
    /// Current row index.
    pub row: usize,
    /// Domain size.
    pub n: usize,
}

impl EvalEnv {
    /// Create an all-zero environment with `n` rows.
    pub fn new(n: usize) -> Self {
        Self {
            curr: [F::zero(); COLUMNS],
            next: [F::zero(); COLUMNS],
            coeffs: Vec::new(),
            selectors: Vec::new(),
            sigma: Vec::new(),
            z: [F::zero(); 2],
            lookup_sorted: Vec::new(),
            lookup_aggreg: [F::zero(); 2],
            lookup_table: [F::zero(); 2],
            lookup_kinds: Vec::new(),
            challenges: [F::zero(); 5],
            x: F::zero(),
            row: 0,
            n,
        }
    }

    /// Set all five challenges.
    pub fn with_challenges(mut self, values: [F; 5]) -> Self {
        self.challenges = values;
        self
    }

    /// Set the evaluation point.
    pub fn at(mut self, x: F, row: usize) -> Self {
        self.x = x;
        self.row = row;
        self
    }

    /// Read a challenge from the environment.
    pub fn challenge_value(&self, ch: Challenge) -> F {
        self.challenges[ch.index()]
    }
}

impl Env for EvalEnv {
    fn column(&self, col: Column, row: Row) -> F {
        let r = row.index();
        match col {
            Column::Witness(i) => {
                if i < COLUMNS {
                    if r == 0 {
                        self.curr[i]
                    } else {
                        self.next[i]
                    }
                } else {
                    F::zero()
                }
            }
            Column::Coefficient(i) => value_or_zero(self.coeffs.get(i).copied()),
            Column::Selector(i) => value_or_zero(self.selectors.get(i).copied()),
            Column::Sigma(i) => {
                let index = match self.n {
                    0 => r,
                    _ => (self.row + r) % self.n,
                };
                value_or_zero(
                    self.sigma
                        .get(i)
                        .and_then(|column| column.get(index))
                        .copied(),
                )
            }
            Column::Z => self.z[r],
            Column::LookupSorted(i) => {
                value_or_zero(self.lookup_sorted.get(i).map(|s| s[r]))
            }
            Column::LookupAggreg => self.lookup_aggreg[r],
            Column::LookupTable => self.lookup_table[r],
            Column::LookupKind(i) => value_or_zero(self.lookup_kinds.get(i).copied()),
            Column::X => self.x,
            Column::L1 => self.l1(),
            Column::Last => self.last(),
        }
    }

    fn challenge(&self, ch: Challenge) -> F {
        self.challenge_value(ch)
    }

    fn domain_size(&self) -> usize {
        self.n
    }

    fn row_index(&self) -> usize {
        self.row
    }

    fn x(&self) -> F {
        self.x
    }
}
