

use alloc::string::String;
use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Scalar;
use bu_varuna::aleo::r1cs::{Constraint, LinearCombination, R1cs};


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecError {

    InvalidScope,

    ConstraintUnsatisfied,


    InvalidLength,

    Unsupported,

    Parse,

    Overflow,
}

impl ExecError {

    pub const fn as_str(self) -> &'static str {
        match self {
            ExecError::InvalidScope => "invalid scope",
            ExecError::ConstraintUnsatisfied => "constraint unsatisfied",
            ExecError::InvalidLength => "invalid length",
            ExecError::Unsupported => "unsupported",
            ExecError::Parse => "parse error",
            ExecError::Overflow => "overflow",
        }
    }
}

impl core::fmt::Display for ExecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {

    Constant,

    Public,

    Private,
}



#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum VarId {
    Public(u32),
    Private(u32),
}

fn fr_eq(a: &Fr, b: &Fr) -> bool {
    a.ct_eq(b) == 1
}

fn fr_bool(v: bool) -> Fr {
    if v {
        Fr::one()
    } else {
        Fr::zero()
    }
}


pub(crate) fn le_bits_of_fr(v: &Fr) -> [bool; 253] {
    let mut le = [0u8; 32];
    v.to_bytes_le(&mut le);
    let mut out = [false; 253];
    for (i, out_bit) in out.iter_mut().enumerate() {
        *out_bit = (le[i >> 3] >> (i & 7)) & 1 == 1;
    }
    out
}



pub(crate) fn le_bits_of_scalar(v: &EdwardsBls12Scalar) -> [bool; 251] {
    let mut be = [0u8; 32];
    v.to_bytes_be(&mut be);
    let mut out = [false; 251];
    for (i, out_bit) in out.iter_mut().enumerate() {
        *out_bit = (be[31 - (i >> 3)] >> (i & 7)) & 1 == 1;
    }
    out
}


pub(crate) fn r_minus_one_bits_le() -> [bool; 253] {
    le_bits_of_fr(&Fr::zero().sub(&Fr::one()))
}


pub(crate) fn n_minus_1_bits_le() -> [bool; 251] {
    le_bits_of_scalar(&EdwardsBls12Scalar::one().neg())
}


pub(crate) fn acc_from_bits_le(bits: &[CBool]) -> CField {
    let mut acc = CField::from_lc(LinComb::constant(Fr::zero()));
    let mut pow2 = Fr::one();
    for bit in bits {
        acc = acc.add(&bit.to_field().scale(pow2));
        pow2 = pow2.add(&pow2);
    }
    acc
}





#[derive(Clone, Debug)]
pub(crate) struct LinComb {
    pub(crate) constant: Fr,
    pub(crate) terms: Vec<(VarId, Fr)>,
    pub(crate) value: Fr,
}


fn merge_terms(a: &[(VarId, Fr)], b: &[(VarId, Fr)], negate_b: bool) -> Vec<(VarId, Fr)> {
    let neg = |c: &Fr| if negate_b { c.neg() } else { *c };
    let mut out: Vec<(VarId, Fr)> = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let (av, ac) = a[i];
        let (bv, bc) = b[j];
        if av < bv {
            out.push((av, ac));
            i += 1;
        } else if bv < av {
            out.push((bv, neg(&bc)));
            j += 1;
        } else {
            let combined = if negate_b { ac.sub(&bc) } else { ac.add(&bc) };
            if !combined.is_zero() {
                out.push((av, combined));
            }
            i += 1;
            j += 1;
        }
    }
    while i < a.len() {
        out.push(a[i]);
        i += 1;
    }
    while j < b.len() {
        out.push((b[j].0, neg(&b[j].1)));
        j += 1;
    }
    out
}

impl LinComb {
    fn constant(v: Fr) -> Self {
        Self {
            constant: v,
            terms: Vec::new(),
            value: v,
        }
    }

    fn var(id: VarId, coeff: Fr, var_value: Fr) -> Self {
        debug_assert!(!coeff.is_zero());
        Self {
            constant: Fr::zero(),
            terms: alloc::vec![(id, coeff)],
            value: coeff.mul(&var_value),
        }
    }

    fn is_constant(&self) -> bool {
        self.terms.is_empty()
    }

    fn add(&self, other: &Self) -> Self {
        Self {
            constant: self.constant.add(&other.constant),
            terms: merge_terms(&self.terms, &other.terms, false),
            value: self.value.add(&other.value),
        }
    }

    fn sub(&self, other: &Self) -> Self {
        Self {
            constant: self.constant.sub(&other.constant),
            terms: merge_terms(&self.terms, &other.terms, true),
            value: self.value.sub(&other.value),
        }
    }

    fn neg(&self) -> Self {
        Self {
            constant: self.constant.neg(),
            terms: self.terms.iter().map(|&(v, c)| (v, c.neg())).collect(),
            value: self.value.neg(),
        }
    }

    fn scale(&self, s: Fr) -> Self {
        if s.is_zero() {
            return Self::constant(Fr::zero());
        }
        Self {
            constant: self.constant.mul(&s),
            terms: self
                .terms
                .iter()
                .map(|&(v, c)| (v, c.mul(&s)))
                .filter(|&(_, c)| !c.is_zero())
                .collect(),
            value: self.value.mul(&s),
        }
    }



    fn nonzeros(&self) -> usize {
        let n = self.terms.len();
        match self.terms.iter().find(|&&(v, _)| v == VarId::Public(0)) {
            Some(&(_, k)) => {
                if k.add(&self.constant).is_zero() {
                    n - 1
                } else {
                    n
                }
            }
            None => {
                if self.constant.is_zero() {
                    n
                } else {
                    n + 1
                }
            }
        }
    }
}


#[derive(Clone, Debug)]
pub struct CField {
    pub(crate) lc: LinComb,


    pub(crate) bits_le: core::cell::OnceCell<Vec<CBool>>,
}

impl CField {
    pub(crate) fn from_lc(lc: LinComb) -> Self {
        Self {
            lc,
            bits_le: core::cell::OnceCell::new(),
        }
    }


    pub fn is_constant(&self) -> bool {
        self.lc.is_constant()
    }


    pub fn value(&self) -> Fr {
        self.lc.value
    }



    pub fn mode(&self) -> Mode {
        if self.lc.is_constant() {
            return Mode::Constant;
        }
        if self.lc.constant.is_zero()
            && self.lc.terms.len() == 1
            && fr_eq(&self.lc.terms[0].1, &Fr::one())
            && matches!(self.lc.terms[0].0, VarId::Public(_))
        {
            return Mode::Public;
        }
        Mode::Private
    }


    pub fn add(&self, other: &Self) -> Self {
        Self::from_lc(self.lc.add(&other.lc))
    }


    pub fn sub(&self, other: &Self) -> Self {
        Self::from_lc(self.lc.sub(&other.lc))
    }


    pub fn neg(&self) -> Self {
        Self::from_lc(self.lc.neg())
    }


    pub fn scale(&self, s: Fr) -> Self {
        Self::from_lc(self.lc.scale(s))
    }
}




#[derive(Clone, Debug)]
pub struct CBool {
    pub(crate) lc: LinComb,
}

impl CBool {
    pub(crate) fn from_lc(lc: LinComb) -> Self {
        Self { lc }
    }


    pub fn constant(v: bool) -> Self {
        Self::from_lc(LinComb::constant(fr_bool(v)))
    }

    pub(crate) fn from_field(f: &CField) -> Self {
        let v = f.value();
        debug_assert!(v.is_zero() || fr_eq(&v, &Fr::one()));
        Self::from_lc(f.lc.clone())
    }


    pub fn value(&self) -> bool {
        fr_eq(&self.lc.value, &Fr::one())
    }


    pub fn is_constant(&self) -> bool {
        self.lc.is_constant()
    }






    pub fn not(&self) -> Self {
        if self.is_constant() {
            return Self::constant(!self.value());
        }
        let head_coeff = Fr::one().sub(&self.lc.constant);
        let mut head_terms: Vec<(VarId, Fr)> = Vec::new();
        if !head_coeff.is_zero() {
            head_terms.push((VarId::Public(0), head_coeff));
        }
        Self::from_lc(LinComb {
            constant: Fr::zero(),
            terms: merge_terms(&head_terms, &self.lc.terms, true),
            value: Fr::one().sub(&self.lc.value),
        })
    }


    pub fn to_field(&self) -> CField {
        CField::from_lc(self.lc.clone())
    }
}


#[derive(Clone, Copy, Default)]
struct ScopeCounters {
    constraints: usize,
    publics: usize,
    privates: usize,
    nonzeros: usize,
}


struct BuiltConstraint {
    scope: String,
    a: LinComb,
    b: LinComb,
    c: LinComb,
}


pub struct BuiltCircuit {
    pub r1cs: R1cs,
    pub assignment: Vec<Fr>,
}



pub struct Builder {
    public_values: Vec<Fr>,
    private_values: Vec<Fr>,
    constraints: Vec<BuiltConstraint>,
    total_nonzeros: (usize, usize, usize),
    scope_segments: Vec<String>,
    scope_stack: Vec<ScopeCounters>,
    current_scope_str: String,
    current: ScopeCounters,
}

impl Builder {

    pub fn new() -> Self {
        Self {
            public_values: alloc::vec![Fr::one()],
            private_values: Vec::new(),
            constraints: Vec::new(),
            total_nonzeros: (0, 0, 0),
            scope_segments: Vec::new(),
            scope_stack: Vec::new(),
            current_scope_str: String::new(),
            current: ScopeCounters::default(),
        }
    }


    pub fn constant(&self, v: Fr) -> CField {
        CField::from_lc(LinComb::constant(v))
    }


    pub fn zero(&self) -> CField {
        self.constant(Fr::zero())
    }


    pub fn one(&self) -> CField {
        self.constant(Fr::one())
    }


    pub fn const_bool(&self, v: bool) -> CBool {
        CBool::constant(v)
    }


    pub fn new_public(&mut self, v: Fr) -> CField {
        let idx = self.public_values.len() as u32;
        self.public_values.push(v);
        self.current.publics += 1;
        CField::from_lc(LinComb::var(VarId::Public(idx), Fr::one(), v))
    }


    pub fn new_private(&mut self, v: Fr) -> CField {
        let idx = self.private_values.len() as u32;
        self.private_values.push(v);
        self.current.privates += 1;
        CField::from_lc(LinComb::var(VarId::Private(idx), Fr::one(), v))
    }



    fn new_private_bool_unchecked(&mut self, v: bool) -> CBool {
        let f = self.new_private(fr_bool(v));
        self.bool_from_field_var(&f)
    }



    pub fn new_public_bool(&mut self, v: bool) -> Result<CBool, ExecError> {
        let a = self.new_public(fr_bool(v));
        let one_minus_a = self.one().sub(&a);
        let zero = self.zero();
        self.enforce(&one_minus_a, &a, &zero)?;
        Ok(self.bool_from_field_var(&a))
    }



    pub fn new_private_bool(&mut self, v: bool) -> Result<CBool, ExecError> {
        let a = self.new_private(fr_bool(v));
        let one_minus_a = self.one().sub(&a);
        let zero = self.zero();
        self.enforce(&one_minus_a, &a, &zero)?;
        Ok(self.bool_from_field_var(&a))
    }



    pub fn bool_from_field_var(&self, f: &CField) -> CBool {
        CBool::from_field(f)
    }




    pub fn mul(&mut self, a: &CField, b: &CField) -> Result<CField, ExecError> {
        if a.is_constant() && b.is_constant() {
            return Ok(self.constant(a.value().mul(&b.value())));
        }
        if a.is_constant() {
            return Ok(b.scale(a.value()));
        }
        if b.is_constant() {
            return Ok(a.scale(b.value()));
        }
        let product = self.new_private(a.value().mul(&b.value()));
        self.enforce(a, b, &product)?;
        Ok(product)
    }


    pub fn square(&mut self, a: &CField) -> Result<CField, ExecError> {
        self.mul(a, a)
    }




    pub fn enforce(&mut self, a: &CField, b: &CField, c: &CField) -> Result<(), ExecError> {
        if a.is_constant() && b.is_constant() && c.is_constant() {
            let product = a.value().mul(&b.value());
            if fr_eq(&product, &c.value()) {
                return Ok(());
            }
            return Err(ExecError::ConstraintUnsatisfied);
        }
        let (na, nb, nc) = (a.lc.nonzeros(), b.lc.nonzeros(), c.lc.nonzeros());
        self.constraints.push(BuiltConstraint {
            scope: self.current_scope_str.clone(),
            a: a.lc.clone(),
            b: b.lc.clone(),
            c: c.lc.clone(),
        });
        self.current.constraints += 1;
        self.current.nonzeros += na + nb + nc;
        self.total_nonzeros.0 += na;
        self.total_nonzeros.1 += nb;
        self.total_nonzeros.2 += nc;
        Ok(())
    }


    pub fn enforce_equal(&mut self, a: &CField, b: &CField) -> Result<(), ExecError> {
        let one = self.one();
        self.enforce(a, &one, b)
    }






    pub fn is_not_equal(&mut self, a: &CField, b: &CField) -> Result<CBool, ExecError> {
        self.is_not_equal_inner(a, b, false)
    }

    fn is_not_equal_inner(
        &mut self,
        a: &CField,
        b: &CField,
        fold_constant_delta: bool,
    ) -> Result<CBool, ExecError> {
        if a.is_constant() && b.is_constant() {
            return Ok(self.const_bool(!fr_eq(&a.value(), &b.value())));
        }
        let equal_bit = u64::from(a.value().ct_eq(&b.value()));
        let neq_field = self.new_private(Fr::from_u64(equal_bit ^ 1));
        let neq = self.bool_from_field_var(&neq_field);
        let delta = a.sub(b);
        // The inverse is zero on equality, so adding the equality bit
        // preserves the multiplier of one in that case.
        let inverse = delta.value().invert_or_zero().add(&Fr::from_u64(equal_bit));
        let multiplier = if fold_constant_delta && delta.is_constant() {
            self.constant(inverse)
        } else {
            self.new_private(inverse)
        };
        self.enforce(&delta, &multiplier, &neq_field)?;
        let not_neq = neq.not().to_field();
        let zero = self.zero();
        self.enforce(&delta, &not_neq, &zero)?;
        Ok(neq)
    }


    pub fn is_equal(&mut self, a: &CField, b: &CField) -> Result<CBool, ExecError> {
        Ok(self.is_not_equal(a, b)?.not())
    }

    /// Result-producing comparisons use a constant inverse for a constant LC
    /// difference, even when the operands themselves contain variables.
    pub(crate) fn is_equal_for_comparison(
        &mut self,
        a: &CField,
        b: &CField,
    ) -> Result<CBool, ExecError> {
        Ok(self.is_not_equal_inner(a, b, true)?.not())
    }




    pub fn select(&mut self, cond: &CBool, a: &CField, b: &CField) -> Result<CField, ExecError> {
        self.select_inner(cond, a, b, false)
    }

    /// Field `ternary` preserves the public One term from Boolean negation.
    pub(crate) fn select_for_ternary(
        &mut self,
        cond: &CBool,
        a: &CField,
        b: &CField,
    ) -> Result<CField, ExecError> {
        self.select_inner(cond, a, b, true)
    }

    fn select_inner(
        &mut self,
        cond: &CBool,
        a: &CField,
        b: &CField,
        use_boolean_complement: bool,
    ) -> Result<CField, ExecError> {
        if cond.is_constant() {
            return Ok(if cond.value() { a.clone() } else { b.clone() });
        }
        if a.is_constant() && b.is_constant() {
            let cond_field = cond.to_field();
            let one_minus_cond = if use_boolean_complement {
                cond.not().to_field()
            } else {
                self.one().sub(&cond_field)
            };
            let term_a = cond_field.scale(a.value());
            let term_b = one_minus_cond.scale(b.value());
            return Ok(term_a.add(&term_b));
        }
        let witness_value = if cond.value() { a.value() } else { b.value() };
        let witness = self.new_private(witness_value);
        let a_minus_b = a.sub(b);
        let witness_minus_b = witness.sub(b);
        let cond_field = cond.to_field();
        self.enforce(&a_minus_b, &cond_field, &witness_minus_b)?;
        Ok(witness)
    }



    pub fn bool_and(&mut self, x: &CBool, y: &CBool) -> Result<CBool, ExecError> {
        if x.is_constant() {
            return Ok(if x.value() { y.clone() } else { x.clone() });
        }
        if y.is_constant() {
            return Ok(if y.value() { x.clone() } else { y.clone() });
        }
        let out = self.new_private_bool_unchecked(x.value() && y.value());
        let out_field = out.to_field();
        let (xf, yf) = (x.to_field(), y.to_field());
        self.enforce(&xf, &yf, &out_field)?;
        Ok(out)
    }




    pub fn bool_or(&mut self, x: &CBool, y: &CBool) -> Result<CBool, ExecError> {
        if x.is_constant() {
            return Ok(if x.value() { x.clone() } else { y.clone() });
        }
        if y.is_constant() {
            return Ok(if y.value() { y.clone() } else { x.clone() });
        }
        let out = self.new_private_bool_unchecked(x.value() || y.value());
        let (xf, yf, of) = (x.to_field(), y.to_field(), out.to_field());
        let one = self.one();
        let one_minus_x = one.sub(&xf);
        let one_minus_y = one.sub(&yf);
        let one_minus_out = one.sub(&of);
        self.enforce(&one_minus_x, &one_minus_y, &one_minus_out)?;
        Ok(out)
    }




    pub fn bool_xor(&mut self, x: &CBool, y: &CBool) -> Result<CBool, ExecError> {
        if x.is_constant() {
            return Ok(if x.value() { y.not() } else { y.clone() });
        }
        if y.is_constant() {
            return Ok(if y.value() { x.not() } else { x.clone() });
        }
        let out = self.new_private_bool_unchecked(x.value() ^ y.value());
        let (xf, yf, of) = (x.to_field(), y.to_field(), out.to_field());
        let x_plus_x = xf.add(&xf);
        let rhs = xf.add(&yf).sub(&of);
        self.enforce(&x_plus_x, &yf, &rhs)?;
        Ok(out)
    }





    pub fn bool_select(&mut self, cond: &CBool, a: &CBool, b: &CBool) -> Result<CBool, ExecError> {
        if cond.is_constant() {
            return Ok(if cond.value() { a.clone() } else { b.clone() });
        }
        if a.is_constant() {
            return if a.value() {
                self.bool_or(cond, b)
            } else {
                let not_cond = cond.not();
                self.bool_and(&not_cond, b)
            };
        }
        if b.is_constant() {
            return if b.value() {
                let not_cond = cond.not();
                self.bool_or(&not_cond, a)
            } else {
                self.bool_and(cond, a)
            };
        }
        let out = self.new_private_bool_unchecked(if cond.value() { a.value() } else { b.value() });
        let (cf, af, bf, of) = (cond.to_field(), a.to_field(), b.to_field(), out.to_field());
        let a_minus_b = af.sub(&bf);
        let out_minus_b = of.sub(&bf);
        self.enforce(&cf, &a_minus_b, &out_minus_b)?;
        Ok(out)
    }








    pub fn field_to_lower_bits_le(
        &mut self,
        f: &CField,
        k: usize,
    ) -> Result<Vec<CBool>, ExecError> {
        if k > 253 {
            return Err(ExecError::InvalidLength);
        }
        let value_bits = le_bits_of_fr(&f.value());
        let mut bits: Vec<CBool> = Vec::with_capacity(k);
        if f.is_constant() {
            for &bit in &value_bits[..k] {
                bits.push(CBool::constant(bit));
            }
        } else {
            for &bit in &value_bits[..k] {
                bits.push(self.new_private_bool(bit)?);
            }
        }
        let accumulator = acc_from_bits_le(&bits);
        self.enforce_equal(f, &accumulator)?;
        Ok(bits)
    }




    pub fn field_to_bits_le(&mut self, f: &CField) -> Result<Vec<CBool>, ExecError> {
        if let Some(cached) = f.bits_le.get() {
            return Ok(cached.clone());
        }
        let bits = self.field_to_lower_bits_le(f, 253)?;
        self.assert_less_than_or_equal_constant(&bits, &r_minus_one_bits_le())?;
        match f.bits_le.set(bits.clone()) {
            Ok(()) => Ok(bits),
            Err(_) => Ok(f
                .bits_le
                .get()
                .expect("bits cache filled by a racing set")
                .clone()),
        }
    }





    pub fn field_from_bits_le(&mut self, bits: &[CBool]) -> Result<CField, ExecError> {
        if bits.len() > 253 {
            self.assert_bits_are_zero(&bits[253..])?;
        }
        if bits.len() > 252 {
            self.assert_less_than_or_equal_constant(&bits[..253], &r_minus_one_bits_le())?;
        }
        let take = core::cmp::min(bits.len(), 253);
        let accumulator = acc_from_bits_le(&bits[..take]);
        let mut sanitized: Vec<CBool> = bits[..take].to_vec();
        sanitized.resize(253, CBool::constant(false));
        let _ = accumulator.bits_le.set(sanitized);
        Ok(accumulator)
    }







    pub fn assert_less_than_or_equal_constant(
        &mut self,
        bits: &[CBool],
        constant_bits_le: &[bool],
    ) -> Result<(), ExecError> {
        if bits.len() != constant_bits_le.len() {
            return Err(ExecError::InvalidLength);
        }
        let mut rest = CBool::constant(false);
        for (cbit, bit) in constant_bits_le.iter().zip(bits.iter()) {
            rest = if *cbit {
                self.bool_and(bit, &rest)?
            } else {
                self.bool_or(bit, &rest)?
            };
        }
        let not_rest = rest.not();
        let one = self.one();
        self.enforce_equal(&not_rest.to_field(), &one)
    }


    pub fn assert_bits_are_zero(&mut self, bits: &[CBool]) -> Result<(), ExecError> {
        let mut sum = self.zero();
        for bit in bits {
            sum = sum.add(&bit.to_field());
        }
        let zero = self.zero();
        self.enforce_equal(&sum, &zero)
    }



    pub fn push_scope(&mut self, name: &str) -> Result<(), ExecError> {
        if name.contains('.') {
            return Err(ExecError::InvalidScope);
        }
        self.scope_stack.push(self.current);
        self.scope_segments.push(String::from(name));
        self.current = ScopeCounters::default();
        self.refresh_scope_str();
        Ok(())
    }




    pub fn pop_scope(&mut self, name: &str) -> Result<(), ExecError> {
        match self.scope_segments.last() {
            Some(top) if top == name => {
                self.scope_segments.pop();
                self.current = self
                    .scope_stack
                    .pop()
                    .expect("stack and segments grow together");
                self.refresh_scope_str();
                Ok(())
            }
            _ => Err(ExecError::InvalidScope),
        }
    }




    pub fn scope<T>(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut Self) -> Result<T, ExecError>,
    ) -> Result<T, ExecError> {
        self.push_scope(name)?;
        let result = f(self);
        let pop_result = self.pop_scope(name);
        match result {
            Ok(v) => {
                pop_result?;
                Ok(v)
            }
            Err(e) => Err(e),
        }
    }

    fn refresh_scope_str(&mut self) {
        self.current_scope_str = self.scope_segments.join(".");
    }


    pub fn num_public_incl_one(&self) -> usize {
        self.public_values.len()
    }


    pub fn num_public_excl_one(&self) -> usize {
        self.public_values.len() - 1
    }


    pub fn num_private(&self) -> usize {
        self.private_values.len()
    }


    pub fn num_variables(&self) -> usize {
        self.public_values.len() + self.private_values.len()
    }


    pub fn num_constraints(&self) -> usize {
        self.constraints.len()
    }



    pub fn num_nonzeros(&self) -> (usize, usize, usize) {
        self.total_nonzeros
    }


    pub fn num_constraints_in_scope(&self) -> usize {
        self.current.constraints
    }


    pub fn num_public_in_scope(&self) -> usize {
        self.current.publics
    }


    pub fn num_private_in_scope(&self) -> usize {
        self.current.privates
    }


    pub fn num_nonzeros_in_scope(&self) -> usize {
        self.current.nonzeros
    }


    pub fn current_scope(&self) -> &str {
        &self.current_scope_str
    }


    pub fn scope_of_constraint(&self, i: usize) -> Option<&str> {
        self.constraints.get(i).map(|c| c.scope.as_str())
    }



    pub fn count_constraints_with_scope_prefix(&self, prefix: &str) -> usize {
        if prefix.is_empty() {
            return self.constraints.len();
        }
        self.constraints
            .iter()
            .filter(|c| {
                c.scope == prefix
                    || c.scope
                        .get(prefix.len()..)
                        .map_or(false, |rest| rest.starts_with('.'))
                        && c.scope.starts_with(prefix)
            })
            .count()
    }



    pub fn finish(self) -> BuiltCircuit {
        let pub_total = self.public_values.len();
        let mut assignment = self.public_values;
        assignment.extend(self.private_values.iter().copied());
        let constraints = self
            .constraints
            .iter()
            .map(|c| Constraint {
                a: to_bu_lc(&c.a, pub_total),
                b: to_bu_lc(&c.b, pub_total),
                c: to_bu_lc(&c.c, pub_total),
            })
            .collect();
        BuiltCircuit {
            r1cs: R1cs {
                num_public: pub_total - 1,
                num_variables: assignment.len(),
                constraints,
            },
            assignment,
        }
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

fn bu_index(id: VarId, pub_total: usize) -> usize {
    match id {
        VarId::Public(i) => i as usize,
        VarId::Private(i) => pub_total + i as usize,
    }
}

fn to_bu_lc(lc: &LinComb, pub_total: usize) -> LinearCombination {
    let mut terms: Vec<(usize, Fr)> = lc
        .terms
        .iter()
        .map(|&(id, coeff)| (bu_index(id, pub_total), coeff))
        .collect();
    if !lc.constant.is_zero() {
        match terms.iter().position(|&(idx, _)| idx == 0) {
            Some(pos) => {
                let merged = terms[pos].1.add(&lc.constant);
                if merged.is_zero() {
                    terms.remove(pos);
                } else {
                    terms[pos].1 = merged;
                }
            }
            None => terms.insert(0, (0, lc.constant)),
        }
    }
    LinearCombination { terms }
}
