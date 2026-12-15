







use alloc::vec::Vec;
use core::cell::OnceCell;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar};
use bu_curves::curve::traits::CurvePoint;

use crate::builder::{
    acc_from_bits_le, n_minus_1_bits_le, Builder, CBool, CField, ExecError, Mode,
};
use crate::generator_g_table::{GeneratorGPoint, GENERATOR_G};


fn curve_a() -> Fr {
    Fr::zero().sub(&Fr::one())
}


fn curve_d() -> Fr {
    Fr::from_u64(3021)
}


fn scalar_to_fr(s: &EdwardsBls12Scalar) -> Fr {
    let mut be = [0u8; 32];
    s.to_bytes_be(&mut be);
    Fr::from_bytes_be(&be).expect("scalar < n < r is canonical in Fr")
}


fn witness_field(b: &mut Builder, v: Fr, constant: bool) -> CField {
    if constant {
        b.constant(v)
    } else {
        b.new_private(v)
    }
}



#[derive(Clone, Debug)]
pub struct CScalar {
    field: CField,
    bits_le: OnceCell<Vec<CBool>>,
}

impl CScalar {

    pub fn new_private(b: &mut Builder, s: &EdwardsBls12Scalar) -> Self {
        Self {
            field: b.new_private(scalar_to_fr(s)),
            bits_le: OnceCell::new(),
        }
    }


    pub fn new_public(b: &mut Builder, s: &EdwardsBls12Scalar) -> Self {
        Self {
            field: b.new_public(scalar_to_fr(s)),
            bits_le: OnceCell::new(),
        }
    }


    pub fn new_constant(b: &Builder, s: &EdwardsBls12Scalar) -> Self {
        Self {
            field: b.constant(scalar_to_fr(s)),
            bits_le: OnceCell::new(),
        }
    }




    pub fn value(&self) -> EdwardsBls12Scalar {
        let mut be = [0u8; 32];
        self.field.value().to_bytes_be(&mut be);
        EdwardsBls12Scalar::from_bytes_be(&be)
            .expect("CScalar field value is an honest scalar (< n)")
    }


    pub fn to_field(&self) -> CField {
        self.field.clone()
    }


    pub fn is_constant(&self) -> bool {
        self.field.is_constant()
    }


    pub fn mode(&self) -> Mode {
        self.field.mode()
    }



    pub fn to_bits_le(&self, b: &mut Builder) -> Result<Vec<CBool>, ExecError> {
        if let Some(cached) = self.bits_le.get() {
            return Ok(cached.clone());
        }
        let bits = b.field_to_lower_bits_le(&self.field, 251)?;
        b.assert_less_than_or_equal_constant(&bits, &n_minus_1_bits_le())?;
        match self.bits_le.set(bits.clone()) {
            Ok(()) => Ok(bits),
            Err(_) => Ok(self
                .bits_le
                .get()
                .expect("bits cache filled by a racing set")
                .clone()),
        }
    }


    pub fn to_bits_be(&self, b: &mut Builder) -> Result<Vec<CBool>, ExecError> {
        let mut bits = self.to_bits_le(b)?;
        bits.reverse();
        Ok(bits)
    }





    pub fn from_bits_le(b: &mut Builder, bits: &[CBool]) -> Result<Self, ExecError> {
        if bits.len() > 251 {
            b.assert_bits_are_zero(&bits[251..])?;
        }
        let cache: Vec<CBool> = if bits.len() > 250 {
            let truncated = &bits[..251];
            b.assert_less_than_or_equal_constant(truncated, &n_minus_1_bits_le())?;
            truncated.to_vec()
        } else {
            let mut padded: Vec<CBool> = bits.to_vec();
            padded.resize(251, CBool::constant(false));
            padded
        };
        let field = acc_from_bits_le(&cache);
        let bits_le = OnceCell::new();
        let _ = bits_le.set(cache);
        Ok(Self { field, bits_le })
    }



    pub fn from_field_lossy(b: &mut Builder, f: &CField) -> Result<Self, ExecError> {
        let bits = b.field_to_bits_le(f)?;
        Self::from_bits_le(b, &bits[..250])
    }



    pub fn from_field(b: &mut Builder, f: &CField) -> Result<Self, ExecError> {
        let bits = b.field_to_bits_le(f)?;
        Self::from_bits_le(b, &bits)
    }



    pub fn is_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        b.is_equal(&self.field, &other.field)
    }


    pub fn is_not_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        b.is_not_equal(&self.field, &other.field)
    }
}



#[derive(Clone, Debug)]
pub struct CGroup {
    x: CField,
    y: CField,
}

impl CGroup {


    pub fn zero(b: &Builder) -> Self {
        Self {
            x: b.constant(Fr::zero()),
            y: b.constant(Fr::one()),
        }
    }



    pub fn constant(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        let (x, y) = p.affine_xy().expect("point affine coordinates");
        let g = Self {
            x: b.constant(x),
            y: b.constant(y),
        };
        g.enforce_in_group(b)?;
        Ok(g)
    }


    pub fn new_constant(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        Self::constant(b, p)
    }


    pub fn new_private(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        let (x, y) = p.affine_xy().expect("point affine coordinates");
        let g = Self {
            x: b.new_private(x),
            y: b.new_private(y),
        };
        g.enforce_in_group(b)?;
        Ok(g)
    }


    pub fn new_public(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        let (x, y) = p.affine_xy().expect("point affine coordinates");
        let g = Self {
            x: b.new_public(x),
            y: b.new_public(y),
        };
        g.enforce_in_group(b)?;
        Ok(g)
    }


    pub fn from_xy_coordinates(b: &mut Builder, x: CField, y: CField) -> Result<Self, ExecError> {
        let g = Self { x, y };
        g.enforce_in_group(b)?;
        Ok(g)
    }





    pub fn from_xy_unchecked(x: CField, y: CField) -> Self {
        Self { x, y }
    }




    pub fn from_const_coords(b: &Builder, x: Fr, y: Fr) -> Self {
        Self {
            x: b.constant(x),
            y: b.constant(y),
        }
    }





    pub fn from_x_coordinate(b: &mut Builder, x: &CField) -> Result<Self, ExecError> {
        let mut le = [0u8; 32];
        x.value().to_bytes_le(&mut le);
        let y_value = match EdwardsBls12Point::from_bytes(&le) {
            Ok(p) => p.affine_xy().expect("decoded point affine").1,
            Err(_) => Fr::zero(),
        };
        let y_field = if x.is_constant() {
            b.constant(y_value)
        } else {
            b.new_private(y_value)
        };
        Self::from_xy_coordinates(b, x.clone(), y_field)
    }


    pub fn generator(b: &mut Builder) -> Result<Self, ExecError> {
        Self::constant(b, &EdwardsBls12Point::generator())
    }




    pub fn from_const_point(b: &Builder, p: &GeneratorGPoint) -> Self {
        Self {
            x: b.constant(p.x_fr()),
            y: b.constant(p.y_fr()),
        }
    }


    pub fn x(&self) -> &CField {
        &self.x
    }


    pub fn y(&self) -> &CField {
        &self.y
    }


    pub fn to_x_coordinate(&self) -> CField {
        self.x.clone()
    }


    pub fn value(&self) -> EdwardsBls12Point {
        EdwardsBls12Point::from_affine_coords(self.x.value(), self.y.value())
    }


    pub fn is_constant(&self) -> bool {
        self.x.is_constant() && self.y.is_constant()
    }



    pub fn mode(&self) -> Mode {
        match (self.x.mode(), self.y.mode()) {
            (Mode::Constant, Mode::Constant) => Mode::Constant,
            (Mode::Public, Mode::Public) => Mode::Public,
            _ => Mode::Private,
        }
    }


    pub fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y.clone(),
        }
    }




    pub fn enforce_on_curve(b: &mut Builder, g: &Self) -> Result<(), ExecError> {
        let one = b.one();
        let x2 = b.square(&g.x)?;
        let y2 = b.square(&g.y)?;
        let second = x2.scale(curve_d()).sub(&one);
        let third = x2.scale(curve_a()).sub(&one);
        b.enforce(&y2, &second, &third)
    }





    pub fn enforce_double(&self, b: &mut Builder, double: &Self) -> Result<(), ExecError> {
        let xy = b.mul(&self.x, &self.y)?;
        let x2 = b.square(&self.x)?;
        let y2 = b.square(&self.y)?;
        let ax2 = x2.scale(curve_a());
        let sum = ax2.add(&y2);
        let two = b.constant(Fr::from_u64(2));
        b.enforce(&double.x, &sum, &xy.scale(Fr::from_u64(2)))?;
        b.enforce(&double.y, &two.sub(&sum), &y2.sub(&ax2))
    }





    pub fn double(&self, b: &mut Builder) -> Result<Self, ExecError> {
        if self.is_constant() && self.value().ct_is_identity() == 1 {
            return Ok(self.clone());
        }
        let xy = b.mul(&self.x, &self.y)?;
        let x2 = b.square(&self.x)?;
        let y2 = b.square(&self.y)?;
        let ax2 = x2.scale(curve_a());
        let sum = ax2.add(&y2);
        let two = b.constant(Fr::from_u64(2));

        let two_xy = xy.value().add(&xy.value());
        let den_x = sum
            .value()
            .invert()
            .expect("double: ax2 + y2 nonzero for honest points");
        let x3_value = two_xy.mul(&den_x);
        let den_y = two
            .value()
            .sub(&sum.value())
            .invert()
            .expect("double: 2 - ax2 - y2 nonzero for honest points");
        let y3_value = y2.value().sub(&ax2.value()).mul(&den_y);
        let constant = self.is_constant();
        let x3 = witness_field(b, x3_value, constant);
        let y3 = witness_field(b, y3_value, constant);
        b.enforce(&x3, &sum, &xy.scale(Fr::from_u64(2)))?;
        b.enforce(&y3, &two.sub(&sum), &y2.sub(&ax2))?;
        Ok(Self { x: x3, y: y3 })
    }




    pub fn mul_by_cofactor(&self, b: &mut Builder) -> Result<Self, ExecError> {
        self.double(b)?.double(b)
    }







    pub fn add(&self, b: &mut Builder, other: &Self) -> Result<Self, ExecError> {
        if self.is_constant() && self.value().ct_is_identity() == 1 {
            return Ok(other.clone());
        }
        if other.is_constant() && other.value().ct_is_identity() == 1 {
            return Ok(self.clone());
        }
        let (this, that) = if other.is_constant() {
            (self, other)
        } else {
            (other, self)
        };
        let a = curve_a();
        let d = curve_d();
        let one = b.one();


        let u1 = this.x.add(&this.y);
        let u2 = that.x.add(&that.y);
        let u = b.mul(&u1, &u2)?;
        let v0 = b.mul(&this.x, &that.y)?;
        let v1 = b.mul(&that.x, &this.y)?;
        let v2 = b.mul(&v0, &v1)?.scale(d);
        let den_x = one
            .value()
            .add(&v2.value())
            .invert()
            .expect("add: 1 + v2 nonzero for honest points");
        let x3_value = v0.value().add(&v1.value()).mul(&den_x);
        let y3_num = u.value().add(&v0.value().mul(&a)).sub(&v1.value());
        let den_y = one
            .value()
            .sub(&v2.value())
            .invert()
            .expect("add: 1 - v2 nonzero for honest points");
        let y3_value = y3_num.mul(&den_y);
        let constant = self.is_constant() && other.is_constant();
        let x3 = witness_field(b, x3_value, constant);
        let y3 = witness_field(b, y3_value, constant);
        let v2_plus_one = v2.add(&one);
        let one_minus_v2 = one.sub(&v2);
        b.enforce(&x3, &v2_plus_one, &v0.add(&v1))?;
        b.enforce(&y3, &one_minus_v2, &u.add(&v0.scale(a)).sub(&v1))?;
        Ok(Self { x: x3, y: y3 })
    }


    pub fn sub(&self, b: &mut Builder, other: &Self) -> Result<Self, ExecError> {
        self.add(b, &other.neg())
    }


    pub fn ternary(
        b: &mut Builder,
        cond: &CBool,
        first: &Self,
        second: &Self,
    ) -> Result<Self, ExecError> {
        Self::ternary_with(b, cond, first, second, Builder::select)
    }

    fn ternary_with(
        b: &mut Builder,
        cond: &CBool,
        first: &Self,
        second: &Self,
        select: impl Fn(&mut Builder, &CBool, &CField, &CField) -> Result<CField, ExecError>,
    ) -> Result<Self, ExecError> {
        let x = select(b, cond, &first.x, &second.x)?;
        let y = select(b, cond, &first.y, &second.y)?;
        Ok(Self { x, y })
    }


    pub fn is_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        self.is_equal_with(b, other, Builder::is_equal)
    }

    pub(crate) fn is_equal_with(
        &self,
        b: &mut Builder,
        other: &Self,
        compare_fields: impl Fn(&mut Builder, &CField, &CField) -> Result<CBool, ExecError>,
    ) -> Result<CBool, ExecError> {
        let xb = compare_fields(b, &self.x, &other.x)?;
        let yb = compare_fields(b, &self.y, &other.y)?;
        b.bool_and(&xb, &yb)
    }


    pub fn is_not_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        Ok(self.is_equal(b, other)?.not())
    }





    pub fn enforce_in_group(&self, b: &mut Builder) -> Result<(), ExecError> {
        let inv4 = EdwardsBls12Scalar::from_u64(4)
            .invert()
            .expect("4 is invertible mod n");
        let q = self.value().mul(&inv4);
        let (qx, qy) = q.affine_xy().expect("quarter point affine");
        let constant = self.is_constant();
        let qx_field = witness_field(b, qx, constant);
        let qy_field = witness_field(b, qy, constant);
        let point = Self {
            x: qx_field,
            y: qy_field,
        };
        Self::enforce_on_curve(b, &point)?;
        let dp = point.double(b)?;
        dp.enforce_double(b, self)
    }



    pub fn mul_scalar(&self, b: &mut Builder, scalar: &CScalar) -> Result<Self, ExecError> {
        let bits = scalar.to_bits_be(b)?;
        let mut output = Self::zero(b);
        for bit in &bits {
            output = output.double(b)?;
            let sum = self.add(b, &output)?;
            output = Self::ternary(b, bit, &sum, &output)?;
        }
        Ok(output)
    }
}




pub fn g_scalar_multiply(b: &mut Builder, s: &CScalar) -> Result<CGroup, ExecError> {
    let bits = s.to_bits_le(b)?;
    let mut output = CGroup::zero(b);
    for (i, bit) in bits.iter().enumerate() {
        let base = CGroup::from_const_point(b, &GENERATOR_G[i]);
        let sum = output.add(b, &base)?;
        output = CGroup::ternary(b, bit, &sum, &output)?;
    }
    Ok(output)
}



#[derive(Clone, Debug)]
pub struct CAddress {
    group: CGroup,
}

impl CAddress {

    pub fn zero(b: &Builder) -> Self {
        Self {
            group: CGroup::zero(b),
        }
    }


    pub fn new_private(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        Ok(Self {
            group: CGroup::new_private(b, p)?,
        })
    }


    pub fn new_public(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        Ok(Self {
            group: CGroup::new_public(b, p)?,
        })
    }


    pub fn new_constant(b: &mut Builder, p: &EdwardsBls12Point) -> Result<Self, ExecError> {
        Ok(Self {
            group: CGroup::new_constant(b, p)?,
        })
    }


    pub fn from_group(group: CGroup) -> Self {
        Self { group }
    }


    pub fn group(&self) -> &CGroup {
        &self.group
    }


    pub fn to_field(&self) -> CField {
        self.group.x().clone()
    }


    pub fn is_constant(&self) -> bool {
        self.group.is_constant()
    }


    pub fn is_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        self.group.is_equal(b, &other.group)
    }


    pub fn is_not_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        self.group.is_not_equal(b, &other.group)
    }


    pub fn ternary(
        b: &mut Builder,
        cond: &CBool,
        first: &Self,
        second: &Self,
    ) -> Result<Self, ExecError> {
        Ok(Self {
            group: CGroup::ternary(b, cond, &first.group, &second.group)?,
        })
    }

    /// The address instruction selects coordinates with the field opcode's
    /// public One representation.
    pub(crate) fn ternary_for_instruction(
        b: &mut Builder,
        cond: &CBool,
        first: &Self,
        second: &Self,
    ) -> Result<Self, ExecError> {
        Ok(Self {
            group: CGroup::ternary_with(
                b,
                cond,
                &first.group,
                &second.group,
                Builder::select_for_ternary,
            )?,
        })
    }
}


#[derive(Clone, Debug)]
pub struct CU64 {
    bits_le: Vec<CBool>,
}

impl CU64 {


    pub fn new_private(b: &mut Builder, v: u64) -> Result<Self, ExecError> {
        let mut bits_le = Vec::with_capacity(64);
        for i in 0..64 {
            bits_le.push(b.new_private_bool((v >> i) & 1 == 1)?);
        }
        Ok(Self { bits_le })
    }



    pub fn new_public(b: &mut Builder, v: u64) -> Result<Self, ExecError> {
        let mut bits_le = Vec::with_capacity(64);
        for i in 0..64 {
            bits_le.push(b.new_public_bool((v >> i) & 1 == 1)?);
        }
        Ok(Self { bits_le })
    }


    pub fn new_constant(b: &Builder, v: u64) -> Self {
        let bits_le = (0..64).map(|i| b.const_bool((v >> i) & 1 == 1)).collect();
        Self { bits_le }
    }

    /// Select the existing bits in little-endian order.
    pub(crate) fn ternary(
        b: &mut Builder,
        cond: &CBool,
        first: &Self,
        second: &Self,
    ) -> Result<Self, ExecError> {
        if cond.is_constant() {
            return Ok(if cond.value() { first } else { second }.clone());
        }
        let bits_le = first
            .bits_le
            .iter()
            .zip(&second.bits_le)
            .map(|(a, other)| b.bool_select(cond, a, other))
            .collect::<Result<_, _>>()?;
        Ok(Self { bits_le })
    }

    pub(crate) fn bitwise_not(&self) -> Self {
        Self {
            bits_le: self.bits_le.iter().map(CBool::not).collect(),
        }
    }

    pub(crate) fn bitwise(
        &self,
        b: &mut Builder,
        other: &Self,
        gate: impl Fn(&mut Builder, &CBool, &CBool) -> Result<CBool, ExecError>,
    ) -> Result<Self, ExecError> {
        let bits_le = self
            .bits_le
            .iter()
            .zip(&other.bits_le)
            .map(|(first, second)| gate(b, first, second))
            .collect::<Result<_, _>>()?;
        Ok(Self { bits_le })
    }

    pub fn is_constant(&self) -> bool {
        self.bits_le.iter().all(|bit| bit.is_constant())
    }


    pub fn to_bits_le(&self) -> Vec<CBool> {
        self.bits_le.clone()
    }


    pub fn to_field(&self, b: &Builder) -> CField {
        let _ = b;
        acc_from_bits_le(&self.bits_le)
    }


    pub fn value(&self) -> u64 {
        let mut v = 0u64;
        for (i, bit) in self.bits_le.iter().enumerate() {
            if bit.value() {
                v |= 1u64 << i;
            }
        }
        v
    }




    pub fn is_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        self.is_equal_with(b, other, Builder::is_equal)
    }

    pub(crate) fn is_equal_with(
        &self,
        b: &mut Builder,
        other: &Self,
        compare_fields: impl Fn(&mut Builder, &CField, &CField) -> Result<CBool, ExecError>,
    ) -> Result<CBool, ExecError> {
        if self.is_constant() && other.is_constant() {
            let mut out = b.const_bool(true);
            for (x, y) in self.bits_le.iter().zip(other.bits_le.iter()) {
                let eq = b.is_equal(&x.to_field(), &y.to_field())?;
                out = b.bool_and(&out, &eq)?;
            }
            Ok(out)
        } else {
            let left = self.to_field(b);
            let right = other.to_field(b);
            compare_fields(b, &left, &right)
        }
    }


    pub fn is_not_equal(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        Ok(self.is_equal(b, other)?.not())
    }

    pub(crate) fn is_less_than(&self, b: &mut Builder, other: &Self) -> Result<CBool, ExecError> {
        if self.is_constant() && other.is_constant() {
            return Ok(b.const_bool(self.value() < other.value()));
        }

        // The high bit of 2^64 + self - other is set exactly when self >= other.
        let biased_difference = b
            .constant(Fr::from_u64(u64::MAX))
            .add(&self.to_field(b))
            .sub(&other.to_field(b))
            .add(&b.one());
        let carry = b
            .field_to_lower_bits_le(&biased_difference, 65)?
            .pop()
            .ok_or(ExecError::InvalidLength)?;
        Ok(carry.not())
    }

    pub(crate) fn wrapping_add_or_sub(
        &self,
        b: &mut Builder,
        other: &Self,
        subtract: bool,
    ) -> Result<Self, ExecError> {
        if self.is_constant() && other.is_constant() {
            let value = if subtract {
                self.value().wrapping_sub(other.value())
            } else {
                self.value().wrapping_add(other.value())
            };
            return Ok(Self::new_constant(b, value));
        }

        let first = self.to_field(b);
        let result = if subtract {
            // Match the bitwise complement's symbolic One coefficients.
            first.add(&other.bitwise_not().to_field(b)).add(&b.one())
        } else {
            first.add(&other.to_field(b))
        };
        let mut bits_le = b.field_to_lower_bits_le(&result, 65)?;
        bits_le.truncate(64);
        Ok(Self { bits_le })
    }









    pub fn add_checked(&self, b: &mut Builder, other: &CU64) -> Result<CU64, ExecError> {
        if self.is_constant() && other.is_constant() {
            return match self.value().checked_add(other.value()) {
                Some(sum) => Ok(CU64::new_constant(b, sum)),
                None => Err(ExecError::Overflow),
            };
        }
        let witness = CU64::new_private(b, self.value().wrapping_add(other.value()))?;
        let computed = self.to_field(b).add(&other.to_field(b));
        b.enforce_equal(&computed, &witness.to_field(b))?;
        Ok(witness)
    }
    /// Checked subtraction using the 65-bit unsigned difference and carry.
    pub fn sub_checked(&self, b: &mut Builder, other: &CU64) -> Result<CU64, ExecError> {
        if self.is_constant() && other.is_constant() {
            let difference = self.value().checked_sub(other.value()).ok_or(ExecError::Overflow)?;
            return Ok(CU64::new_constant(b, difference));
        }

        // a + !b + 1 == a - b + 2^64. Its high bit is one exactly when a >= b.
        let limit = b.constant(Fr::from_u64(u64::MAX).add(&Fr::one()));
        let difference = self.to_field(b).sub(&other.to_field(b)).add(&limit);
        let mut bits_le = b.field_to_lower_bits_le(&difference, 65)?;
        let carry = bits_le.pop().ok_or(ExecError::InvalidLength)?;
        b.enforce_equal(&carry.to_field(), &b.one())?;
        Ok(Self { bits_le })
    }

    pub(crate) fn mul_checked(&self, b: &mut Builder, other: &Self) -> Result<Self, ExecError> {
        if self.is_constant() && other.is_constant() {
            let product = self
                .value()
                .checked_mul(other.value())
                .ok_or(ExecError::Overflow)?;
            return Ok(Self::new_constant(b, product));
        }

        // The full product fits in the base field. Overflow leaves this
        // row unsatisfied because the witness holds only the low 64 bits.
        let product = Self::new_private(b, self.value().wrapping_mul(other.value()))?;
        b.enforce(&self.to_field(b), &other.to_field(b), &product.to_field(b))?;
        Ok(product)
    }
}
