



























use bu_curves::curve::bls12_377::Fr;

use crate::bhp_circuit::{inverse_field, witness_field, MONTGOMERY_A, MONTGOMERY_B};
use crate::builder::{le_bits_of_fr, Builder, CField, ExecError};
use crate::values::CGroup;





fn assert_neq(b: &mut Builder, a: &CField, c: &CField) -> Result<(), ExecError> {
    let constant = a.is_constant() && c.is_constant();
    let delta = a.sub(c);
    let multiplier = match delta.value().invert() {
        Ok(inverse) => witness_field(b, inverse, constant),
        Err(_) => b.constant(Fr::zero()),
    };
    let one = b.one();
    b.enforce(&delta, &multiplier, &one)
}






fn field_div(b: &mut Builder, numer: &CField, denom: &CField) -> Result<CField, ExecError> {
    if denom.is_constant() && denom.value().is_zero() {
        return Err(ExecError::ConstraintUnsatisfied);
    }
    let inverse = inverse_field(b, denom)?;
    b.mul(numer, &inverse)
}




fn pow_const(b: &mut Builder, base: &CField, exponent: &Fr) -> Result<CField, ExecError> {
    let bits_le = le_bits_of_fr(exponent);
    let mut output = b.one();
    for i in (0..253).rev() {
        output = b.square(&output)?;
        if bits_le[i] {
            output = b.mul(&output, base)?;
        }
    }
    Ok(output)
}






const TS_S: u32 = 47;
const TS_EXP_HALF: [u64; 4] = [
    0x8508c00000000000,
    0xacd53b7f68000000,
    0x305a268f2e1bd800,
    0x955b2af4d1652ab,
];
const TS_EXP_Q: [u64; 4] = [
    0xedfda00000021423,
    0x9a3cb86f6002b354,
    0xcabd34594aacc168,
    0x0000000000002556,
];
const TS_EXP_Q1H: [u64; 4] = [
    0x76fed00000010a12,
    0x4d1e5c37b00159aa,
    0x655e9a2ca55660b4,
    0x00000000000012ab,
];
const TS_C0_BE: [u8; 32] = [
    0x0f, 0x4f, 0x58, 0xd6, 0xb3, 0x38, 0xdb, 0x36, 0x48, 0x0b, 0x0d, 0xa0, 0x8d, 0x4f, 0xf3, 0x9b,
    0xe5, 0xc1, 0xf1, 0xb8, 0x40, 0x59, 0xd4, 0xcd, 0x72, 0x68, 0x69, 0xaa, 0xa6, 0x23, 0x87, 0x5c,
];


fn sqrt_fr(x: &Fr) -> Option<Fr> {
    let one = Fr::one();
    if x.is_zero() {
        return Some(Fr::zero());
    }
    if x.pow_le(&TS_EXP_HALF).ct_eq(&one) == 0 {
        return None;
    }
    let mut r = x.pow_le(&TS_EXP_Q1H);
    let mut t = x.pow_le(&TS_EXP_Q);
    let mut c = Fr::from_bytes_be(&TS_C0_BE).ok()?;
    let mut m = TS_S;
    while t.ct_eq(&one) == 0 {
        let mut t2i = t.square();
        let mut i: u32 = 1;
        while t2i.ct_eq(&one) == 0 {
            t2i = t2i.square();
            i += 1;
            if i >= m {
                return None;
            }
        }
        let mut b = c;
        for _ in 0..(m - i - 1) {
            b = b.square();
        }
        r = r.mul(&b);
        c = b.square();
        t = t.mul(&c);
        m = i;
    }
    if r.square().ct_eq(x) == 1 {
        Some(r)
    } else {
        None
    }
}




fn even_sqrt_value(x: &Fr) -> Fr {
    match sqrt_fr(x) {
        Some(root) => {
            let mut le = [0u8; 32];
            root.to_bytes_le(&mut le);
            if le[0] & 1 == 1 {
                root.neg()
            } else {
                root
            }
        }
        None => Fr::zero(),
    }
}




pub fn elligator2_encode(b: &mut Builder, input: &CField) -> Result<CGroup, ExecError> {

    let zero = b.zero();
    assert_neq(b, input, &zero)?;

    let one = b.one();



    let montgomery_a = b.constant(MONTGOMERY_A);
    let montgomery_b = b.constant(MONTGOMERY_B);
    let montgomery_b_inverse = inverse_field(b, &montgomery_b)?;
    let montgomery_b2 = b.square(&montgomery_b)?;
    let montgomery_b3 = b.mul(&montgomery_b2, &montgomery_b)?;
    let edwards_d = b.constant(Fr::from_u64(3021));
    let a = b.mul(&montgomery_a, &montgomery_b_inverse)?;
    let half_fr = Fr::from_u64(2).invert().expect("2 is invertible in Fr");
    let a_half = b.mul(&a, &b.constant(half_fr))?;
    let bw = b.square(&montgomery_b_inverse)?;


    let modulus_minus_one_div_two = Fr::zero().sub(&Fr::one()).mul(&half_fr);


    let input_square = b.square(input)?;
    let ur2 = b.mul(&edwards_d, &input_square)?;
    let one_plus_ur2 = one.add(&ur2);


    let a_square = b.square(&a)?;
    let lhs = b.mul(&a_square, &ur2)?;
    let one_plus_ur2_square = b.square(&one_plus_ur2)?;
    let rhs = b.mul(&bw, &one_plus_ur2_square)?;
    assert_neq(b, &lhs, &rhs)?;


    let v = field_div(b, &a.neg(), &one_plus_ur2)?;


    let v2 = b.square(&v)?;
    let v3 = b.mul(&v2, &v)?;
    let a_v2 = b.mul(&a, &v2)?;
    let b_v = b.mul(&bw, &v)?;
    let legendre_base = v3.add(&a_v2).add(&b_v);
    let e = pow_const(b, &legendre_base, &modulus_minus_one_div_two)?;


    let e_v = b.mul(&e, &v)?;
    let one_minus_e = one.sub(&e);
    let x_term = b.mul(&one_minus_e, &a_half)?;
    let x = e_v.sub(&x_term);


    let x2 = b.square(&x)?;
    let x3 = b.mul(&x2, &x)?;
    let a_x2 = b.mul(&a, &x2)?;
    let b_x = b.mul(&bw, &x)?;
    let rhs_weierstrass = x3.add(&a_x2).add(&b_x);


    let sqrt_value = even_sqrt_value(&rhs_weierstrass.value());
    let rhs_square_root = witness_field(b, sqrt_value, rhs_weierstrass.is_constant());




    let sqrt_bits_le = b.field_to_bits_le(&rhs_square_root)?;
    let not_lsb = sqrt_bits_le[0].not();
    b.enforce_equal(&not_lsb.to_field(), &one)?;


    let y = b.mul(&e.neg(), &rhs_square_root)?;


    let v_e = b.mul(&v, &e)?;
    let v_e_x = b.mul(&v_e, &x)?;
    let v_e_x_y = b.mul(&v_e_x, &y)?;
    assert_neq(b, &v_e_x_y, &b.zero())?;


    let y2 = b.square(&y)?;
    b.enforce_equal(&y2, &rhs_weierstrass)?;


    let u = b.mul(&x, &montgomery_b)?;
    let v_mont = b.mul(&y, &montgomery_b)?;



    let u2 = b.mul(&x2, &montgomery_b2)?;
    let u3 = b.mul(&x3, &montgomery_b3)?;
    let v2_mont = b.mul(&y2, &montgomery_b3)?;
    let montgomery_a_u2 = b.mul(&montgomery_a, &u2)?;
    let montgomery_rhs = u3.add(&montgomery_a_u2).add(&u);
    b.enforce_equal(&v2_mont, &montgomery_rhs)?;


    let edwards_x = field_div(b, &u, &v_mont)?;
    let u_minus_one = u.sub(&one);
    let u_plus_one = u.add(&one);
    let edwards_y = field_div(b, &u_minus_one, &u_plus_one)?;

    let encoding = CGroup::from_xy_unchecked(edwards_x, edwards_y);
    CGroup::enforce_on_curve(b, &encoding)?;
    encoding.mul_by_cofactor(b)
}
