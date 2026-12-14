
























use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;
use bu_curves::curve::traits::CurvePoint;

use crate::bhp::domain_bits_for;
use crate::bhp1024_table::BHP1024_BASES;
use crate::bhp512_random_base_table::BHP512_RANDOM_BASE;
use crate::bhp512_table::BHP512_BASES;
use crate::builder::{Builder, CBool, CField, ExecError};
use crate::values::{CGroup, CScalar};



pub const BHP_CHUNK_SIZE: usize = 3;



const NUM_DATA_BITS: usize = 252;







pub const MONTGOMERY_A: Fr = Fr::from_mont_limbs([
    13800168384327121454,
    6841573379969807446,
    12529593083398462246,
    853978956621483129,
]);






pub const MONTGOMERY_B: Fr = Fr::from_mont_limbs([
    7239382437352637935,
    14509846070439283655,
    5083066350480839936,
    1265663645916442191,
]);



type MontBase = ([Fr; 4], [Fr; 4]);




pub(crate) fn witness_field(b: &mut Builder, value: Fr, constant: bool) -> CField {
    if constant {
        b.constant(value)
    } else {
        b.new_private(value)
    }
}






fn montgomery_lookups(_b: &Builder, base: &EdwardsBls12Point) -> MontBase {
    let mut x_bases = [Fr::zero(); 4];
    let mut y_bases = [Fr::zero(); 4];
    let mut accumulator = *base;
    for i in 0..4 {
        let (x, y) = accumulator.affine_xy().expect("lookup multiple affine");
        let one = Fr::one();
        let x_m = one.add(&y).mul(
            &one.sub(&y)
                .invert()
                .expect("lookup conversion denominator nonzero"),
        );
        let y_m = x_m.mul(&x.invert().expect("lookup x nonzero"));
        x_bases[i] = x_m;
        y_bases[i] = y_m;
        accumulator = accumulator.add(base);
    }
    (x_bases, y_bases)
}


fn montgomery_bases(b: &Builder, windows: &[Vec<EdwardsBls12Point>]) -> Vec<Vec<MontBase>> {
    windows
        .iter()
        .map(|window| {
            window
                .iter()
                .map(|base| montgomery_lookups(b, base))
                .collect()
        })
        .collect()
}









fn montgomery_add(
    b: &mut Builder,
    this: (CField, CField),
    that: (CField, CField),
) -> Result<(CField, CField), ExecError> {
    let (this_x, this_y) = this;
    let (that_x, that_y) = that;
    let coeff_a = b.constant(MONTGOMERY_A);
    let coeff_b = b.constant(MONTGOMERY_B);


    let lambda_value = {
        let dy = that_y.value().sub(&this_y.value());
        let dx = that_x.value().sub(&this_x.value());
        dy.mul(
            &dx.invert()
                .expect("montgomery_add: that_x - this_x nonzero for honest points"),
        )
    };
    let lambda_constant = this_x.is_constant()
        && this_y.is_constant()
        && that_x.is_constant()
        && that_y.is_constant();
    let lambda = witness_field(b, lambda_value, lambda_constant);
    let dx = that_x.sub(&this_x);
    let dy = that_y.sub(&this_y);
    b.enforce(&dx, &lambda, &dy)?;


    let sum_x_value = MONTGOMERY_B
        .mul(&lambda_value.square())
        .sub(&MONTGOMERY_A)
        .sub(&this_x.value())
        .sub(&that_x.value());
    let sum_x_constant = lambda.is_constant() && this_x.is_constant() && that_x.is_constant();
    let sum_x = witness_field(b, sum_x_value, sum_x_constant);
    let b_times_lambda = b.mul(&coeff_b, &lambda)?;
    let sum_x_rhs = coeff_a.add(&this_x).add(&that_x).add(&sum_x);
    b.enforce(&b_times_lambda, &lambda, &sum_x_rhs)?;


    let sum_y_value = this_y
        .value()
        .add(&lambda_value.mul(&sum_x_value.sub(&this_x.value())))
        .neg();
    let sum_y_constant =
        lambda.is_constant() && sum_x.is_constant() && this_x.is_constant() && this_y.is_constant();
    let sum_y = witness_field(b, sum_y_value, sum_y_constant);
    let this_x_minus_sum_x = this_x.sub(&sum_x);
    let this_y_plus_sum_y = this_y.add(&sum_y);
    b.enforce(&this_x_minus_sum_x, &lambda, &this_y_plus_sum_y)?;

    Ok((sum_x, sum_y))
}





pub(crate) fn inverse_field(b: &mut Builder, f: &CField) -> Result<CField, ExecError> {
    let inverse_value = f.value().invert().unwrap_or_else(|_| Fr::zero());
    let inverse = witness_field(b, inverse_value, f.is_constant());
    let one = b.one();
    b.enforce(f, &inverse, &one)?;
    Ok(inverse)
}









fn div_unchecked(b: &mut Builder, numer: &CField, denom: &CField) -> Result<CField, ExecError> {
    if denom.is_constant() && denom.value().is_zero() {
        return Err(ExecError::ConstraintUnsatisfied);
    }
    if denom.is_constant() || numer.is_constant() {
        let inverse = inverse_field(b, denom)?;
        return b.mul(numer, &inverse);
    }
    let denom_value = if denom.value().is_zero() {
        Fr::one()
    } else {
        denom.value()
    };
    let quotient_value = numer
        .value()
        .mul(&denom_value.invert().expect("band-aid denominator nonzero"));
    let quotient = witness_field(b, quotient_value, false);
    b.enforce(&quotient, denom, numer)?;
    Ok(quotient)
}










fn bhp_hasher_circuit(
    b: &mut Builder,
    bases_mont: &[Vec<MontBase>],
    input: &[CBool],
    num_windows: usize,
    window_size: usize,
) -> Result<CGroup, ExecError> {
    let window_bits = window_size * BHP_CHUNK_SIZE;
    if input.len() <= window_bits || input.len() > num_windows * window_bits {
        return Err(ExecError::Unsupported);
    }
    let mut padded: Vec<CBool> = input.to_vec();
    if padded.len() % BHP_CHUNK_SIZE != 0 {
        let padding = BHP_CHUNK_SIZE - (padded.len() % BHP_CHUNK_SIZE);
        padded.resize(padded.len() + padding, CBool::constant(false));
    }

    let one = b.one();
    let one_half = b.constant(Fr::from_u64(2).invert().expect("2 is invertible in Fr"));

    let mut acc = CGroup::zero(b);
    for (window, bases) in padded
        .chunks(window_bits)
        .zip(bases_mont.iter().take(num_windows))
    {
        let mut sum: Option<(CField, CField)> = None;
        for (chunk_bits, (x_bases, y_bases)) in window.chunks(BHP_CHUNK_SIZE).zip(bases.iter()) {
            debug_assert_eq!(chunk_bits.len(), BHP_CHUNK_SIZE);
            let bit_0_bool = &chunk_bits[0];
            let bit_1_bool = &chunk_bits[1];
            let bit_2_bool = &chunk_bits[2];
            let bit_0 = bit_0_bool.to_field();
            let bit_1 = bit_1_bool.to_field();
            let bit_2 = bit_2_bool.to_field();
            let bit_0_and_1 = b.bool_and(bit_0_bool, bit_1_bool)?.to_field();


            let mont_x = b
                .constant(x_bases[0])
                .add(&bit_0.scale(x_bases[1].sub(&x_bases[0])))
                .add(&bit_1.scale(x_bases[2].sub(&x_bases[0])))
                .add(
                    &bit_0_and_1.scale(
                        x_bases[3]
                            .sub(&x_bases[2])
                            .sub(&x_bases[1])
                            .add(&x_bases[0]),
                    ),
                );


            let y_pre = b
                .constant(y_bases[0])
                .add(&bit_0.scale(y_bases[1].sub(&y_bases[0])))
                .add(&bit_1.scale(y_bases[2].sub(&y_bases[0])))
                .add(
                    &bit_0_and_1.scale(
                        y_bases[3]
                            .sub(&y_bases[2])
                            .sub(&y_bases[1])
                            .add(&y_bases[0]),
                    ),
                );



            let mont_y_value = if bit_2_bool.value() {
                y_pre.value().neg()
            } else {
                y_pre.value()
            };
            let mont_y_constant = bit_0_bool.is_constant()
                && bit_1_bool.is_constant()
                && bit_2_bool.is_constant()
                && y_pre.is_constant();
            let mont_y = witness_field(b, mont_y_value, mont_y_constant);
            let neg_two_y = y_pre.scale(Fr::from_u64(2)).neg();
            let bit_2_minus_half = bit_2.sub(&one_half);
            b.enforce(&neg_two_y, &bit_2_minus_half, &mont_y)?;



            sum = Some(match sum {
                None => (mont_x, mont_y),
                Some(acc_sum) => montgomery_add(b, acc_sum, (mont_x, mont_y))?,
            });
        }
        let (sum_x, sum_y) = sum.ok_or(ExecError::Unsupported)?;
        let edwards_x = div_unchecked(b, &sum_x, &sum_y)?;
        let edwards_y = div_unchecked(b, &sum_x.sub(&one), &sum_x.add(&one))?;
        let window_point = CGroup::from_xy_unchecked(edwards_x, edwards_y);
        acc = acc.add(b, &window_point)?;
    }
    Ok(acc)
}









fn hash_uncompressed_circuit(
    b: &mut Builder,
    domain: &str,
    bases_mont: &[Vec<MontBase>],
    num_windows: usize,
    window_size: usize,
    input: &[CBool],
) -> Result<CGroup, ExecError> {
    let num_hasher_bits = num_windows * window_size * BHP_CHUNK_SIZE;
    let max_input_bits_per_iteration = num_hasher_bits - NUM_DATA_BITS;
    let mut digest = CGroup::zero(b);
    for (i, chunk) in input.chunks(max_input_bits_per_iteration).enumerate() {
        let mut preimage: Vec<CBool> = Vec::with_capacity(num_hasher_bits);
        if i == 0 {
            for bit in domain_bits_for(domain) {
                preimage.push(b.const_bool(bit));
            }
            let len = input.len() as u64;
            for j in 0..64 {
                preimage.push(b.const_bool((len >> j) & 1 == 1));
            }
        } else {
            let digest_x = digest.to_x_coordinate();
            let bits = b.field_to_bits_le(&digest_x)?;
            preimage.extend(bits[..NUM_DATA_BITS].iter().cloned());
        }
        preimage.extend(chunk.iter().cloned());
        digest = bhp_hasher_circuit(b, bases_mont, &preimage, num_windows, window_size)?;
    }
    Ok(digest)
}



fn bhp512_bases_mont(b: &Builder) -> Vec<Vec<MontBase>> {
    let windows: Vec<Vec<EdwardsBls12Point>> = BHP512_BASES
        .iter()
        .map(|window| window.iter().map(|entry| entry.point()).collect())
        .collect();
    montgomery_bases(b, &windows)
}



fn bhp1024_bases_mont(b: &Builder) -> Vec<Vec<MontBase>> {
    let windows: Vec<Vec<EdwardsBls12Point>> = BHP1024_BASES
        .iter()
        .map(|window| window.iter().map(|entry| entry.point()).collect())
        .collect();
    montgomery_bases(b, &windows)
}


pub fn bhp512_hash_circuit(b: &mut Builder, input: &[CBool]) -> Result<CGroup, ExecError> {
    let bases_mont = bhp512_bases_mont(b);
    hash_uncompressed_circuit(b, "AleoBHP512", &bases_mont, 6, 43, input)
}


pub fn bhp1024_hash_circuit(b: &mut Builder, input: &[CBool]) -> Result<CGroup, ExecError> {
    let bases_mont = bhp1024_bases_mont(b);
    hash_uncompressed_circuit(b, "AleoBHP1024", &bases_mont, 8, 54, input)
}


pub fn bhp512_hash_circuit_field(b: &mut Builder, input: &[CBool]) -> Result<CField, ExecError> {
    Ok(bhp512_hash_circuit(b, input)?.to_x_coordinate())
}


pub fn bhp1024_hash_circuit_field(b: &mut Builder, input: &[CBool]) -> Result<CField, ExecError> {
    Ok(bhp1024_hash_circuit(b, input)?.to_x_coordinate())
}








pub fn bhp512_commit_circuit(
    b: &mut Builder,
    input: &[CBool],
    randomizer: &CScalar,
) -> Result<CGroup, ExecError> {
    let bases_mont = bhp512_bases_mont(b);
    let hash = hash_uncompressed_circuit(b, "AleoBHP512", &bases_mont, 6, 43, input)?;
    let bits = randomizer.to_bits_le(b)?;
    let mut acc = hash;
    for (bit, base_point) in bits.iter().zip(BHP512_RANDOM_BASE.iter()) {
        let power = CGroup::from_const_coords(b, base_point.x_fr(), base_point.y_fr());
        let zero = CGroup::zero(b);
        let term = CGroup::ternary(b, bit, &power, &zero)?;
        acc = acc.add(b, &term)?;
    }
    Ok(acc)
}
