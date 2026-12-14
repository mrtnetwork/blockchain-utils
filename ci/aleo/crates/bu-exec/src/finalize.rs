use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;

/// A value-level finalize value.
#[derive(Clone, Debug)]
pub enum FValue {
    Address(EdwardsBls12Point),
    U64(u64),
    U32(u32),
    Bool(bool),
    Field(Fr),
}

impl PartialEq for FValue {
    fn eq(&self, other: &Self) -> bool {
        fvalues_equal(self, other)
    }
}

/// Value equality for finalize values: same variant with equal
/// payloads (addresses by affine coordinates, fields by `ct_eq`).
fn fvalues_equal(a: &FValue, b: &FValue) -> bool {
    match (a, b) {
        (FValue::Address(x), FValue::Address(y)) => match (x.affine_xy(), y.affine_xy()) {
            (Ok((xx, xy)), Ok((yx, yy))) => xx.ct_eq(&yx) == 1 && xy.ct_eq(&yy) == 1,
            _ => false,
        },
        (FValue::U64(x), FValue::U64(y)) => x == y,
        (FValue::U32(x), FValue::U32(y)) => x == y,
        (FValue::Bool(x), FValue::Bool(y)) => x == y,
        (FValue::Field(x), FValue::Field(y)) => x.ct_eq(y) == 1,
        _ => false,
    }
}
