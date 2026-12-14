





use super::error::CurveResult;





pub trait FieldElement: Sized + Clone {

    const BYTES: usize;


    fn zero() -> Self;

    fn one() -> Self;


    fn add(&self, rhs: &Self) -> Self;

    fn sub(&self, rhs: &Self) -> Self;

    fn neg(&self) -> Self;

    fn mul(&self, rhs: &Self) -> Self;

    fn square(&self) -> Self;


    fn invert(&self) -> CurveResult<Self>;


    fn from_bytes(bytes: &[u8]) -> CurveResult<Self>;

    fn to_bytes(&self, out: &mut [u8]) -> CurveResult<()>;


    fn ct_eq(&self, other: &Self) -> u8;


    fn is_zero(&self) -> bool;
}


pub trait Scalar: Sized + Clone {

    const BYTES: usize;


    fn zero() -> Self;

    fn one() -> Self;


    fn add(&self, rhs: &Self) -> Self;

    fn mul(&self, rhs: &Self) -> Self;

    fn neg(&self) -> Self;


    fn from_bytes(bytes: &[u8]) -> CurveResult<Self>;

    fn to_bytes(&self, out: &mut [u8]) -> CurveResult<()>;


    fn ct_eq(&self, other: &Self) -> u8;

    fn is_zero(&self) -> bool;
}





pub trait CurvePoint: Sized + Clone {

    type Scalar: Scalar;

    const COMPRESSED_BYTES: usize;

    const UNCOMPRESSED_BYTES: usize;


    fn identity() -> Self;

    fn ct_is_identity(&self) -> u8;

    fn is_identity(&self) -> bool {
        self.ct_is_identity() == 1
    }


    fn double(&self) -> Self;

    fn add(&self, other: &Self) -> Self;

    fn neg(&self) -> Self;


    fn mul(&self, scalar: &Self::Scalar) -> Self;


    fn from_bytes(bytes: &[u8]) -> CurveResult<Self>;

    fn to_bytes_compressed(&self, out: &mut [u8]) -> CurveResult<()>;

    fn to_bytes_uncompressed(&self, out: &mut [u8]) -> CurveResult<()>;
}
