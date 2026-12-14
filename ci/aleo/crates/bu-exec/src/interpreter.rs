use crate::builder::{CBool, CField};
use crate::response::CFuture;
use crate::values::{CAddress, CGroup, CScalar, CU64};

/// A typed circuit value held in a register.
#[derive(Clone, Debug)]
pub enum CValue {
    Address(CAddress),
    U64(CU64),
    Field(CField),
    Bool(CBool),
    Scalar(CScalar),
    Group(CGroup),
    Future(CFuture),
}
