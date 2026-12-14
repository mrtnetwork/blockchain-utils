//! A minimal register interpreter for function bodies. This
//! stage executes `async`, `assert.eq`/`assert.neq`, and
//! checked `add` and `sub` on `U64` values. For `async`, the
//! operands are loaded as circuit values and a [`CFuture`] is built from the
//! current program id, the instruction's function name, and the
//! argument values, and the future is stored into the
//! destination register (loading consumes no circuit operations,
//! mirroring snarkVM's async execution, which is constraint
//! free). The asserts compute the typed equality/inequality
//! boolean and enforce it equal to 1.

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::builder::{Builder, CBool, CField, ExecError};
use crate::program::{Function, Instruction, Literal, Operand};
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

/// Load one operand as a circuit value. Registers clone the
/// stored value; `caller`/`signer` wrap the supplied addresses;
/// everything else (literals, register fields, mapping
/// accesses, program id, block height, identifiers) is
/// unsupported in this subset.
fn load_operand(
    regs: &[Option<CValue>],
    operand: &Operand,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    match operand {
        Operand::Register(n) => regs
            .get(*n as usize)
            .cloned()
            .flatten()
            .ok_or(ExecError::Unsupported),
        Operand::Caller => Ok(CValue::Address(caller.clone())),
        Operand::Signer => Ok(CValue::Address(signer.clone())),
        _ => Err(ExecError::Unsupported),
    }
}

/// Load one operand as a circuit value, additionally admitting
/// `U64`/`Field`/`Bool` literals as constants for assertions and
/// arithmetic. Registers clone the stored value.
/// `caller`/`signer` wrap the supplied addresses.
fn load_value_operand(
    b: &Builder,
    regs: &[Option<CValue>],
    operand: &Operand,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    match operand {
        Operand::Literal(literal) => match literal {
            Literal::U64(v) => Ok(CValue::U64(CU64::new_constant(b, *v))),
            Literal::Field(v) => Ok(CValue::Field(b.constant(*v))),
            Literal::Bool(v) => Ok(CValue::Bool(b.const_bool(*v))),
            _ => Err(ExecError::Unsupported),
        },
        other => load_operand(regs, other, caller, signer),
    }
}

/// Typed equality of two same-variant values (mismatched or
/// unsupported variants yield [`ExecError::Unsupported`]).
fn value_is_equal(b: &mut Builder, a: &CValue, other: &CValue) -> Result<CBool, ExecError> {
    match (a, other) {
        (CValue::U64(x), CValue::U64(y)) => x.is_equal(b, y),
        (CValue::Field(x), CValue::Field(y)) => b.is_equal(x, y),
        (CValue::Address(x), CValue::Address(y)) => x.is_equal(b, y),
        (CValue::Bool(x), CValue::Bool(y)) => b.is_equal(&x.to_field(), &y.to_field()),
        _ => Err(ExecError::Unsupported),
    }
}

/// Typed inequality of two same-variant values.
fn value_is_not_equal(b: &mut Builder, a: &CValue, other: &CValue) -> Result<CBool, ExecError> {
    match (a, other) {
        (CValue::U64(x), CValue::U64(y)) => x.is_not_equal(b, y),
        (CValue::Field(x), CValue::Field(y)) => b.is_not_equal(x, y),
        (CValue::Address(x), CValue::Address(y)) => x.is_not_equal(b, y),
        (CValue::Bool(x), CValue::Bool(y)) => b.is_not_equal(&x.to_field(), &y.to_field()),
        _ => Err(ExecError::Unsupported),
    }
}

/// Execute one `assert.eq`/`assert.neq` instruction: compute the
/// typed equality/inequality boolean of the two operands and
/// enforce it equal to 1.
fn execute_assert(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<(), ExecError> {
    if instr.operands.len() != 2 {
        return Err(ExecError::Unsupported);
    }
    let a = load_value_operand(b, regs, &instr.operands[0], caller, signer)?;
    let other = load_value_operand(b, regs, &instr.operands[1], caller, signer)?;
    let result = if instr.opcode == "assert.eq" {
        value_is_equal(b, &a, &other)?
    } else {
        value_is_not_equal(b, &a, &other)?
    };
    let one = b.one();
    b.enforce_equal(&result.to_field(), &one)
}

fn execute_checked_u64(
    b: &mut Builder,
    regs: &mut Vec<Option<CValue>>,
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<(), ExecError> {
    let dest = instr.dest.ok_or(ExecError::Unsupported)?;
    if instr.operands.len() != 2 {
        return Err(ExecError::Unsupported);
    }
    let subtract = instr.opcode == "sub";
    if subtract {
        let index = usize::try_from(dest).map_err(|_| ExecError::Unsupported)?;
        let (assigned, vacant) = regs.split_at_checked(index).ok_or(ExecError::Unsupported)?;
        if instr.into_mapping.is_some()
            || instr.cast_type.is_some()
            || instr.branch_target.is_some()
            || assigned.iter().any(Option::is_none)
            || vacant.iter().any(Option::is_some)
        {
            return Err(ExecError::Unsupported);
        }
    }
    let a = load_value_operand(b, regs, &instr.operands[0], caller, signer)?;
    let other = load_value_operand(b, regs, &instr.operands[1], caller, signer)?;
    match (&a, &other) {
        (CValue::U64(x), CValue::U64(y)) => {
            let result = if subtract {
                x.sub_checked(b, y)?
            } else {
                x.add_checked(b, y)?
            };
            store(regs, dest, CValue::U64(result));
            Ok(())
        }
        _ => Err(ExecError::Unsupported),
    }
}

fn store(regs: &mut Vec<Option<CValue>>, index: u32, value: CValue) {
    let idx = index as usize;
    if regs.len() <= idx {
        regs.resize_with(idx + 1, || None);
    }
    regs[idx] = Some(value);
}

/// Execute one `async` instruction: load its argument operands,
/// build the future, and store it into the destination register.
/// The builder is unused (async execution is constraint free);
/// it is kept in the signature for uniformity with future
/// operations. Any other opcode yields
/// [`ExecError::Unsupported`].
pub fn execute_async(
    _b: &mut Builder,
    regs: &mut Vec<Option<CValue>>,
    instr: &Instruction,
    current_program_id: &str,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<(), ExecError> {
    if instr.opcode != "async" {
        return Err(ExecError::Unsupported);
    }
    let function_name = instr.async_function.clone().ok_or(ExecError::Unsupported)?;
    let dest = instr.dest.ok_or(ExecError::Unsupported)?;
    let mut arguments: Vec<CValue> = Vec::with_capacity(instr.operands.len());
    for operand in &instr.operands {
        // The subset admits only plaintext-valued arguments
        // (every `CValue` variant is one at this stage; records
        // are not represented).
        arguments.push(load_operand(regs, operand, caller, signer)?);
    }
    let future = CFuture {
        program_id: current_program_id.to_string(),
        function_name,
        arguments,
    };
    store(regs, dest, CValue::Future(future));
    Ok(())
}

/// Execute a function body's instructions into `regs` (starting
/// from the caller-supplied input registers). Only `async`,
/// `assert.eq`/`assert.neq`, and checked `add` and `sub` on `U64` are
/// supported. Subtraction writes the next contiguous unassigned register.
pub fn execute_function_body(
    b: &mut Builder,
    func: &Function,
    regs: &mut Vec<Option<CValue>>,
    current_program_id: &str,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<(), ExecError> {
    for instr in &func.instructions {
        match instr.opcode.as_str() {
            "async" => execute_async(b, regs, instr, current_program_id, caller, signer)?,
            "assert.eq" | "assert.neq" => execute_assert(b, regs, instr, caller, signer)?,
            "add" | "sub" => execute_checked_u64(b, regs, instr, caller, signer)?,
            _ => return Err(ExecError::Unsupported),
        }
    }
    Ok(())
}
