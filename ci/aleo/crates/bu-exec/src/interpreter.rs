//! A minimal register interpreter for function bodies. It executes `async`,
//! `assert.eq`/`assert.neq`, `is.eq`/`is.neq`, field `add`, `sub`, `mul`, `div`,
//! `square`, `neg`, `double`, and `inv`. Group registers support `add`, `sub`,
//! `neg`, and `double`. `U64` supports checked `add`, `sub`, and
//! `mul` and wrapped `add.w` and `sub.w`. `ternary` accepts field, Boolean,
//! `U64`, or address alternatives. For `async`, a
//! [`CFuture`] is built from the current program id, the instruction's function
//! name, and the loaded circuit argument values, then stored into the
//! destination register (loading consumes no circuit operations,
//! mirroring snarkVM's async execution, which is constraint
//! free). The asserts compute the typed equality/inequality
//! boolean and enforce it equal to 1. Result-producing comparisons also
//! accept scalar and group registers. The ordering operators `lt`, `lte`, `gt`,
//! and `gte` compare `U64` operands. `not`, `and`, `or`, and `xor` support
//! Booleans and `U64`. `nand` and `nor` take Booleans. Booleans, addresses, and
//! groups can be cast to fields.
//! `hash.psd2` and `hash.bhp512` hash field, `U64`, and address plaintext into a field.

use alloc::string::ToString;
use alloc::vec::Vec;
use bu_varuna::keys::aleo::address::AleoAddress;

use crate::bhp_circuit::{bhp512_hash_circuit_field, inverse_field};
use crate::builder::{Builder, CBool, CField, ExecError};
use crate::poseidon::hash_psd2;
use crate::program::{Function, Instruction, Literal, Operand};
use crate::request::InjectedInput;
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

impl CValue {
    fn plaintext_type(&self) -> Option<&'static str> {
        match self {
            Self::Address(_) => Some("address"),
            Self::U64(_) => Some("u64"),
            Self::Field(_) => Some("field"),
            Self::Bool(_) => Some("boolean"),
            Self::Scalar(_) => Some("scalar"),
            Self::Group(_) => Some("group"),
            Self::Future(_) => None,
        }
    }
}

enum ResolvedOperand<'a> {
    Register(&'a CValue),
    Address(&'a CAddress),
    Literal(&'a Literal),
}

impl ResolvedOperand<'_> {
    fn plaintext_type(&self) -> Option<&'static str> {
        match self {
            Self::Register(value) => value.plaintext_type(),
            Self::Address(_) => Some("address"),
            Self::Literal(Literal::U64(_)) => Some("u64"),
            Self::Literal(Literal::Field(_)) => Some("field"),
            Self::Literal(Literal::Bool(_)) => Some("boolean"),
            Self::Literal(Literal::Address(_)) => Some("address"),
            Self::Literal(_) => None,
        }
    }

    fn load(self, b: &Builder) -> Result<CValue, ExecError> {
        match self {
            Self::Register(value) => Ok(value.clone()),
            Self::Address(address) => Ok(CValue::Address(address.clone())),
            Self::Literal(Literal::U64(value)) => Ok(CValue::U64(CU64::new_constant(b, *value))),
            Self::Literal(Literal::Field(value)) => Ok(CValue::Field(b.constant(*value))),
            Self::Literal(Literal::Bool(value)) => Ok(CValue::Bool(b.const_bool(*value))),
            Self::Literal(Literal::Address(text)) => {
                if !text.starts_with("aleo1") {
                    return Err(ExecError::Parse);
                }
                let address = text.parse::<AleoAddress>().map_err(|_| ExecError::Parse)?;
                // The decoder already validated canonical coordinates and subgroup membership.
                let (x, y) = address.point().affine_xy().map_err(|_| ExecError::Parse)?;
                Ok(CValue::Address(CAddress::from_group(
                    CGroup::from_const_coords(b, x, y),
                )))
            }
            Self::Literal(_) => Err(ExecError::Unsupported),
        }
    }
}

fn resolve_operand<'a>(
    regs: &'a [Option<CValue>],
    operand: &'a Operand,
    caller: &'a CAddress,
    signer: &'a CAddress,
) -> Result<ResolvedOperand<'a>, ExecError> {
    match operand {
        Operand::Register(register) => usize::try_from(*register)
            .ok()
            .and_then(|index| regs.get(index))
            .and_then(Option::as_ref)
            .map(ResolvedOperand::Register)
            .ok_or(ExecError::Unsupported),
        Operand::Caller => Ok(ResolvedOperand::Address(caller)),
        Operand::Signer => Ok(ResolvedOperand::Address(signer)),
        Operand::Literal(literal) => Ok(ResolvedOperand::Literal(literal)),
        _ => Err(ExecError::Unsupported),
    }
}

fn compare_operands(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CBool, ExecError> {
    let [a, other] = instr.operands.as_slice() else {
        return Err(ExecError::Unsupported);
    };
    let a = resolve_operand(regs, a, caller, signer)?;
    let other = resolve_operand(regs, other, caller, signer)?;
    let ty = a.plaintext_type();
    let yields_result = matches!(instr.opcode.as_str(), "is.eq" | "is.neq");
    let supported = matches!(ty, Some("u64" | "field" | "address" | "boolean"))
        || (yields_result && matches!(ty, Some("scalar" | "group")));
    if !supported || ty != other.plaintext_type() {
        return Err(ExecError::Unsupported);
    }
    let inequality = matches!(instr.opcode.as_str(), "assert.neq" | "is.neq");
    let compare_fields = Builder::is_equal_for_comparison;
    let equal = match (a.load(b)?, other.load(b)?) {
        (CValue::U64(x), CValue::U64(y)) => x.is_equal_with(b, &y, compare_fields),
        (CValue::Field(x), CValue::Field(y)) => compare_fields(b, &x, &y),
        (CValue::Address(x), CValue::Address(y)) => {
            x.group().is_equal_with(b, y.group(), compare_fields)
        }
        (CValue::Scalar(x), CValue::Scalar(y)) => compare_fields(b, &x.to_field(), &y.to_field()),
        (CValue::Group(x), CValue::Group(y)) => x.is_equal_with(b, &y, compare_fields),
        (CValue::Bool(x), CValue::Bool(y)) => {
            let unequal = b.bool_xor(&x, &y)?;
            return Ok(if inequality { unequal } else { unequal.not() });
        }
        _ => return Err(ExecError::Unsupported),
    }?;
    if inequality {
        Ok(equal.not())
    } else {
        Ok(equal)
    }
}

fn execute_assert(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<(), ExecError> {
    if instr.dest.is_some() {
        return Err(ExecError::Unsupported);
    }
    let result = compare_operands(b, regs, instr, caller, signer)?;
    let one = b.one();
    b.enforce_equal(&result.to_field(), &one)
}

fn order_operands(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CBool, ExecError> {
    let [first, second] = instr.operands.as_slice() else {
        return Err(ExecError::Unsupported);
    };
    let first = resolve_operand(regs, first, caller, signer)?;
    let second = resolve_operand(regs, second, caller, signer)?;
    if first.plaintext_type() != Some("u64") || second.plaintext_type() != Some("u64") {
        return Err(ExecError::Unsupported);
    }
    let (CValue::U64(first), CValue::U64(second)) = (first.load(b)?, second.load(b)?) else {
        return Err(ExecError::Unsupported);
    };
    let less = match instr.opcode.as_str() {
        "lt" | "gte" => first.is_less_than(b, &second)?,
        "gt" | "lte" => second.is_less_than(b, &first)?,
        _ => return Err(ExecError::Unsupported),
    };
    Ok(if matches!(instr.opcode.as_str(), "lte" | "gte") {
        less.not()
    } else {
        less
    })
}

fn execute_arithmetic(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    let [a, other] = instr.operands.as_slice() else {
        return Err(ExecError::Unsupported);
    };
    let a = resolve_operand(regs, a, caller, signer)?;
    let other = resolve_operand(regs, other, caller, signer)?;
    let ty = a.plaintext_type();
    let opcode = instr.opcode.as_str();
    let wrapping = matches!(opcode, "add.w" | "sub.w");
    let supported = ty == Some("u64")
        || (!wrapping && ty == Some("field"))
        || (ty == Some("group") && matches!(opcode, "add" | "sub"));
    if !supported || ty != other.plaintext_type() {
        return Err(ExecError::Unsupported);
    }
    let subtract = matches!(opcode, "sub" | "sub.w");
    match (a.load(b)?, other.load(b)?) {
        (CValue::U64(a), CValue::U64(other)) if opcode == "mul" => {
            Ok(CValue::U64(a.mul_checked(b, &other)?))
        }
        (CValue::U64(a), CValue::U64(other)) if wrapping => {
            Ok(CValue::U64(a.wrapping_add_or_sub(b, &other, subtract)?))
        }
        (CValue::U64(a), CValue::U64(other)) => Ok(CValue::U64(if subtract {
            a.sub_checked(b, &other)?
        } else {
            a.add_checked(b, &other)?
        })),
        (CValue::Field(a), CValue::Field(other)) if opcode == "mul" => {
            Ok(CValue::Field(b.mul(&a, &other)?))
        }
        (CValue::Field(a), CValue::Field(other)) => Ok(CValue::Field(if subtract {
            a.sub(&other)
        } else {
            a.add(&other)
        })),
        (CValue::Group(a), CValue::Group(other)) => Ok(CValue::Group(if subtract {
            a.sub(b, &other)?
        } else {
            a.add(b, &other)?
        })),
        _ => Err(ExecError::Unsupported),
    }
}

fn execute_field_or_group_operation(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    let opcode = instr.opcode.as_str();
    let (a, other) = match (opcode, instr.operands.as_slice()) {
        ("div", [a, other]) => (a, Some(other)),
        ("square" | "neg" | "double" | "inv", [a]) => (a, None),
        _ => return Err(ExecError::Unsupported),
    };
    let a = resolve_operand(regs, a, caller, signer)?;
    let other = other
        .map(|operand| resolve_operand(regs, operand, caller, signer))
        .transpose()?;
    if let ResolvedOperand::Register(CValue::Group(group)) = &a {
        return match opcode {
            "neg" => Ok(CValue::Group(group.neg())),
            "double" => Ok(CValue::Group(group.double(b)?)),
            _ => Err(ExecError::Unsupported),
        };
    }
    if a.plaintext_type() != Some("field")
        || other
            .as_ref()
            .is_some_and(|operand| operand.plaintext_type() != Some("field"))
    {
        return Err(ExecError::Unsupported);
    }
    let CValue::Field(a) = a.load(b)? else {
        return Err(ExecError::Unsupported);
    };
    match (opcode, other.map(|operand| operand.load(b)).transpose()?) {
        ("div", Some(CValue::Field(other))) => {
            let inverse = inverse_field(b, &other)?;
            Ok(CValue::Field(b.mul(&a, &inverse)?))
        }
        ("square", None) => Ok(CValue::Field(b.square(&a)?)),
        ("neg", None) => Ok(CValue::Field(a.neg())),
        ("double", None) => Ok(CValue::Field(a.add(&a))),
        ("inv", None) => Ok(CValue::Field(inverse_field(b, &a)?)),
        _ => Err(ExecError::Unsupported),
    }
}

fn execute_ternary(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    let [condition, first, second] = instr.operands.as_slice() else {
        return Err(ExecError::Unsupported);
    };
    let condition = resolve_operand(regs, condition, caller, signer)?;
    let first = resolve_operand(regs, first, caller, signer)?;
    let second = resolve_operand(regs, second, caller, signer)?;
    let ty = first.plaintext_type();
    if condition.plaintext_type() != Some("boolean")
        || !matches!(ty, Some("field" | "boolean" | "u64" | "address"))
        || ty != second.plaintext_type()
    {
        return Err(ExecError::Unsupported);
    }
    let CValue::Bool(condition) = condition.load(b)? else {
        return Err(ExecError::Unsupported);
    };
    match (first.load(b)?, second.load(b)?) {
        (CValue::Field(first), CValue::Field(second)) => Ok(CValue::Field(
            b.select_for_ternary(&condition, &first, &second)?,
        )),
        (CValue::Bool(first), CValue::Bool(second)) => {
            Ok(CValue::Bool(b.bool_select(&condition, &first, &second)?))
        }
        (CValue::U64(first), CValue::U64(second)) => {
            Ok(CValue::U64(CU64::ternary(b, &condition, &first, &second)?))
        }
        (CValue::Address(first), CValue::Address(second)) => Ok(CValue::Address(
            CAddress::ternary_for_instruction(b, &condition, &first, &second)?,
        )),
        _ => Err(ExecError::Unsupported),
    }
}

fn execute_bitwise_operation(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    let opcode = instr.opcode.as_str();
    let (first, second) = match (opcode, instr.operands.as_slice()) {
        ("not", [first]) => (first, None),
        ("and" | "or" | "xor" | "nand" | "nor", [first, second]) => (first, Some(second)),
        _ => return Err(ExecError::Unsupported),
    };
    let first = resolve_operand(regs, first, caller, signer)?;
    let second = second
        .map(|operand| resolve_operand(regs, operand, caller, signer))
        .transpose()?;
    let kind = first.plaintext_type();
    if !matches!(
        (opcode, kind),
        (_, Some("boolean")) | ("not" | "and" | "or" | "xor", Some("u64"))
    ) || second
        .as_ref()
        .is_some_and(|operand| operand.plaintext_type() != kind)
    {
        return Err(ExecError::Unsupported);
    }
    match (
        opcode,
        first.load(b)?,
        second.map(|operand| operand.load(b)).transpose()?,
    ) {
        ("not", CValue::Bool(first), None) => Ok(CValue::Bool(first.not())),
        ("not", CValue::U64(first), None) => Ok(CValue::U64(first.bitwise_not())),
        ("and" | "or" | "xor", first, Some(second)) => {
            let gate = match opcode {
                "and" => Builder::bool_and,
                "or" => Builder::bool_or,
                _ => Builder::bool_xor,
            };
            match (first, second) {
                (CValue::Bool(first), CValue::Bool(second)) => {
                    gate(b, &first, &second).map(CValue::Bool)
                }
                (CValue::U64(first), CValue::U64(second)) => {
                    first.bitwise(b, &second, gate).map(CValue::U64)
                }
                _ => Err(ExecError::Unsupported),
            }
        }
        ("nand" | "nor", CValue::Bool(first), Some(CValue::Bool(second))) => {
            let [first, second] = if first.is_constant() || second.is_constant() {
                [first.not(), second.not()]
            } else {
                // Field complements retain the symbolic One term and witness row.
                let one = b.one();
                [&first, &second].map(|bit| b.bool_from_field_var(&one.sub(&bit.to_field())))
            };
            if opcode == "nand" {
                b.bool_or(&first, &second).map(CValue::Bool)
            } else {
                b.bool_and(&first, &second).map(CValue::Bool)
            }
        }
        _ => Err(ExecError::Unsupported),
    }
}

fn cast_to_field(
    b: &Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CField, ExecError> {
    let ([source], Some(target)) = (instr.operands.as_slice(), &instr.cast_type) else {
        return Err(ExecError::Unsupported);
    };
    if target.path != "field" || target.mode.is_some() {
        return Err(ExecError::Unsupported);
    }
    let source = resolve_operand(regs, source, caller, signer)?;
    if !matches!(source.plaintext_type(), Some("boolean" | "address" | "group")) {
        return Err(ExecError::Unsupported);
    }
    match source.load(b)? {
        CValue::Bool(value) => Ok(value.to_field()),
        CValue::Address(value) => Ok(value.to_field()),
        CValue::Group(value) => Ok(value.to_x_coordinate()),
        _ => Err(ExecError::Unsupported),
    }
}

fn execute_plaintext_hash(
    b: &mut Builder,
    regs: &[Option<CValue>],
    instr: &Instruction,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CField, ExecError> {
    let ([source], Some(target)) = (instr.operands.as_slice(), &instr.cast_type) else {
        return Err(ExecError::Unsupported);
    };
    if target.path != "field" || target.mode.is_some() {
        return Err(ExecError::Unsupported);
    }
    let source = resolve_operand(regs, source, caller, signer)?;
    if !matches!(source.plaintext_type(), Some("field" | "u64" | "address")) {
        return Err(ExecError::Unsupported);
    }
    let input = match source.load(b)? {
        CValue::Field(value) => InjectedInput::Field(value),
        CValue::U64(value) => InjectedInput::U64(value),
        CValue::Address(value) => InjectedInput::Address(value),
        _ => return Err(ExecError::Unsupported),
    };
    match instr.opcode.as_str() {
        "hash.psd2" => {
            let fields = input.to_fields(b)?;
            hash_psd2(b, &fields)
        }
        "hash.bhp512" => {
            let bits = input.to_bits_le(b)?;
            bhp512_hash_circuit_field(b, &bits)
        }
        _ => Err(ExecError::Unsupported),
    }
}

fn next_register(regs: &[Option<CValue>]) -> Result<usize, ExecError> {
    let next = regs.iter().position(Option::is_none).unwrap_or(regs.len());
    if regs[next..].iter().any(Option::is_some) {
        return Err(ExecError::Unsupported);
    }
    Ok(next)
}

fn check_modifiers(instr: &Instruction) -> Result<(), ExecError> {
    if instr.into_mapping.is_some()
        || instr.cast_type.is_some()
            != matches!(instr.opcode.as_str(), "cast" | "hash.psd2" | "hash.bhp512")
        || instr.branch_target.is_some()
        || instr.async_function.is_some() != (instr.opcode == "async")
    {
        return Err(ExecError::Unsupported);
    }
    Ok(())
}

fn check_destination(instr: &Instruction, next: usize) -> Result<(), ExecError> {
    if instr.dest.and_then(|index| usize::try_from(index).ok()) != Some(next) {
        return Err(ExecError::Unsupported);
    }
    Ok(())
}

fn store(regs: &mut Vec<Option<CValue>>, next: usize, value: CValue) {
    if let Some(slot) = regs.get_mut(next) {
        *slot = Some(value);
    } else {
        regs.push(Some(value));
    }
}

fn async_value(
    regs: &[Option<CValue>],
    instr: &Instruction,
    current_program_id: &str,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<CValue, ExecError> {
    let function_name = instr
        .async_function
        .as_deref()
        .filter(|name| !name.is_empty())
        .ok_or(ExecError::Unsupported)?;
    let mut arguments: Vec<CValue> = Vec::with_capacity(instr.operands.len());
    for operand in &instr.operands {
        let value = match resolve_operand(regs, operand, caller, signer)? {
            ResolvedOperand::Register(CValue::Scalar(_) | CValue::Group(_))
            | ResolvedOperand::Literal(_) => return Err(ExecError::Unsupported),
            ResolvedOperand::Register(value) => value.clone(),
            ResolvedOperand::Address(address) => CValue::Address(address.clone()),
        };
        arguments.push(value);
    }
    Ok(CValue::Future(CFuture {
        program_id: current_program_id.to_string(),
        function_name: function_name.to_string(),
        arguments,
    }))
}

/// Execute one `async` instruction without adding constraints. Its destination
/// must be the next unassigned register in the contiguous register file.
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
    check_modifiers(instr)?;
    let next = next_register(regs)?;
    check_destination(instr, next)?;
    let future = async_value(regs, instr, current_program_id, caller, signer)?;
    store(regs, next, future);
    Ok(())
}

/// Execute the supported instructions starting from the declared plaintext
/// inputs. An occupied input prefix may be followed by preallocated empty slots.
/// Each instruction that writes a register uses the next contiguous locator.
pub fn execute_function_body(
    b: &mut Builder,
    func: &Function,
    regs: &mut Vec<Option<CValue>>,
    current_program_id: &str,
    caller: &CAddress,
    signer: &CAddress,
) -> Result<(), ExecError> {
    let mut next = next_register(regs)?;
    if next != func.inputs.len() {
        return Err(ExecError::Unsupported);
    }
    for (index, ((register, ty), value)) in func.inputs.iter().zip(regs.iter()).enumerate() {
        if usize::try_from(*register).ok() != Some(index)
            || value.as_ref().and_then(CValue::plaintext_type) != Some(ty.path.as_str())
        {
            return Err(ExecError::Unsupported);
        }
    }
    for instr in &func.instructions {
        check_modifiers(instr)?;
        let value = match instr.opcode.as_str() {
            "async" => {
                check_destination(instr, next)?;
                if instr.async_function.as_deref() != Some(func.name.as_str()) {
                    return Err(ExecError::Unsupported);
                }
                async_value(regs, instr, current_program_id, caller, signer)?
            }
            "assert.eq" | "assert.neq" => {
                execute_assert(b, regs, instr, caller, signer)?;
                continue;
            }
            "is.eq" | "is.neq" => {
                check_destination(instr, next)?;
                CValue::Bool(compare_operands(b, regs, instr, caller, signer)?)
            }
            "lt" | "lte" | "gt" | "gte" => {
                check_destination(instr, next)?;
                CValue::Bool(order_operands(b, regs, instr, caller, signer)?)
            }
            "add" | "sub" | "add.w" | "sub.w" | "mul" => {
                check_destination(instr, next)?;
                execute_arithmetic(b, regs, instr, caller, signer)?
            }
            "div" | "square" | "neg" | "double" | "inv" => {
                check_destination(instr, next)?;
                execute_field_or_group_operation(b, regs, instr, caller, signer)?
            }
            "ternary" => {
                check_destination(instr, next)?;
                execute_ternary(b, regs, instr, caller, signer)?
            }
            "not" | "and" | "or" | "xor" | "nand" | "nor" => {
                check_destination(instr, next)?;
                execute_bitwise_operation(b, regs, instr, caller, signer)?
            }
            "cast" => {
                check_destination(instr, next)?;
                CValue::Field(cast_to_field(b, regs, instr, caller, signer)?)
            }
            "hash.psd2" | "hash.bhp512" => {
                check_destination(instr, next)?;
                CValue::Field(execute_plaintext_hash(b, regs, instr, caller, signer)?)
            }
            _ => return Err(ExecError::Unsupported),
        };
        store(regs, next, value);
        next += 1;
    }
    Ok(())
}
