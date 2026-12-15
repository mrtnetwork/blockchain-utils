//! Value-level finalize simulation for `get`, `get.or_use`, `set`, `contains`,
//! `remove`, checked `add`/`sub` on `U64`, and `assert.eq`. The evaluator
//! checks plaintext input and mapping types for the supported subset. A
//! successful call commits its mapping writes and binds the store to the
//! program ID.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;

use crate::builder::ExecError;
use crate::credits_record::validate_point;
use crate::program::{AccessMode, Instruction, Literal, Operand, Program, TypeRef};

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    Address,
    U64,
    U32,
    Bool,
    Field,
}

impl ValueKind {
    fn public(ty: &TypeRef) -> Result<Self, ExecError> {
        if ty.mode != Some(AccessMode::Public) {
            return Err(ExecError::Unsupported);
        }
        match ty.path.as_str() {
            "address" => Ok(Self::Address),
            "u64" => Ok(Self::U64),
            "u32" => Ok(Self::U32),
            "boolean" => Ok(Self::Bool),
            "field" => Ok(Self::Field),
            _ => Err(ExecError::Unsupported),
        }
    }

    fn check(self, value: &FValue) -> Result<(), ExecError> {
        if value.kind() != self {
            return Err(ExecError::Unsupported);
        }
        if let FValue::Address(point) = value {
            validate_point(point).map_err(|_| ExecError::Parse)?;
        }
        Ok(())
    }
}

impl FValue {
    fn kind(&self) -> ValueKind {
        match self {
            Self::Address(_) => ValueKind::Address,
            Self::U64(_) => ValueKind::U64,
            Self::U32(_) => ValueKind::U32,
            Self::Bool(_) => ValueKind::Bool,
            Self::Field(_) => ValueKind::Field,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MappingKey {
    Address([u8; 32]),
    U64(u64),
    U32(u32),
    Bool(bool),
    Field([u8; 32]),
}

impl MappingKey {
    fn from_value(value: &FValue) -> Result<Self, ExecError> {
        Ok(match value {
            FValue::Address(point) => {
                validate_point(point).map_err(|_| ExecError::Parse)?;
                let (x, _) = point.affine_xy().map_err(|_| ExecError::Parse)?;
                let mut bytes = [0; 32];
                x.to_bytes_be(&mut bytes);
                Self::Address(bytes)
            }
            FValue::U64(value) => Self::U64(*value),
            FValue::U32(value) => Self::U32(*value),
            FValue::Bool(value) => Self::Bool(*value),
            FValue::Field(value) => {
                let mut bytes = [0; 32];
                value.to_bytes_be(&mut bytes);
                Self::Field(bytes)
            }
        })
    }
}

type StoreKey = (String, MappingKey);

/// A mapping store for a single-program simulation. The first successful
/// finalize binds any previously seeded entries to the program ID.
#[derive(Clone, Debug, Default)]
pub struct FinalizeStore {
    program_id: Option<String>,
    map: BTreeMap<StoreKey, FValue>,
}

impl FinalizeStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn store_key(mapping: &str, key: &FValue) -> Result<StoreKey, ExecError> {
        let key = MappingKey::from_value(key)?;
        Ok((mapping.to_string(), key))
    }

    /// The value at `mapping[key]`, if present (cloned). Malformed address keys
    /// are treated as absent.
    pub fn get(&self, mapping: &str, key: &FValue) -> Option<FValue> {
        self.map.get(&Self::store_key(mapping, key).ok()?).cloned()
    }

    /// The value at `mapping[key]`, or `default` if absent.
    pub fn get_or_use(&self, mapping: &str, key: &FValue, default: FValue) -> FValue {
        self.get(mapping, key).unwrap_or(default)
    }

    /// Store `value` at `mapping[key]`. Malformed address keys are ignored.
    pub fn set(&mut self, mapping: &str, key: &FValue, value: FValue) {
        if let Ok(key) = Self::store_key(mapping, key) {
            self.map.insert(key, value);
        }
    }

    /// True iff `mapping[key]` is present.
    pub fn contains(&self, mapping: &str, key: &FValue) -> bool {
        Self::store_key(mapping, key).is_ok_and(|key| self.map.contains_key(&key))
    }

    /// Remove and return the value at `mapping[key]`, if present.
    pub fn remove(&mut self, mapping: &str, key: &FValue) -> Option<FValue> {
        self.map.remove(&Self::store_key(mapping, key).ok()?)
    }
}

/// Load one finalize operand: registers clone the stored value,
/// `U64`/`U32`/`Bool`/`Field` literals become constants, and
/// everything else (including address literals, which do not
/// occur in the supported finalize blocks) is unsupported.
fn load_operand(regs: &[FValue], operand: &Operand) -> Result<FValue, ExecError> {
    match operand {
        Operand::Register(n) => usize::try_from(*n)
            .ok()
            .and_then(|index| regs.get(index))
            .cloned()
            .ok_or(ExecError::Unsupported),
        Operand::Literal(literal) => match literal {
            Literal::U64(v) => Ok(FValue::U64(*v)),
            Literal::U32(v) => u32::try_from(*v)
                .map(FValue::U32)
                .map_err(|_| ExecError::Unsupported),
            Literal::Bool(v) => Ok(FValue::Bool(*v)),
            Literal::Field(v) => Ok(FValue::Field(*v)),
            _ => Err(ExecError::Unsupported),
        },
        _ => Err(ExecError::Unsupported),
    }
}

fn compare_operands(regs: &[FValue], operands: &[Operand]) -> Result<bool, ExecError> {
    let [first, second] = operands else {
        return Err(ExecError::Unsupported);
    };
    let first = load_operand(regs, first)?;
    let second = load_operand(regs, second)?;
    if first.kind() != second.kind() {
        return Err(ExecError::Unsupported);
    }
    Ok(fvalues_equal(&first, &second))
}

fn mapping_entry(
    program: &Program,
    regs: &[FValue],
    operand: &Operand,
) -> Result<(StoreKey, ValueKind), ExecError> {
    let Operand::MappingAccess { name, key } = operand else {
        return Err(ExecError::Unsupported);
    };
    if name.contains(['.', '/']) {
        return Err(ExecError::Unsupported);
    }
    let mut declarations = program
        .mappings
        .iter()
        .filter(|mapping| &mapping.name == name);
    let mapping = declarations.next().ok_or(ExecError::Unsupported)?;
    if declarations.next().is_some() {
        return Err(ExecError::Unsupported);
    }
    let key_kind = ValueKind::public(&mapping.key)?;
    let value_kind = ValueKind::public(&mapping.value)?;
    let key = load_operand(regs, key)?;
    if key.kind() != key_kind {
        return Err(ExecError::Unsupported);
    }
    Ok((FinalizeStore::store_key(name, &key)?, value_kind))
}

fn check_destination(instruction: &Instruction, next: usize) -> Result<(), ExecError> {
    if instruction.dest.and_then(|dest| usize::try_from(dest).ok()) != Some(next)
        || instruction.into_mapping.is_some()
    {
        return Err(ExecError::Unsupported);
    }
    Ok(())
}

/// Execute the named finalize block at the value level.
///
/// Inputs must match the declared public types and contiguous registers. The
/// block commits the store clone and its program binding only on success.
/// `contains` reports key presence, and `remove` is a no-op for an absent key
/// in a declared mapping.
/// A missing `get` or a failed equality assertion returns
/// [`ExecError::ConstraintUnsatisfied`]. Checked unsigned arithmetic returns
/// [`ExecError::Overflow`] on overflow or underflow. Malformed addresses return
/// [`ExecError::Parse`].
pub fn execute_finalize(
    program: &Program,
    name: &str,
    store: &mut FinalizeStore,
    inputs: &[FValue],
) -> Result<(), ExecError> {
    let block = program.finalize(name).ok_or(ExecError::InvalidLength)?;
    if inputs.len() != block.inputs.len() {
        return Err(ExecError::InvalidLength);
    }
    if program.id.is_empty()
        || store
            .program_id
            .as_deref()
            .is_some_and(|id| id != program.id.as_str())
    {
        return Err(ExecError::Unsupported);
    }
    for (index, ((reg, ty), input)) in block.inputs.iter().zip(inputs).enumerate() {
        if usize::try_from(*reg).ok() != Some(index) {
            return Err(ExecError::Unsupported);
        }
        ValueKind::public(ty)?.check(input)?;
    }
    let mut regs = inputs.to_vec();
    let mut work = store.clone();
    for instr in &block.instructions {
        if instr.cast_type.is_some()
            || instr.branch_target.is_some()
            || instr.async_function.is_some()
        {
            return Err(ExecError::Unsupported);
        }
        match instr.opcode.as_str() {
            "get" | "get.or_use" => {
                check_destination(instr, regs.len())?;
                let (access, default) = match (instr.opcode.as_str(), instr.operands.as_slice()) {
                    ("get", [access]) => (access, None),
                    ("get.or_use", [access, default]) => (access, Some(default)),
                    _ => return Err(ExecError::Unsupported),
                };
                let (key, kind) = mapping_entry(program, &regs, access)?;
                let default = if let Some(default) = default {
                    let value = load_operand(&regs, default)?;
                    kind.check(&value)?;
                    Some(value)
                } else {
                    None
                };
                let value = if let Some(stored) = work.map.get(&key) {
                    kind.check(stored)?;
                    stored.clone()
                } else {
                    default.ok_or(ExecError::ConstraintUnsatisfied)?
                };
                regs.push(value);
            }
            "set" => {
                let [operand] = instr.operands.as_slice() else {
                    return Err(ExecError::Unsupported);
                };
                if instr.dest.is_some() {
                    return Err(ExecError::Unsupported);
                }
                let into = instr
                    .into_mapping
                    .as_deref()
                    .ok_or(ExecError::Unsupported)?;
                let (key, kind) = mapping_entry(program, &regs, into)?;
                let value = load_operand(&regs, operand)?;
                kind.check(&value)?;
                work.map.insert(key, value);
            }
            "contains" => {
                check_destination(instr, regs.len())?;
                let [access] = instr.operands.as_slice() else {
                    return Err(ExecError::Unsupported);
                };
                let (key, _) = mapping_entry(program, &regs, access)?;
                regs.push(FValue::Bool(work.map.contains_key(&key)));
            }
            "remove" => {
                let [access] = instr.operands.as_slice() else {
                    return Err(ExecError::Unsupported);
                };
                if instr.dest.is_some() || instr.into_mapping.is_some() {
                    return Err(ExecError::Unsupported);
                }
                let (key, _) = mapping_entry(program, &regs, access)?;
                work.map.remove(&key);
            }
            "add" | "sub" => {
                check_destination(instr, regs.len())?;
                let [a, b] = instr.operands.as_slice() else {
                    return Err(ExecError::Unsupported);
                };
                let (FValue::U64(x), FValue::U64(y)) =
                    (load_operand(&regs, a)?, load_operand(&regs, b)?)
                else {
                    return Err(ExecError::Unsupported);
                };
                let result = if instr.opcode == "add" {
                    x.checked_add(y)
                } else {
                    x.checked_sub(y)
                }
                .ok_or(ExecError::Overflow)?;
                regs.push(FValue::U64(result));
            }
            "assert.eq" | "assert.neq" => {
                if instr.dest.is_some() || instr.into_mapping.is_some() {
                    return Err(ExecError::Unsupported);
                }
                let equal = compare_operands(&regs, &instr.operands)?;
                if equal != (instr.opcode == "assert.eq") {
                    return Err(ExecError::ConstraintUnsatisfied);
                }
            }
            "is.eq" | "is.neq" => {
                check_destination(instr, regs.len())?;
                let equal = compare_operands(&regs, &instr.operands)?;
                regs.push(FValue::Bool(equal == (instr.opcode == "is.eq")));
            }
            "ternary" => {
                check_destination(instr, regs.len())?;
                let [condition, first, second] = instr.operands.as_slice() else {
                    return Err(ExecError::Unsupported);
                };
                let condition = load_operand(&regs, condition)?;
                let first = load_operand(&regs, first)?;
                let second = load_operand(&regs, second)?;
                let FValue::Bool(condition) = condition else {
                    return Err(ExecError::Unsupported);
                };
                if first.kind() != second.kind() {
                    return Err(ExecError::Unsupported);
                }
                regs.push(if condition { first } else { second });
            }
            _ => return Err(ExecError::Unsupported),
        }
    }
    if work.program_id.is_none() {
        work.program_id = Some(program.id.clone());
    }
    *store = work;
    Ok(())
}
