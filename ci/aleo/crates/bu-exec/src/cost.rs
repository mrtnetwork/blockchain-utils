//! Serialized sizes and execution cost over BLS12-377 `Fr`,
//! mirroring the snarkVM ledger / synthesizer-process
//! semantics (4.12.0) for the shapes produced by
//! `transfer_public` and `fee_public`:
//!
//! - `Transition::to_bytes_le`: version `u8` (1), transition
//!   ID (32-byte field), program ID (two length-prefixed
//!   identifiers: `u8` length ++ bytes), function name
//!   (identifier), input count `u8`, inputs, output count
//!   `u8`, outputs, `tpk` (group: 32-byte `x`), `tcm` and
//!   `scm` (32-byte fields). A public plaintext input/output
//!   is `variant: u8 ++ id (32) ++ exists: bool (1) ++
//!   Plaintext`, where a literal plaintext is
//!   `tag: u8 (0) ++ literal variant: u16 ++ payload` (address
//!   and field payloads are 32 bytes, `u64` is 8). A future
//!   output value is `program_id ++ function_name ++
//!   num_arguments: u8 ++ Σ (len: u16 ++ Argument)`, an
//!   argument being `tag: u8 ++ Plaintext` (or a nested
//!   future).
//! - `Execution::to_bytes_le` (unproved): version `u8` (1),
//!   transition count `u8`, the transitions, the global
//!   state root (32 bytes), and the proof option tag `u8`
//!   (0 for `None`).
//! - Storage cost: `size` up to 5000 bytes, `size^2 / 5000`
//!   (integer division) above.
//! - Finalize cost (V3): the raw per-command sum (mapping
//!   get / get.or_use: 1500 + 10·key_size; set: 10000 +
//!   100·(key_size + value_size); add / sub / assert.eq /
//!   assert.neq: 500), divided by the ARC_0005 discount 25
//!   once at the end. Operand sizes are literal-type sizes
//!   (`address`/`field`/`group`/`scalar` 32, `u64` 8, `u32`
//!   4, `u16` 2, `u8`/`i8`/`boolean` 1, ...), tracked
//!   through the parsed finalize block from its input
//!   declarations and instruction results.
//! - Proof-size estimate: the synthesizer wrapper
//!   (`1 + varuna_proof_size`) at hiding mode — the mode
//!   executions are always proved in — with 32-byte fields
//!   and 48-byte commitments. The proved execution size is
//!   `unproved_size + proof_size_estimate(batch_sizes)`,
//!   exactly as in `execution_cost_for_authorization`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::builder::ExecError;
use crate::ids::{INPUT_PUBLIC_VARIANT, OUTPUT_FUTURE_VARIANT};
use crate::program::{Literal, Operand, Program};
use crate::transition::LedgerTransition;

/// ARC_0005 compute discount applied to V3 finalize costs.
pub const ARC_0005_COMPUTE_DISCOUNT: u64 = 25;
/// Execution storage penalty threshold in bytes.
pub const EXECUTION_STORAGE_THRESHOLD: u64 = 5000;
/// Execution storage quadratic scaling factor.
pub const EXECUTION_STORAGE_SCALING: u64 = 5000;

// ---------------------------------------------------------------------
// Serialized sizes
// ---------------------------------------------------------------------

/// A literal plaintext payload kind, for size computation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiteralSize {
    Address,
    Boolean,
    Field,
    Group,
    I8,
    I16,
    I32,
    I64,
    I128,
    U8,
    U16,
    U32,
    U64,
    U128,
    Scalar,
}

impl LiteralSize {
    /// Serialized payload bytes of the literal value.
    pub const fn payload_bytes(&self) -> u64 {
        match self {
            LiteralSize::Address
            | LiteralSize::Field
            | LiteralSize::Group
            | LiteralSize::Scalar => 32,
            LiteralSize::Boolean | LiteralSize::I8 | LiteralSize::U8 => 1,
            LiteralSize::I16 | LiteralSize::U16 => 2,
            LiteralSize::I32 | LiteralSize::U32 => 4,
            LiteralSize::I64 | LiteralSize::U64 => 8,
            LiteralSize::I128 | LiteralSize::U128 => 16,
        }
    }

    /// Serialized `Plaintext::Literal` bytes:
    /// `tag: u8 ++ variant: u16 ++ payload`.
    pub const fn plaintext_size(&self) -> u64 {
        1 + 2 + self.payload_bytes()
    }
}

/// A future argument, for size computation.
#[derive(Clone, Debug)]
pub enum SizeArgument {
    Plaintext(LiteralSize),
    Future(Box<FutureSize>),
}

impl SizeArgument {
    /// Serialized argument bytes: `tag: u8 ++ value`.
    pub fn size_bytes(&self) -> u64 {
        match self {
            SizeArgument::Plaintext(literal) => 1 + literal.plaintext_size(),
            SizeArgument::Future(future) => 1 + future.size_bytes(),
        }
    }
}

/// A future value, for size computation: program ID, function
/// name, and arguments.
#[derive(Clone, Debug)]
pub struct FutureSize {
    pub program_id: String,
    pub function_name: String,
    pub arguments: Vec<SizeArgument>,
}

impl FutureSize {
    pub fn new(program_id: &str, function_name: &str, arguments: Vec<SizeArgument>) -> Self {
        Self {
            program_id: program_id.into(),
            function_name: function_name.into(),
            arguments,
        }
    }

    /// Serialized future bytes: `program_id ++ function_name
    /// ++ num_arguments: u8 ++ Σ (len: u16 ++ argument)`.
    pub fn size_bytes(&self) -> u64 {
        let mut total = program_id_size_bytes(&self.program_id)
            + identifier_size_bytes(&self.function_name)
            + 1;
        for argument in &self.arguments {
            total += 2 + argument.size_bytes();
        }
        total
    }
}

/// A transition input/output value, for size computation.
#[derive(Clone, Debug)]
pub enum SizeValue {
    Plaintext(LiteralSize),
    Future(FutureSize),
}

impl SizeValue {
    pub fn size_bytes(&self) -> u64 {
        match self {
            SizeValue::Plaintext(literal) => literal.plaintext_size(),
            SizeValue::Future(future) => future.size_bytes(),
        }
    }
}

/// Serialized identifier bytes: `len: u8 ++ bytes`.
pub fn identifier_size_bytes(name: &str) -> u64 {
    1 + name.len() as u64
}

/// Serialized program ID bytes: `name` identifier ++
/// `network` identifier (split at the first `.`).
pub fn program_id_size_bytes(program_id: &str) -> u64 {
    match program_id.split_once('.') {
        Some((name, network)) => identifier_size_bytes(name) + identifier_size_bytes(network),
        None => identifier_size_bytes(program_id),
    }
}

/// One serialized transition input or output: `variant: u8
/// ++ id (32) ++ exists: bool (1) ++ value (if present)`.
/// The public-input (`variant` 1) and future-output
/// (`variant` 5) shapes used by the fixtures share this
/// layout.
#[derive(Clone, Debug)]
pub struct TransitionSizeEntry {
    pub id: Fr,
    pub variant: u8,
    pub value: Option<SizeValue>,
}

impl TransitionSizeEntry {
    /// A public plaintext entry (variant 1).
    pub fn public_plaintext(id: Fr, literal: LiteralSize) -> Self {
        Self {
            id,
            variant: INPUT_PUBLIC_VARIANT,
            value: Some(SizeValue::Plaintext(literal)),
        }
    }

    /// A future output entry (variant 5).
    pub fn future(id: Fr, future: FutureSize) -> Self {
        Self {
            id,
            variant: OUTPUT_FUTURE_VARIANT,
            value: Some(SizeValue::Future(future)),
        }
    }

    pub fn size_bytes(&self) -> u64 {
        let mut total = 1 + 32 + 1;
        if let Some(value) = &self.value {
            total += value.size_bytes();
        }
        total
    }
}

/// Exactly the serialized fields of a `Transition` that
/// determine its `to_bytes_le` length (the field/group
/// values are carried for completeness; each contributes a
/// fixed 32 bytes).
#[derive(Clone, Debug)]
pub struct TransitionSizeInput {
    pub transition_id: Fr,
    pub program_id: String,
    pub function_name: String,
    pub inputs: Vec<TransitionSizeEntry>,
    pub outputs: Vec<TransitionSizeEntry>,
    pub tpk_x: Fr,
    pub tcm: Fr,
    pub scm: Fr,
}

/// The `to_bytes_le` length of the (unproved) transition
/// described by `input`.
pub fn transition_size_bytes(input: &TransitionSizeInput) -> u64 {
    let mut total = 1u64; // version
    total += 32; // transition id
    total += program_id_size_bytes(&input.program_id);
    total += identifier_size_bytes(&input.function_name);
    total += 1; // input count
    for entry in &input.inputs {
        total += entry.size_bytes();
    }
    total += 1; // output count
    for entry in &input.outputs {
        total += entry.size_bytes();
    }
    total += 32; // tpk (group x)
    total += 32; // tcm
    total += 32; // scm
    total
}

/// Exact encoded size of a typed credits transition, for the execution cost API.
pub fn typed_transition_size_bytes(input: &LedgerTransition<'_>) -> Result<u64, ExecError> {
    u64::try_from(input.size_bytes()?).map_err(|_| ExecError::Overflow)
}

/// The `to_bytes_le` length of an unproved execution with
/// the given transition sizes: version `u8` + count `u8` +
/// transitions + global state root (32) + proof `None` tag.
pub fn execution_size_bytes(transitions_sizes: &[u64]) -> u64 {
    let mut total = 1 + 1 + 32 + 1;
    for size in transitions_sizes {
        total += size;
    }
    total
}

// ---------------------------------------------------------------------
// Cost model
// ---------------------------------------------------------------------

/// Estimated serialized proof size (synthesizer wrapper:
/// `1 + varuna_proof_size`) at hiding mode for the given
/// Varuna batch sizes.
pub fn proof_size_estimate(batch_sizes: &[usize]) -> usize {
    let n_circuits = batch_sizes.len();
    let n_instances: usize = batch_sizes.iter().sum();
    let hiding = true;
    let n_field_elements = 1 + 6 * n_circuits + 3 * n_instances;
    let n_commitments = 4 + n_instances + if hiding { 1 } else { 0 } + 3 * n_circuits;
    let pc_proof = 8 + 3 * 49 + if hiding { 32 } else { 0 };
    let varuna_size =
        1 + (1 + n_circuits) * 8 + n_field_elements * 32 + n_commitments * 48 + pc_proof;
    varuna_size + 1
}

/// Storage cost in microcredits for an execution of the
/// given (proved) size: linear up to the threshold,
/// quadratic (integer division) above.
pub fn storage_cost(size: u64) -> u64 {
    if size > EXECUTION_STORAGE_THRESHOLD {
        size.saturating_mul(size) / EXECUTION_STORAGE_SCALING
    } else {
        size
    }
}

/// The proved execution size estimated from the unproved
/// size and the Varuna batch sizes.
pub fn proved_execution_size(unproved_size: u64, batch_sizes: &[usize]) -> u64 {
    unproved_size + proof_size_estimate(batch_sizes) as u64
}

/// Storage / finalize / total cost breakdown in
/// microcredits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CostBreakdown {
    pub storage: u64,
    pub finalize: u64,
    pub total: u64,
}

/// The base fee for an execution: storage cost of the
/// estimated proved size plus the (already discounted, V3)
/// finalize cost.
pub fn base_fee_for_execution(
    unproved_size: u64,
    batch_sizes: &[usize],
    finalize_cost_v3: u64,
) -> CostBreakdown {
    let storage = storage_cost(proved_execution_size(unproved_size, batch_sizes));
    CostBreakdown {
        storage,
        finalize: finalize_cost_v3,
        total: storage.saturating_add(finalize_cost_v3),
    }
}

// ---------------------------------------------------------------------
// Finalize cost (V3)
// ---------------------------------------------------------------------

const MAPPING_BASE_COST_V2: u64 = 1500;
const MAPPING_PER_BYTE_COST: u64 = 10;
const SET_BASE_COST: u64 = 10000;
const SET_PER_BYTE_COST: u64 = 100;
const SIMPLE_OP_COST: u64 = 500;

/// Literal-type size in bytes by type path (`address`,
/// `u64`, ...), or `None` for non-literal types.
fn literal_type_size(path: &str) -> Option<u64> {
    Some(match path {
        "address" | "field" | "group" | "scalar" => 32,
        "boolean" | "bool" | "i8" | "u8" => 1,
        "i16" | "u16" => 2,
        "i32" | "u32" => 4,
        "i64" | "u64" => 8,
        "i128" | "u128" => 16,
        _ => return None,
    })
}

/// Size in bytes of a plaintext type: literal sizes
/// directly; struct sizes are the serialized struct name
/// plus the member sizes, recursively (matching
/// `plaintext_size_in_bytes`).
fn type_size(program: &Program, path: &str, depth: usize) -> Result<u64, ExecError> {
    if let Some(size) = literal_type_size(path) {
        return Ok(size);
    }
    if depth > 32 {
        return Err(ExecError::Unsupported);
    }
    if let Some(struct_decl) = program.structs.iter().find(|s| s.name == path) {
        let mut total = identifier_size_bytes(&struct_decl.name);
        for field in &struct_decl.fields {
            total += type_size(program, &field.ty.path, depth + 1)?;
        }
        return Ok(total);
    }
    Err(ExecError::Unsupported)
}

fn literal_value_size(literal: &Literal) -> u64 {
    match literal {
        Literal::Bool(_) | Literal::U8(_) => 1,
        Literal::U16(_) => 2,
        Literal::U32(_) => 4,
        Literal::U64(_) => 8,
        Literal::Field(_) | Literal::Address(_) => 32,
    }
}

fn literal_value_type_path(literal: &Literal) -> &'static str {
    match literal {
        Literal::Bool(_) => "boolean",
        Literal::U8(_) => "u8",
        Literal::U16(_) => "u16",
        Literal::U32(_) => "u32",
        Literal::U64(_) => "u64",
        Literal::Field(_) => "field",
        Literal::Address(_) => "address",
    }
}

fn mapping_decl<'a>(
    program: &'a Program,
    name: &str,
) -> Result<&'a crate::program::MappingDecl, ExecError> {
    program
        .mappings
        .iter()
        .find(|m| m.name == name)
        .ok_or(ExecError::Unsupported)
}

/// The type path of an operand's value, when statically
/// known from the tracked register types.
fn operand_type_path(
    program: &Program,
    register_types: &[Option<String>],
    operand: &Operand,
) -> Result<String, ExecError> {
    match operand {
        Operand::Register(n) => register_types
            .get(*n as usize)
            .and_then(|t| t.clone())
            .ok_or(ExecError::Unsupported),
        Operand::RegisterField { register, field } => {
            let reg_path =
                operand_type_path(program, register_types, &Operand::Register(*register))?;
            let struct_decl = program
                .structs
                .iter()
                .find(|s| s.name == reg_path)
                .ok_or(ExecError::Unsupported)?;
            let field_decl = struct_decl
                .fields
                .iter()
                .find(|f| &f.name == field)
                .ok_or(ExecError::Unsupported)?;
            Ok(field_decl.ty.path.clone())
        }
        Operand::Literal(literal) => Ok(literal_value_type_path(literal).into()),
        Operand::Caller | Operand::Signer => Ok("address".into()),
        Operand::BlockHeight => Ok("u64".into()),
        Operand::MappingAccess { name, .. } => Ok(mapping_decl(program, name)?.value.path.clone()),
        Operand::ProgramId | Operand::Identifier(_) => Err(ExecError::Unsupported),
    }
}

fn operand_size(
    program: &Program,
    register_types: &[Option<String>],
    operand: &Operand,
) -> Result<u64, ExecError> {
    if let Operand::Literal(literal) = operand {
        return Ok(literal_value_size(literal));
    }
    let path = operand_type_path(program, register_types, operand)?;
    type_size(program, &path, 0)
}

fn set_register_type(
    register_types: &mut Vec<Option<String>>,
    register: u32,
    path: Option<String>,
) {
    let index = register as usize;
    if register_types.len() <= index {
        register_types.resize(index + 1, None);
    }
    register_types[index] = path;
}

/// The V3 finalize cost in microcredits of `function_name`
/// in `program`: the raw per-command sum over the parsed
/// finalize block (get / get.or_use / set / add / sub /
/// assert.eq / assert.neq — see the module docs), divided
/// by `ARC_0005_COMPUTE_DISCOUNT` once at the end. Other
/// opcodes, unknown types, or a missing finalize block
/// yield [`ExecError::Unsupported`].
pub fn finalize_cost_v3(program: &Program, function_name: &str) -> Result<u64, ExecError> {
    let finalize = program
        .finalize(function_name)
        .ok_or(ExecError::Unsupported)?;
    let mut register_types: Vec<Option<String>> = Vec::new();
    for (register, ty) in &finalize.inputs {
        set_register_type(&mut register_types, *register, Some(ty.path.clone()));
    }
    let mut raw: u64 = 0;
    let mut add_cost = |cost: u64| -> Result<(), ExecError> {
        raw = raw.checked_add(cost).ok_or(ExecError::Overflow)?;
        Ok(())
    };
    for instr in &finalize.instructions {
        match instr.opcode.as_str() {
            "get" | "get.or_use" => {
                let (mapping_name, key) = match instr.operands.first() {
                    Some(Operand::MappingAccess { name, key }) => (name.clone(), (**key).clone()),
                    _ => return Err(ExecError::Unsupported),
                };
                let key_size = operand_size(program, &register_types, &key)?;
                add_cost(MAPPING_BASE_COST_V2 + MAPPING_PER_BYTE_COST * key_size)?;
                if let Some(dest) = instr.dest {
                    let value_path = mapping_decl(program, &mapping_name)?.value.path.clone();
                    set_register_type(&mut register_types, dest, Some(value_path));
                }
            }
            "set" => {
                let value = instr.operands.first().ok_or(ExecError::Unsupported)?;
                let value_size = operand_size(program, &register_types, value)?;
                let key_size = match instr.into_mapping.as_deref() {
                    Some(Operand::MappingAccess { key, .. }) => {
                        operand_size(program, &register_types, key)?
                    }
                    _ => return Err(ExecError::Unsupported),
                };
                add_cost(SET_BASE_COST + SET_PER_BYTE_COST * (key_size + value_size))?;
            }
            "add" | "sub" | "assert.eq" | "assert.neq" => {
                add_cost(SIMPLE_OP_COST)?;
                if let Some(dest) = instr.dest {
                    let first = instr.operands.first().ok_or(ExecError::Unsupported)?;
                    let path = operand_type_path(program, &register_types, first).ok();
                    set_register_type(&mut register_types, dest, path);
                }
            }
            _ => return Err(ExecError::Unsupported),
        }
    }
    Ok(raw / ARC_0005_COMPUTE_DISCOUNT)
}
