//! A parser for the textual Aleo program bytecode (the subset
//! exercised by `credits.aleo`): program/mapping/struct/record
//! declarations and function/finalize bodies. The parser is
//! generic over instruction forms — an opcode string, an operand
//! list, an optional `into` destination, and optional trailing
//! `as <type>` / `to <label>` clauses — so the whole bundled
//! `credits.aleo` text parses, even though only the `async`
//! instruction is executed at this stage (see `interpreter`).

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::builder::ExecError;

/// Visibility/access mode parsed from a trailing
/// `.public` / `.private` / `.constant` type suffix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessMode {
    Public,
    Private,
    Constant,
}

/// A type reference: the path (e.g. `address`,
/// `credits.aleo/transfer_public.future`, `credits.record`) and
/// its optional access mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeRef {
    pub path: String,
    pub mode: Option<AccessMode>,
}

impl TypeRef {
    fn parse(token: &str) -> Self {
        for (suffix, mode) in [
            (".public", AccessMode::Public),
            (".private", AccessMode::Private),
            (".constant", AccessMode::Constant),
        ] {
            if let Some(path) = token.strip_suffix(suffix) {
                if !path.is_empty() {
                    return Self {
                        path: path.to_string(),
                        mode: Some(mode),
                    };
                }
            }
        }
        Self {
            path: token.to_string(),
            mode: None,
        }
    }
}

/// A literal operand value.
#[derive(Clone, Debug)]
pub enum Literal {
    Bool(bool),
    U8(u64),
    U16(u64),
    U32(u64),
    U64(u64),
    Field(Fr),
    /// An `aleo1...` address, kept textual.
    Address(String),
}

impl PartialEq for Literal {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::U8(a), Self::U8(b))
            | (Self::U16(a), Self::U16(b))
            | (Self::U32(a), Self::U32(b))
            | (Self::U64(a), Self::U64(b)) => a == b,
            (Self::Field(a), Self::Field(b)) => a.ct_eq(b) == 1,
            (Self::Address(a), Self::Address(b)) => a == b,
            _ => false,
        }
    }
}

/// An instruction operand.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    /// `rN`.
    Register(u32),
    /// `rN.field`.
    RegisterField {
        register: u32,
        field: String,
    },
    Literal(Literal),
    /// `self.caller`.
    Caller,
    /// `self.signer`.
    Signer,
    /// `self.program_id`.
    ProgramId,
    /// `block.height`.
    BlockHeight,
    /// `name[key]`.
    MappingAccess {
        name: String,
        key: Box<Operand>,
    },
    /// A bare identifier (a label or function name).
    Identifier(String),
}

/// One instruction: a dotted opcode, its operands, and the
/// optional `into` / `as` / `to` clauses. For `async`, the
/// called function name is in `async_function` and `operands`
/// holds only the argument operands. `dest` is the `into rN`
/// register; `into_mapping` is the `into name[key]` target of
/// `set`; `cast_type` is the trailing `as <type>` of `cast`;
/// `branch_target` is the trailing `to <label>` of a branch.
#[derive(Clone, Debug, PartialEq)]
pub struct Instruction {
    pub opcode: String,
    pub operands: Vec<Operand>,
    pub dest: Option<u32>,
    pub into_mapping: Option<Box<Operand>>,
    pub cast_type: Option<TypeRef>,
    pub branch_target: Option<String>,
    pub async_function: Option<String>,
}

/// A `mapping` declaration.
#[derive(Clone, Debug, PartialEq)]
pub struct MappingDecl {
    pub name: String,
    pub key: TypeRef,
    pub value: TypeRef,
}

/// A named field of a struct or record declaration.
#[derive(Clone, Debug, PartialEq)]
pub struct StructField {
    pub name: String,
    pub ty: TypeRef,
}

/// A `struct` declaration.
#[derive(Clone, Debug, PartialEq)]
pub struct StructDecl {
    pub name: String,
    pub fields: Vec<StructField>,
}

/// A `record` declaration.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordDecl {
    pub name: String,
    pub fields: Vec<StructField>,
}

/// A `function` block.
#[derive(Clone, Debug, PartialEq)]
pub struct Function {
    pub name: String,
    pub inputs: Vec<(u32, TypeRef)>,
    pub instructions: Vec<Instruction>,
    pub outputs: Vec<(Operand, TypeRef)>,
}

/// A `finalize` block.
#[derive(Clone, Debug, PartialEq)]
pub struct FinalizeBlock {
    pub name: String,
    pub inputs: Vec<(u32, TypeRef)>,
    pub instructions: Vec<Instruction>,
}

/// A parsed program.
#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub id: String,
    pub mappings: Vec<MappingDecl>,
    pub structs: Vec<StructDecl>,
    pub records: Vec<RecordDecl>,
    pub functions: Vec<Function>,
    pub finalizes: Vec<FinalizeBlock>,
}

impl Program {
    /// The function named `name`, if present.
    pub fn function(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    /// The finalize block named `name`, if present.
    pub fn finalize(&self, name: &str) -> Option<&FinalizeBlock> {
        self.finalizes.iter().find(|f| f.name == name)
    }
}

fn tokenize(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut tokens: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if b.is_ascii_whitespace() {
            i += 1;
        } else if matches!(b, b';' | b':' | b'[' | b']' | b'(' | b')' | b',') {
            tokens.push((b as char).to_string());
            i += 1;
        } else {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b';' | b':' | b'[' | b']' | b'(' | b')' | b',')
                && !(bytes[i] == b'/'
                    && i + 1 < bytes.len()
                    && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*'))
            {
                i += 1;
            }
            tokens.push(text[start..i].to_string());
        }
    }
    tokens
}

struct Parser {
    tokens: Vec<String>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(|s| s.as_str())
    }

    fn next(&mut self) -> Result<String, ExecError> {
        let tok = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        tok.ok_or(ExecError::Parse)
    }

    fn expect(&mut self, expected: &str) -> Result<(), ExecError> {
        if self.next()? == expected {
            Ok(())
        } else {
            Err(ExecError::Parse)
        }
    }

    fn at_top_level(&self) -> bool {
        matches!(
            self.peek(),
            Some("program" | "mapping" | "struct" | "record" | "function" | "finalize")
        )
    }
}

/// Parse program text into a [`Program`]. Malformed text yields
/// [`ExecError::Parse`].
pub fn parse_program(text: &str) -> Result<Program, ExecError> {
    let mut p = Parser {
        tokens: tokenize(text),
        pos: 0,
    };
    let mut program = Program {
        id: String::new(),
        mappings: Vec::new(),
        structs: Vec::new(),
        records: Vec::new(),
        functions: Vec::new(),
        finalizes: Vec::new(),
    };
    while p.peek().is_some() {
        match p.next()?.as_str() {
            "program" => {
                program.id = p.next()?;
                p.expect(";")?;
            }
            "mapping" => {
                let name = p.next()?;
                p.expect(":")?;
                p.expect("key")?;
                p.expect("as")?;
                let key = TypeRef::parse(&p.next()?);
                p.expect(";")?;
                p.expect("value")?;
                p.expect("as")?;
                let value = TypeRef::parse(&p.next()?);
                p.expect(";")?;
                program.mappings.push(MappingDecl { name, key, value });
            }
            "struct" | "record" => {
                let is_struct = p.tokens[p.pos - 1] == "struct";
                let name = p.next()?;
                p.expect(":")?;
                let mut fields = Vec::new();
                while !p.at_top_level() && p.peek().is_some() {
                    let field_name = p.next()?;
                    p.expect("as")?;
                    let ty = TypeRef::parse(&p.next()?);
                    p.expect(";")?;
                    fields.push(StructField {
                        name: field_name,
                        ty,
                    });
                }
                if is_struct {
                    program.structs.push(StructDecl { name, fields });
                } else {
                    program.records.push(RecordDecl { name, fields });
                }
            }
            "function" | "finalize" => {
                let is_function = p.tokens[p.pos - 1] == "function";
                let name = p.next()?;
                p.expect(":")?;
                let mut inputs: Vec<(u32, TypeRef)> = Vec::new();
                let mut instructions: Vec<Instruction> = Vec::new();
                let mut outputs: Vec<(Operand, TypeRef)> = Vec::new();
                while !p.at_top_level() && p.peek().is_some() {
                    match p.peek() {
                        Some("input") => {
                            p.next()?;
                            let reg = parse_register(&p.next()?)?;
                            p.expect("as")?;
                            let ty = TypeRef::parse(&p.next()?);
                            p.expect(";")?;
                            inputs.push((reg, ty));
                        }
                        Some("output") => {
                            if !is_function {
                                return Err(ExecError::Parse);
                            }
                            p.next()?;
                            let tok = p.next()?;
                            let operand = parse_operand_tokens(&[tok], &mut 0)?;
                            p.expect("as")?;
                            let ty = TypeRef::parse(&p.next()?);
                            p.expect(";")?;
                            outputs.push((operand, ty));
                        }
                        _ => {
                            let mut slice: Vec<String> = Vec::new();
                            loop {
                                let tok = p.next()?;
                                if tok == ";" {
                                    break;
                                }
                                slice.push(tok);
                            }
                            instructions.push(parse_instruction(&slice)?);
                        }
                    }
                }
                if is_function {
                    program.functions.push(Function {
                        name,
                        inputs,
                        instructions,
                        outputs,
                    });
                } else {
                    program.finalizes.push(FinalizeBlock {
                        name,
                        inputs,
                        instructions,
                    });
                }
            }
            _ => return Err(ExecError::Parse),
        }
    }
    if program.id.is_empty() {
        return Err(ExecError::Parse);
    }
    Ok(program)
}

fn parse_register(token: &str) -> Result<u32, ExecError> {
    let digits = token.strip_prefix('r').ok_or(ExecError::Parse)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ExecError::Parse);
    }
    digits.parse::<u32>().map_err(|_| ExecError::Parse)
}

fn is_register(token: &str) -> bool {
    parse_register(token).is_ok()
}

/// Split `rN.field` into `(N, field)`, if it has that shape.
fn split_register_field(token: &str) -> Option<(u32, String)> {
    let (reg, field) = token.split_once('.')?;
    if field.is_empty() || field.contains('.') {
        return None;
    }
    let n = parse_register(reg).ok()?;
    Some((n, field.to_string()))
}

fn parse_field_value(source: &str) -> Option<Fr> {
    let negative = source.starts_with('-');
    let magnitude = source.strip_prefix('-').unwrap_or(source);
    let mut digits = magnitude
        .bytes()
        .filter(|&byte| byte != b'_')
        .map(|byte| char::from(byte).to_digit(10).map(u64::from));
    let first = digits.next()??;
    if magnitude.starts_with('_') || (first == 0 && digits.clone().next().is_some()) {
        // Preserve the historical unsigned spellings within the u64 range.
        if negative {
            return None;
        }
        return digits
            .try_fold(first, |value, digit| {
                value.checked_mul(10)?.checked_add(digit?)
            })
            .map(Fr::from_u64);
    }
    let ten = Fr::from_u64(10);
    let value = digits.try_fold(Fr::from_u64(first), |value, digit| {
        Some(value.mul(&ten).add(&Fr::from_u64(digit?)))
    })?;
    Some(if negative { value.neg() } else { value })
}

fn parse_number_literal(token: &str) -> Option<Literal> {
    let suffix_at = token.find(|c: char| c.is_ascii_alphabetic())?;
    let (digits, suffix) = token.split_at(suffix_at);
    if suffix == "field" {
        return parse_field_value(digits).map(Literal::Field);
    }
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return None;
    }
    let cleaned: String = digits.chars().filter(|&c| c != '_').collect();
    let value: u64 = cleaned.parse().ok()?;
    match suffix {
        "u8" => Some(Literal::U8(value)),
        "u16" => Some(Literal::U16(value)),
        "u32" => Some(Literal::U32(value)),
        "u64" => Some(Literal::U64(value)),
        _ => None,
    }
}

fn parse_single_operand(token: &str) -> Result<Operand, ExecError> {
    Ok(match token {
        "true" => Operand::Literal(Literal::Bool(true)),
        "false" => Operand::Literal(Literal::Bool(false)),
        "self.caller" => Operand::Caller,
        "self.signer" => Operand::Signer,
        "self.program_id" => Operand::ProgramId,
        "block.height" => Operand::BlockHeight,
        _ => {
            if let Some(stripped) = token.strip_prefix("aleo1") {
                if !stripped.is_empty() && token.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    Operand::Literal(Literal::Address(token.to_string()))
                } else if is_register(token) {
                    Operand::Register(parse_register(token)?)
                } else if let Some((register, field)) = split_register_field(token) {
                    Operand::RegisterField { register, field }
                } else if let Some(lit) = parse_number_literal(token) {
                    Operand::Literal(lit)
                } else {
                    Operand::Identifier(token.to_string())
                }
            } else if is_register(token) {
                Operand::Register(parse_register(token)?)
            } else if let Some((register, field)) = split_register_field(token) {
                Operand::RegisterField { register, field }
            } else if let Some(lit) = parse_number_literal(token) {
                Operand::Literal(lit)
            } else {
                Operand::Identifier(token.to_string())
            }
        }
    })
}

/// Parse the operand starting at `tokens[*pos]`, consuming a
/// `name[key]` mapping access as one operand when present.
fn parse_operand_tokens(tokens: &[String], pos: &mut usize) -> Result<Operand, ExecError> {
    let first = tokens.get(*pos).cloned().ok_or(ExecError::Parse)?;
    *pos += 1;
    if tokens.get(*pos).map(|s| s.as_str()) == Some("[") {
        *pos += 1;
        let key_tok = tokens.get(*pos).cloned().ok_or(ExecError::Parse)?;
        *pos += 1;
        let key = parse_single_operand(&key_tok)?;
        if tokens.get(*pos).map(|s| s.as_str()) != Some("]") {
            return Err(ExecError::Parse);
        }
        *pos += 1;
        Ok(Operand::MappingAccess {
            name: first,
            key: Box::new(key),
        })
    } else {
        parse_single_operand(&first)
    }
}

fn parse_instruction(tokens: &[String]) -> Result<Instruction, ExecError> {
    if tokens.is_empty() {
        return Err(ExecError::Parse);
    }
    let opcode = tokens[0].clone();
    let mut instr = Instruction {
        opcode: opcode.clone(),
        operands: Vec::new(),
        dest: None,
        into_mapping: None,
        cast_type: None,
        branch_target: None,
        async_function: None,
    };
    let mut pos = 1usize;
    if opcode == "async" {
        let fn_name = tokens.get(pos).cloned().ok_or(ExecError::Parse)?;
        pos += 1;
        instr.async_function = Some(fn_name);
    } else if opcode == "position" {
        let label = tokens.get(pos).cloned().ok_or(ExecError::Parse)?;
        pos += 1;
        instr.operands.push(Operand::Identifier(label));
    }
    while pos < tokens.len() {
        match tokens[pos].as_str() {
            "into" => {
                pos += 1;
                let operand = parse_operand_tokens(tokens, &mut pos)?;
                match operand {
                    Operand::Register(n) => instr.dest = Some(n),
                    other => instr.into_mapping = Some(Box::new(other)),
                }
            }
            "as" => {
                pos += 1;
                let tok = tokens.get(pos).cloned().ok_or(ExecError::Parse)?;
                pos += 1;
                instr.cast_type = Some(TypeRef::parse(&tok));
            }
            "to" => {
                pos += 1;
                let tok = tokens.get(pos).cloned().ok_or(ExecError::Parse)?;
                pos += 1;
                instr.branch_target = Some(tok);
            }
            _ => {
                let operand = parse_operand_tokens(tokens, &mut pos)?;
                instr.operands.push(operand);
            }
        }
    }
    // The generic AST stores only the last destination and type. Check the
    // source clauses of the supported cast and hash forms with a field target.
    let plaintext_hash = matches!(opcode.as_str(), "hash.psd2" | "hash.bhp512");
    if (opcode == "cast" || plaintext_hash)
        && matches!(&instr.cast_type, Some(ty) if ty.path == "field" && ty.mode.is_none())
    {
        let [_, operands @ .., into, _, as_keyword, _] = tokens else {
            return Err(ExecError::Parse);
        };
        if operands.is_empty()
            || (plaintext_hash && operands.len() != 1)
            || into != "into"
            || as_keyword != "as"
            || instr.dest.is_none()
            || operands
                .iter()
                .any(|token| matches!(token.as_str(), "into" | "as" | "to"))
        {
            return Err(ExecError::Parse);
        }
    }
    Ok(instr)
}
