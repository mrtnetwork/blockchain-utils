//! The circuit `Future` value and the future branch of the
//! response output-id computation, mirroring snarkVM:
//!
//! - `Future::to_bits_le` writes the program-id length `U16`, the
//!   program bits (name identifier bytes, then network identifier
//!   bytes, eight LE bits per byte), the function-name length
//!   `U16` and bits, the argument count `U8`, then per argument
//!   the argument length (const `U16`, or const `U32` above
//!   `u16::MAX`) followed by the argument bits. Each argument is
//!   an `Argument`: a constant tag bit (false for a plaintext,
//!   true for a nested future) ahead of the value bits. A
//!   plaintext literal's bits are
//!   [`crate::request`]'s literal packing — `[false, false]`,
//!   the variant `U8` (address 0, boolean 1, field 2, u64 12),
//!   the size in bits as `U16`, then the literal bits — with no
//!   terminus (the terminus is added only by `to_fields`
//!   chunking).
//! - `Future::to_fields` appends one constant terminus bit and
//!   packs the bits into 252-bit field chunks.
//! - A future output id hashes
//!   `(function_id || output fields || tcm || index)` at rate 8,
//!   allocates the hash value as a public, and enforces it equal
//!   to the computed hash — the output fields (and their
//!   decompositions) therefore come before the hash, the public
//!   allocation after it, and the equality last.

use alloc::string::String;
use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;

use crate::builder::{Builder, CBool, CField, ExecError};
use crate::credits_record::{CCreditsRecord, CCreditsRecordOutputId};
use crate::interpreter::CValue;
use crate::poseidon::hash_psd8;
use crate::request::{literal_bits_with_prefix, InjectedCreditsRequestInput, RequestCircuit};

/// Const LE bits of `value` in `width` bits.
fn const_bits_le(value: u64, width: usize) -> Vec<CBool> {
    (0..width)
        .map(|i| CBool::constant((value >> i) & 1 == 1))
        .collect()
}

/// Const LE bits of `bytes`, eight per byte LSB first.
fn const_bytes_bits_le(bytes: &[u8]) -> Vec<CBool> {
    let mut out: Vec<CBool> = Vec::with_capacity(bytes.len() * 8);
    for &byte in bytes {
        for i in 0..8 {
            out.push(CBool::constant((byte >> i) & 1 == 1));
        }
    }
    out
}

/// The bits of a plaintext-valued argument (no `Argument` tag):
/// the literal prefix packing for address/boolean/field/u64
/// values. Other values are unsupported in this subset.
fn plaintext_bits_le(b: &mut Builder, value: &CValue) -> Result<Vec<CBool>, ExecError> {
    match value {
        CValue::Address(a) => {
            // Decompose through a reference to the stored
            // x-coordinate field so a decomposition cached by an
            // earlier encoding of this address is reused.
            let bits = b.field_to_bits_le(a.group().x())?;
            Ok(literal_bits_with_prefix(0, 253, bits))
        }
        CValue::Bool(v) => Ok(literal_bits_with_prefix(1, 1, alloc::vec![v.clone()])),
        CValue::Field(f) => {
            let bits = b.field_to_bits_le(f)?;
            Ok(literal_bits_with_prefix(2, 253, bits))
        }
        CValue::U64(u) => Ok(literal_bits_with_prefix(12, 64, u.to_bits_le())),
        CValue::Scalar(_) | CValue::Group(_) => Err(ExecError::Unsupported),
        CValue::Future(_) => Err(ExecError::Unsupported),
    }
}

/// The bits of one future argument: the constant `Argument` tag
/// bit (false for a plaintext, true for a nested future) ahead
/// of the value bits.
fn argument_bits_le(b: &mut Builder, value: &CValue) -> Result<Vec<CBool>, ExecError> {
    match value {
        CValue::Future(inner) => {
            let mut bits: Vec<CBool> = alloc::vec![CBool::constant(true)];
            bits.extend(inner.to_bits_le(b)?);
            Ok(bits)
        }
        other => {
            let mut bits: Vec<CBool> = alloc::vec![CBool::constant(false)];
            bits.extend(plaintext_bits_le(b, other)?);
            Ok(bits)
        }
    }
}

/// A circuit future: program id, function name, and arguments.
#[derive(Clone, Debug)]
pub struct CFuture {
    pub program_id: String,
    pub function_name: String,
    pub arguments: Vec<CValue>,
}

impl CFuture {
    /// LE bits as in snarkVM `Future::to_bits_le` (see the module
    /// docs). Argument decompositions happen here, argument by
    /// argument, when each argument's bits are computed.
    pub fn to_bits_le(&self, b: &mut Builder) -> Result<Vec<CBool>, ExecError> {
        let mut bits: Vec<CBool> = Vec::new();
        // Program id bits: name bytes, then network bytes.
        let (name, network) = match self.program_id.split_once('.') {
            Some((name, network)) => (name, network),
            None => (self.program_id.as_str(), ""),
        };
        let mut program_bits = const_bytes_bits_le(name.as_bytes());
        program_bits.extend(const_bytes_bits_le(network.as_bytes()));
        bits.extend(const_bits_le(program_bits.len() as u64, 16));
        bits.extend(program_bits);
        // Function name bits.
        let function_bits = const_bytes_bits_le(self.function_name.as_bytes());
        bits.extend(const_bits_le(function_bits.len() as u64, 16));
        bits.extend(function_bits);
        // Number of arguments.
        bits.extend(const_bits_le(self.arguments.len() as u64, 8));
        // Arguments, each length-prefixed.
        for argument in &self.arguments {
            let argument_bits = argument_bits_le(b, argument)?;
            if argument_bits.len() <= u16::MAX as usize {
                bits.extend(const_bits_le(argument_bits.len() as u64, 16));
            } else {
                bits.extend(const_bits_le(argument_bits.len() as u64, 32));
            }
            bits.extend(argument_bits);
        }
        Ok(bits)
    }

    /// Field chunks of [`CFuture::to_bits_le`] with the constant
    /// terminus bit appended (252-bit chunks).
    pub fn to_fields(&self, b: &mut Builder) -> Result<Vec<CField>, ExecError> {
        let mut bits_le = self.to_bits_le(b)?;
        bits_le.push(CBool::constant(true));
        let mut fields: Vec<CField> = Vec::new();
        for chunk in bits_le.chunks(252) {
            fields.push(b.field_from_bits_le(chunk)?);
        }
        Ok(fields)
    }
}

/// The future output id for the output at `output_index` (0-based
/// among the function's outputs): hash the preimage, allocate the
/// hash as a public, and enforce equality (in that order). The
/// output's field decomposition happens inside `to_fields`,
/// before the hash.
pub fn response_future_output_id(
    b: &mut Builder,
    function_id: &CField,
    output: &CFuture,
    tcm: &CField,
    num_inputs: usize,
    output_index: usize,
) -> Result<CField, ExecError> {
    let mut preimage: Vec<CField> = alloc::vec![function_id.clone()];
    preimage.extend(output.to_fields(b)?);
    preimage.push(tcm.clone());
    preimage.push(b.constant(Fr::from_u64((num_inputs + output_index) as u64)));
    let h = hash_psd8(b, &preimage)?;
    let out_public = b.new_public(h.value());
    b.enforce_equal(&out_public, &h)?;
    Ok(out_public)
}

/// Allocates a credits record's ID using the cast destination register.
pub(crate) fn response_credits_record_id(
    b: &mut Builder,
    request: &RequestCircuit<InjectedCreditsRequestInput>,
    record: &CCreditsRecord,
    register: u64,
) -> Result<CCreditsRecordOutputId, ExecError> {
    record
        .to_output_id(b, &request.tvk, register, &request.signer)?
        .allocate_public(b)
}

/// Allocates both credits record IDs in the order of the function outputs.
pub(crate) fn response_two_credits_record_ids(
    b: &mut Builder,
    request: &RequestCircuit<InjectedCreditsRequestInput>,
    outputs: [(&CCreditsRecord, u64); 2],
) -> Result<[CCreditsRecordOutputId; 2], ExecError> {
    let [(first, first_register), (second, second_register)] = outputs;
    Ok([
        response_credits_record_id(b, request, first, first_register)?,
        response_credits_record_id(b, request, second, second_register)?,
    ])
}

/// Allocates the IDs of a credits record followed by a finalize future.
pub(crate) fn response_record_then_future_ids(
    b: &mut Builder,
    request: &RequestCircuit<InjectedCreditsRequestInput>,
    record: &CCreditsRecord,
    record_register: u64,
    future: &CFuture,
) -> Result<(CCreditsRecordOutputId, CField), ExecError> {
    let record_output_id = response_credits_record_id(b, request, record, record_register)?;
    let future_output_id = response_future_output_id(
        b,
        &request.function_id,
        future,
        &request.tcm,
        request.inputs.len(),
        1,
    )?;
    Ok((record_output_id, future_output_id))
}
