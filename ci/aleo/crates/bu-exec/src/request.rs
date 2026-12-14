//! The transfer-public REQUEST segment: injection of the request
//! values and circuit verification, mirroring the snarkVM
//! allocation/constraint order (execute-function preamble, then
//! `Request::new`, then `Request::verify` plus the top-level
//! assert):
//!
//! 1. `root_tvk` private (the request `tvk` value at the root).
//! 2. `tpk` group as public coordinates + subgroup enforcement.
//! 3. `tcm`, `scm` publics.
//! 4. The inputs, injected private (address group, `U64` bits, or
//!    field), in order.
//! 5. The signer address, private.
//! 6. The input ids, public fields, in order.
//! 7. The signature: challenge and response scalars private, the
//!    compute-key points `pk_sig`/`pr_sig` private groups, then
//!    `sk_prf` as the rate-4 hash-to-scalar of their x coordinates.
//! 8. `sk_tag`, then `tvk`, private fields.
//! 9. `is_root` as a public boolean.
//! 10. The parent address, public.
//! 11. The caller: a coordinate-wise ternary select of signer
//!     versus parent on `is_root` (x, then y).
//! 12. Verification: the function id is a constant field (all of
//!     its BHP1024 inputs are constant in snarkVM too, so the
//!     circuit hash folds for free; callers supply the value-level
//!     [`crate::compute_function_id_value`]); `is_root` as a field
//!     by a free constant-branch select; the public-input id
//!     checks (rate-8 hash of function id, the input's packed
//!     plaintext fields — see [`InjectedInput::to_fields`] —,
//!     `tcm`, index, folded with AND in input order); one
//!     discarded private holding the tvk value (snarkVM's eager
//!     `root_tvk.unwrap_or(...)` argument evaluation, see
//!     `tpk_checks_stage`); the `tcm`/`scm` rate-2 hashes and the
//!     `tpk` recomputation (`challenge * pk_sig + response * G`)
//!     with its three equalities ANDed in eager left-associative
//!     order; and the signature checks (rate-8
//!     hash-to-scalar challenge over the message, candidate
//!     address from `pk_sig + pr_sig + sk_prf * G`). The three
//!     check groups are ANDed and the result is enforced equal to
//!     1 (`result * 1 = 1`).

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar};

use crate::builder::{Builder, CBool, CField, ExecError};
use crate::credits_record::{
    encryption_randomizers, validate_point, CCreditsRecord, CCreditsRecordInputId,
    CreditsRecordInputId, CreditsRecordVersion,
};
use crate::poseidon::{hash_psd2, hash_psd4, hash_psd8, hash_to_scalar_psd4, hash_to_scalar_psd8};
use crate::values::{g_scalar_multiply, CAddress, CGroup, CScalar, CU64};

const MAX_CREDITS_INPUTS: usize = 16;

/// The LE bits of a plaintext literal: the two constant literal
/// prefix bits `[false, false]`, the variant `U8` and the size in
/// bits as `U16` (all constant booleans), followed by the literal
/// bits. No terminus bit and no chunking: callers add those where
/// the encoding requires them.
pub(crate) fn literal_bits_with_prefix(
    variant: u8,
    size_in_bits: u16,
    literal_bits: Vec<CBool>,
) -> Vec<CBool> {
    let mut bits_le: Vec<CBool> = Vec::with_capacity(26 + literal_bits.len());
    bits_le.extend(literal_prefix_bits(variant, size_in_bits).map(CBool::constant));
    bits_le.extend(literal_bits);
    bits_le
}

pub(crate) fn literal_prefix_bits(variant: u8, size_in_bits: u16) -> impl Iterator<Item = bool> {
    [false, false]
        .into_iter()
        .chain((0..8).map(move |i| (variant >> i) & 1 == 1))
        .chain((0..16).map(move |i| (size_in_bits >> i) & 1 == 1))
}

/// A console input value to a function call.
#[derive(Clone, Debug)]
pub enum CInputValue {
    /// An address (the point's `x` coordinate is its field form).
    Address(EdwardsBls12Point),
    /// A 64-bit unsigned integer.
    U64(u64),
    /// A field element.
    Field(Fr),
}

impl CInputValue {
    /// Inject the value as a private circuit input.
    pub fn inject_private(&self, b: &mut Builder) -> Result<InjectedInput, ExecError> {
        match self {
            Self::Address(p) => Ok(InjectedInput::Address(CAddress::new_private(b, p)?)),
            Self::U64(v) => Ok(InjectedInput::U64(CU64::new_private(b, *v)?)),
            Self::Field(f) => Ok(InjectedInput::Field(b.new_private(*f))),
        }
    }

    /// The value-level field form: address `x`, integer value, or
    /// the field element itself.
    pub fn to_field(&self) -> Fr {
        match self {
            Self::Address(p) => p.affine_xy().expect("address point affine").0,
            Self::U64(v) => Fr::from_u64(*v),
            Self::Field(f) => *f,
        }
    }
}

/// A request input after private injection, keeping its typed
/// circuit form for later use (input-id hashing, register stores).
#[derive(Clone, Debug)]
pub enum InjectedInput {
    /// An injected address.
    Address(CAddress),
    /// An injected `U64`.
    U64(CU64),
    /// An injected field.
    Field(CField),
}

impl InjectedInput {
    /// The input as a field: address `x`, recomposed integer, or
    /// the field itself (all free linear combinations).
    pub fn to_field(&self, b: &Builder) -> CField {
        match self {
            Self::Address(a) => a.to_field(),
            Self::U64(u) => u.to_field(b),
            Self::Field(f) => f.clone(),
        }
    }

    /// The snarkVM `Plaintext::to_fields` packing of the input:
    /// the literal's LE bits are prefixed with the two constant
    /// literal-prefix bits `[false, false]`, the variant `U8`
    /// (address 0, field 2, u64 12) and the size in bits as `U16`
    /// (253 for an address/field, 64 for a u64), all constant
    /// booleans; the literal bits follow (the address/field bits
    /// are a full 253-bit field decomposition, the u64 bits its
    /// stored bits); one final constant terminus bit is appended
    /// and the result is packed into 252-bit field chunks. The
    /// address case allocates the 253-bit decomposition (505
    /// privates / 507 constraints) before any chunk is packed.
    pub fn to_fields(&self, b: &mut Builder) -> Result<Vec<CField>, ExecError> {
        let (variant, size_in_bits, literal_bits) = match self {
            Self::Address(a) => {
                // Decompose through a reference to the stored
                // x-coordinate field (not a clone) so the cached
                // bits remain available to later encodings of the
                // same address (the response segment reuses the
                // recipient decomposition allocated here). The
                // allocation itself is unchanged.
                let bits = b.field_to_bits_le(a.group().x())?;
                (0u8, 253u16, bits)
            }
            Self::U64(u) => (12u8, 64u16, u.to_bits_le()),
            Self::Field(f) => {
                let bits = b.field_to_bits_le(f)?;
                (2u8, 253u16, bits)
            }
        };
        let mut bits_le = literal_bits_with_prefix(variant, size_in_bits, literal_bits);
        bits_le.push(CBool::constant(true));
        let mut fields: Vec<CField> = Vec::new();
        for chunk in bits_le.chunks(252) {
            fields.push(b.field_from_bits_le(chunk)?);
        }
        Ok(fields)
    }
}

/// Value-level inputs to the request segment. `parent` is the
/// caller-supplied parent address point (at the top level, the
/// program id's address point) and `tpk` the value-level
/// transition public key (see the snarkVM `Request::to_tpk`
/// semantics: `challenge * pk_sig + response * G`);
/// `function_id` is the value-level
/// [`crate::compute_function_id_value`] result. `input_ids` are
/// the public-input hashes, one per input, in input order.
pub struct RequestInputs {
    pub signer: EdwardsBls12Point,
    pub parent: EdwardsBls12Point,
    pub tpk: EdwardsBls12Point,
    pub inputs: Vec<CInputValue>,
    pub input_ids: Vec<Fr>,
    pub challenge: EdwardsBls12Scalar,
    pub response: EdwardsBls12Scalar,
    pub pk_sig: EdwardsBls12Point,
    pub pr_sig: EdwardsBls12Point,
    pub sk_tag: Fr,
    pub tvk: Fr,
    pub tcm: Fr,
    pub scm: Fr,
    pub is_root: bool,
    pub function_id: Fr,
}

/// Authorization and transition data shared by the request builders.
pub struct RequestAuthorization {
    pub signer: EdwardsBls12Point,
    pub parent: EdwardsBls12Point,
    pub tpk: EdwardsBls12Point,
    pub challenge: EdwardsBls12Scalar,
    pub response: EdwardsBls12Scalar,
    pub pk_sig: EdwardsBls12Point,
    pub pr_sig: EdwardsBls12Point,
    pub sk_tag: Fr,
    pub tvk: Fr,
    pub tcm: Fr,
    pub scm: Fr,
    pub is_root: bool,
    pub function_id: Fr,
}

impl From<&RequestInputs> for RequestAuthorization {
    fn from(request: &RequestInputs) -> Self {
        Self {
            signer: request.signer,
            parent: request.parent,
            tpk: request.tpk,
            challenge: request.challenge,
            response: request.response,
            pk_sig: request.pk_sig,
            pr_sig: request.pr_sig,
            sk_tag: request.sk_tag,
            tvk: request.tvk,
            tcm: request.tcm,
            scm: request.scm,
            is_root: request.is_root,
            function_id: request.function_id,
        }
    }
}

/// An owned credits record and its authorization input ID.
pub struct CreditsRecordInput {
    pub owner: EdwardsBls12Point,
    pub microcredits: u64,
    pub nonce: EdwardsBls12Point,
    pub version: CreditsRecordVersion,
    pub id: CreditsRecordInputId,
}

/// A request argument with its matching kind of input ID.
pub enum CreditsRequestInput {
    Public { value: CInputValue, id: Fr },
    Private { value: CInputValue, id: Fr },
    Record(CreditsRecordInput),
}

/// Inputs for a credits request with records and plaintext arguments.
pub struct CreditsRequestInputs {
    pub authorization: RequestAuthorization,
    pub inputs: Vec<CreditsRequestInput>,
}

/// An argument retained in circuit form for the credits function body.
pub enum InjectedCreditsRequestInput {
    Public(InjectedInput),
    Private(InjectedInput),
    Record(CCreditsRecord),
}

enum InjectedCreditsInputId {
    Plaintext(CField),
    Record(CCreditsRecordInputId),
}

/// The request segment's circuit values after injection and
/// verification.
pub struct RequestCircuit<Input = InjectedInput> {
    pub root_tvk: CField,
    pub tpk: CGroup,
    pub signer: CAddress,
    pub caller: CGroup,
    pub is_root: CBool,
    pub tvk: CField,
    pub sk_tag: CField,
    pub tcm: CField,
    pub scm: CField,
    pub function_id: CField,
    pub challenge: CScalar,
    pub response: CScalar,
    pub pk_sig: CGroup,
    pub pr_sig: CGroup,
    pub sk_prf: CScalar,
    pub inputs: Vec<Input>,
}

fn alloc_root_tvk(b: &mut Builder, inp: &RequestAuthorization) -> CField {
    b.new_private(inp.tvk)
}

fn alloc_tpk(b: &mut Builder, inp: &RequestAuthorization) -> Result<CGroup, ExecError> {
    CGroup::new_public(b, &inp.tpk)
}

fn alloc_tcm_scm(b: &mut Builder, inp: &RequestAuthorization) -> (CField, CField) {
    let tcm = b.new_public(inp.tcm);
    let scm = b.new_public(inp.scm);
    (tcm, scm)
}

fn alloc_inputs(b: &mut Builder, inp: &RequestInputs) -> Result<Vec<InjectedInput>, ExecError> {
    let mut out: Vec<InjectedInput> = Vec::with_capacity(inp.inputs.len());
    for input in &inp.inputs {
        out.push(input.inject_private(b)?);
    }
    Ok(out)
}

fn alloc_signer(b: &mut Builder, inp: &RequestAuthorization) -> Result<CAddress, ExecError> {
    CAddress::new_private(b, &inp.signer)
}

fn alloc_input_ids(b: &mut Builder, inp: &RequestInputs) -> Vec<CField> {
    inp.input_ids.iter().map(|v| b.new_public(*v)).collect()
}

fn alloc_signature(
    b: &mut Builder,
    inp: &RequestAuthorization,
) -> Result<(CScalar, CScalar, CGroup, CGroup, CScalar), ExecError> {
    let challenge = CScalar::new_private(b, &inp.challenge);
    let response = CScalar::new_private(b, &inp.response);
    let pk_sig = CGroup::new_private(b, &inp.pk_sig)?;
    let pr_sig = CGroup::new_private(b, &inp.pr_sig)?;
    let preimage = alloc::vec![pk_sig.to_x_coordinate(), pr_sig.to_x_coordinate()];
    let sk_prf = hash_to_scalar_psd4(b, &preimage)?;
    Ok((challenge, response, pk_sig, pr_sig, sk_prf))
}

fn alloc_sk_tag_tvk(b: &mut Builder, inp: &RequestAuthorization) -> (CField, CField) {
    let sk_tag = b.new_private(inp.sk_tag);
    let tvk = b.new_private(inp.tvk);
    (sk_tag, tvk)
}

fn alloc_is_root(b: &mut Builder, inp: &RequestAuthorization) -> Result<CBool, ExecError> {
    b.new_public_bool(inp.is_root)
}

fn alloc_parent(b: &mut Builder, inp: &RequestAuthorization) -> Result<CAddress, ExecError> {
    CAddress::new_public(b, &inp.parent)
}

fn alloc_caller(
    b: &mut Builder,
    is_root: &CBool,
    signer: &CAddress,
    parent: &CAddress,
) -> Result<CGroup, ExecError> {
    CGroup::ternary(b, is_root, signer.group(), parent.group())
}

/// Public-input id checks: for each input in order, hash
/// `(function_id, input field, tcm, index)` at rate 8, compare
/// with the public input-id field, collect the id fields as
/// message elements, and fold the checks with AND starting from
/// constant true. Returns the folded check and the message
/// elements in input order.
fn check_input_ids_stage(
    b: &mut Builder,
    function_id_f: &CField,
    tcm_f: &CField,
    inputs: &[InjectedInput],
    input_id_fields: &[CField],
) -> Result<(CBool, Vec<CField>), ExecError> {
    if inputs.len() != input_id_fields.len() {
        return Err(ExecError::InvalidLength);
    }
    let mut message_fields: Vec<CField> = Vec::with_capacity(input_id_fields.len());
    let mut acc = CBool::constant(true);
    for (i, (id_f, input)) in input_id_fields.iter().zip(inputs.iter()).enumerate() {
        let check = check_public_input_id(b, function_id_f, tcm_f, input, i, id_f)?;
        message_fields.push(id_f.clone());
        acc = b.bool_and(&acc, &check)?;
    }
    Ok((acc, message_fields))
}

fn check_public_input_id(
    b: &mut Builder,
    function_id: &CField,
    tcm: &CField,
    input: &InjectedInput,
    index: usize,
    id: &CField,
) -> Result<CBool, ExecError> {
    let mut preimage = alloc::vec![function_id.clone()];
    preimage.extend(input.to_fields(b)?);
    preimage.push(tcm.clone());
    preimage.push(b.constant(Fr::from_u64(index as u64)));
    let hash = hash_psd8(b, &preimage)?;
    b.is_equal(id, &hash)
}

fn check_private_input_id(
    b: &mut Builder,
    function_id: &CField,
    tvk: &CField,
    input: &InjectedInput,
    index: usize,
    id: &CField,
) -> Result<CBool, ExecError> {
    let input_index = b.constant(Fr::from_u64(index as u64));
    let view_key = hash_psd4(b, &[function_id.clone(), tvk.clone(), input_index])?;
    // The reference counts fields by serializing the literal before deriving the stream.
    // Packing the resulting bits is a free linear combination for each 252-bit chunk.
    let fields = input.to_fields(b)?;
    let randomizers = encryption_randomizers(b, &view_key, fields.len())?;
    if fields.len() != randomizers.len() {
        return Err(ExecError::InvalidLength);
    }
    let ciphertext: Vec<_> = fields
        .into_iter()
        .zip(&randomizers)
        .map(|(plaintext, randomizer)| plaintext.add(randomizer))
        .collect();
    let hash = hash_psd8(b, &ciphertext)?;
    b.is_equal(id, &hash)
}

struct InputCheckContext<'a> {
    function_id: &'a CField,
    tcm: &'a CField,
    tvk: &'a CField,
    signer: &'a CAddress,
    sk_tag: &'a CField,
    challenge: &'a CScalar,
    response: &'a CScalar,
}

fn check_credits_input_ids(
    b: &mut Builder,
    context: &InputCheckContext<'_>,
    inputs: &[InjectedCreditsRequestInput],
    ids: &[InjectedCreditsInputId],
) -> Result<(CBool, Vec<CField>), ExecError> {
    if inputs.len() != ids.len() {
        return Err(ExecError::InvalidLength);
    }
    let mut message = Vec::new();
    let mut valid = CBool::constant(true);
    for (index, (input, id)) in inputs.iter().zip(ids).enumerate() {
        let check = match (input, id) {
            (InjectedCreditsRequestInput::Public(input), InjectedCreditsInputId::Plaintext(id)) => {
                message.push(id.clone());
                check_public_input_id(b, context.function_id, context.tcm, input, index, id)?
            }
            (
                InjectedCreditsRequestInput::Private(input),
                InjectedCreditsInputId::Plaintext(id),
            ) => {
                message.push(id.clone());
                check_private_input_id(b, context.function_id, context.tvk, input, index, id)?
            }
            (InjectedCreditsRequestInput::Record(record), InjectedCreditsInputId::Record(id)) => {
                let (check, fields) = id.check_with_signature(
                    b,
                    record,
                    context.signer,
                    context.sk_tag,
                    context.challenge,
                    context.response,
                )?;
                message.extend(fields);
                check
            }
            _ => return Err(ExecError::Unsupported),
        };
        valid = b.bool_and(&valid, &check)?;
    }
    Ok((valid, message))
}

/// The transition-commitment, signer-commitment, and `tpk`
/// checks: the two rate-2 hashes first, then the recomputed
/// `tpk = challenge * pk_sig + response * G`, the three
/// equalities, and their left-folded AND.
fn tpk_checks_stage(
    b: &mut Builder,
    tpk_group: &CGroup,
    pk_sig: &CGroup,
    challenge: &CScalar,
    response: &CScalar,
    signer: &CAddress,
    root_tvk: &CField,
    tvk_f: &CField,
    tcm_f: &CField,
    scm_f: &CField,
) -> Result<CBool, ExecError> {
    // snarkVM `verify` resolves the root tvk as
    // `root_tvk.unwrap_or(Field::new(Mode::Private, tvk))`; the
    // argument is evaluated eagerly even when the caller supplies
    // `Some(root_tvk)` (as execute-function does), allocating one
    // private holding the tvk value that is then discarded. The
    // supplied root tvk remains the one used for `scm` below.
    let _discarded_root_tvk = b.new_private(tvk_f.value());
    let tcm_inputs = alloc::vec![tvk_f.clone()];
    let tcm_calc = hash_psd2(b, &tcm_inputs)?;
    let scm_inputs = alloc::vec![signer.to_field(), root_tvk.clone()];
    let scm_calc = hash_psd2(b, &scm_inputs)?;
    let mul1 = pk_sig.mul_scalar(b, challenge)?;
    let gmult = g_scalar_multiply(b, response)?;
    let tpk_calc = mul1.add(b, &gmult)?;
    let eq_tpk = tpk_group.is_equal(b, &tpk_calc)?;
    let eq_tcm = b.is_equal(&tcm_calc, tcm_f)?;
    // The snarkVM expression `eq_tpk & eq_tcm & eq_scm` evaluates
    // left-associatively and eagerly: the first AND is allocated
    // before the `scm` equality is computed.
    let partial = b.bool_and(&eq_tpk, &eq_tcm)?;
    let eq_scm = b.is_equal(&scm_calc, scm_f)?;
    b.bool_and(&partial, &eq_scm)
}

/// The signature checks: the candidate challenge is the rate-8
/// hash-to-scalar over `(tpk.x, pk_sig.x, pr_sig.x, signer,
/// tvk, tcm, function_id, is_root field, input-id fields...)`;
/// the candidate address is `pk_sig + pr_sig + sk_prf * G`.
/// Both equalities are ANDed.
#[allow(clippy::too_many_arguments)]
fn signature_checks_stage(
    b: &mut Builder,
    tpk_group: &CGroup,
    pk_sig: &CGroup,
    pr_sig: &CGroup,
    signer: &CAddress,
    challenge: &CScalar,
    sk_prf: &CScalar,
    tvk_f: &CField,
    tcm_f: &CField,
    function_id_f: &CField,
    is_root_field: &CField,
    message_fields: &[CField],
) -> Result<CBool, ExecError> {
    let mut preimage: Vec<CField> = alloc::vec![
        tpk_group.to_x_coordinate(),
        pk_sig.to_x_coordinate(),
        pr_sig.to_x_coordinate(),
        signer.to_field(),
        tvk_f.clone(),
        tcm_f.clone(),
        function_id_f.clone(),
        is_root_field.clone(),
    ];
    preimage.extend(message_fields.iter().cloned());
    let candidate_challenge = hash_to_scalar_psd8(b, &preimage)?;
    let pk_prf = g_scalar_multiply(b, sk_prf)?;
    let sum_sig = pk_sig.add(b, pr_sig)?;
    let cand_group = sum_sig.add(b, &pk_prf)?;
    let candidate_address = CAddress::from_group(cand_group);
    let eq_chal = challenge.is_equal(b, &candidate_challenge)?;
    let eq_addr = signer.is_equal(b, &candidate_address)?;
    b.bool_and(&eq_chal, &eq_addr)
}

/// Build the REQUEST segment (see the module docs for the exact
/// sequence). On success the builder holds the segment's
/// constraints; for the transfer-public fixture that is 11,327
/// constraints, 11,323 privates, and 9 publics excluding the
/// constant-1 slot.
pub fn build_request(b: &mut Builder, inp: &RequestInputs) -> Result<RequestCircuit, ExecError> {
    build_request_using(
        b,
        &RequestAuthorization::from(inp),
        |b| alloc_inputs(b, inp),
        |b| Ok(alloc_input_ids(b, inp)),
        |b, context, inputs, ids| {
            check_input_ids_stage(b, context.function_id, context.tcm, inputs, ids)
        },
    )
}

/// Builds the request segment for credits calls with owned records or plaintext.
/// Duplicate record serial numbers are rejected before allocating circuit values.
pub fn build_credits_request(
    b: &mut Builder,
    request: &CreditsRequestInputs,
) -> Result<RequestCircuit<InjectedCreditsRequestInput>, ExecError> {
    // snarkVM Network::MAX_INPUTS for an Aleo transition.
    if request.inputs.len() > MAX_CREDITS_INPUTS {
        return Err(ExecError::InvalidLength);
    }
    let mut serial_numbers: Vec<Fr> = Vec::new();
    for input in &request.inputs {
        if let CreditsRequestInput::Record(record) = input {
            add_record_serial(&mut serial_numbers, record.id.serial_number)?;
        }
    }
    let auth = &request.authorization;
    for point in [
        &auth.signer,
        &auth.parent,
        &auth.tpk,
        &auth.pk_sig,
        &auth.pr_sig,
    ] {
        validate_point(point)?;
    }
    for input in &request.inputs {
        if let CreditsRequestInput::Public {
            value: CInputValue::Address(point),
            ..
        }
        | CreditsRequestInput::Private {
            value: CInputValue::Address(point),
            ..
        } = input
        {
            validate_point(point)?;
        }
    }
    build_request_using(
        b,
        auth,
        |b| {
            request
                .inputs
                .iter()
                .map(|input| match input {
                    CreditsRequestInput::Public { value, .. } => Ok(
                        InjectedCreditsRequestInput::Public(value.inject_private(b)?),
                    ),
                    CreditsRequestInput::Private { value, .. } => Ok(
                        InjectedCreditsRequestInput::Private(value.inject_private(b)?),
                    ),
                    CreditsRequestInput::Record(record) => Ok(InjectedCreditsRequestInput::Record(
                        CCreditsRecord::new_private(
                            b,
                            &record.owner,
                            record.microcredits,
                            &record.nonce,
                            record.version,
                        )?,
                    )),
                })
                .collect()
        },
        |b| {
            request
                .inputs
                .iter()
                .map(|input| match input {
                    CreditsRequestInput::Public { id, .. }
                    | CreditsRequestInput::Private { id, .. } => {
                        Ok(InjectedCreditsInputId::Plaintext(b.new_public(*id)))
                    }
                    CreditsRequestInput::Record(record) => Ok(InjectedCreditsInputId::Record(
                        CCreditsRecordInputId::new(b, &record.id)?,
                    )),
                })
                .collect()
        },
        check_credits_input_ids,
    )
}

pub(crate) fn add_record_serial(serial_numbers: &mut Vec<Fr>, serial: Fr) -> Result<(), ExecError> {
    if serial_numbers.iter().any(|seen| seen.ct_eq(&serial) == 1) {
        return Err(ExecError::ConstraintUnsatisfied);
    }
    serial_numbers.push(serial);
    Ok(())
}

fn build_request_using<Input, Id>(
    b: &mut Builder,
    inp: &RequestAuthorization,
    allocate_inputs: impl FnOnce(&mut Builder) -> Result<Vec<Input>, ExecError>,
    allocate_ids: impl FnOnce(&mut Builder) -> Result<Vec<Id>, ExecError>,
    check_inputs: impl FnOnce(
        &mut Builder,
        &InputCheckContext<'_>,
        &[Input],
        &[Id],
    ) -> Result<(CBool, Vec<CField>), ExecError>,
) -> Result<RequestCircuit<Input>, ExecError> {
    let root_tvk = alloc_root_tvk(b, inp);
    let tpk_group = alloc_tpk(b, inp)?;
    let (tcm_f, scm_f) = alloc_tcm_scm(b, inp);
    let inputs = allocate_inputs(b)?;
    let signer = alloc_signer(b, inp)?;
    let input_id_fields = allocate_ids(b)?;
    let (challenge, response, pk_sig, pr_sig, sk_prf) = alloc_signature(b, inp)?;
    let (sk_tag_f, tvk_f) = alloc_sk_tag_tvk(b, inp);
    let is_root_bool = alloc_is_root(b, inp)?;
    let parent_addr = alloc_parent(b, inp)?;
    let caller = alloc_caller(b, &is_root_bool, &signer, &parent_addr)?;

    // Verification.
    let function_id_f = b.constant(inp.function_id);
    let one = b.one();
    let zero = b.zero();
    let is_root_field = b.select(&is_root_bool, &one, &zero)?;
    let input_context = InputCheckContext {
        function_id: &function_id_f,
        tcm: &tcm_f,
        tvk: &tvk_f,
        signer: &signer,
        sk_tag: &sk_tag_f,
        challenge: &challenge,
        response: &response,
    };
    let (input_checks, message_fields) =
        check_inputs(b, &input_context, &inputs, &input_id_fields)?;
    let tpk_checks = tpk_checks_stage(
        b, &tpk_group, &pk_sig, &challenge, &response, &signer, &root_tvk, &tvk_f, &tcm_f, &scm_f,
    )?;
    let sig_checks = signature_checks_stage(
        b,
        &tpk_group,
        &pk_sig,
        &pr_sig,
        &signer,
        &challenge,
        &sk_prf,
        &tvk_f,
        &tcm_f,
        &function_id_f,
        &is_root_field,
        &message_fields,
    )?;
    let partial = b.bool_and(&sig_checks, &input_checks)?;
    let result = b.bool_and(&partial, &tpk_checks)?;
    let result_field = result.to_field();
    let one = b.one();
    b.enforce_equal(&result_field, &one)?;

    Ok(RequestCircuit {
        root_tvk,
        tpk: tpk_group,
        signer,
        caller,
        is_root: is_root_bool,
        tvk: tvk_f,
        sk_tag: sk_tag_f,
        tcm: tcm_f,
        scm: scm_f,
        function_id: function_id_f,
        challenge,
        response,
        pk_sig,
        pr_sig,
        sk_prf,
        inputs,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bu_curves::curve::traits::CurvePoint;
    use bu_varuna::keys::aleo::AleoPrivateKey;

    use crate::compute_function_id_value;
    use crate::generator_g_table::GENERATOR_G;

    fn hex_nibbles(s: &str) -> Vec<u8> {
        s.as_bytes()
            .iter()
            .map(|&ch| match ch {
                b'0'..=b'9' => ch - b'0',
                b'a'..=b'f' => ch - b'a' + 10,
                b'A'..=b'F' => ch - b'A' + 10,
                _ => panic!("non-hex character in fixture"),
            })
            .collect()
    }

    fn fr_from_be_hex(s: &str) -> Fr {
        let nibbles = hex_nibbles(s);
        assert!(!nibbles.is_empty() && nibbles.len() <= 64, "hex width");
        let mut out = [0u8; 32];
        let mut idx = nibbles.len();
        let mut pos = 0usize;
        while idx > 0 {
            let lo = nibbles[idx - 1];
            idx -= 1;
            let hi = if idx > 0 {
                idx -= 1;
                nibbles[idx]
            } else {
                0
            };
            out[31 - pos] = (hi << 4) | lo;
            pos += 1;
        }
        Fr::from_bytes_be(&out).expect("fixture value is canonical in Fr")
    }

    fn bytes_from_hex(s: &str) -> Vec<u8> {
        let nibbles = hex_nibbles(s);
        assert!(nibbles.len() % 2 == 0, "even hex width");
        nibbles
            .chunks_exact(2)
            .map(|p| (p[0] << 4) | p[1])
            .collect()
    }

    fn scalar_from_be_hex(s: &str) -> EdwardsBls12Scalar {
        let bytes = bytes_from_hex(s);
        assert_eq!(bytes.len(), 32, "scalar hex width");
        let mut be = [0u8; 32];
        be.copy_from_slice(&bytes);
        EdwardsBls12Scalar::from_bytes_be(&be).expect("fixture scalar is canonical")
    }

    fn point_from_seed(seed_byte: u8) -> EdwardsBls12Point {
        let mut seed_le = [0u8; 32];
        seed_le[0] = seed_byte;
        let private_key = AleoPrivateKey::from_seed_le(&seed_le).expect("seed private key");
        let address = private_key.address().expect("seed address");
        let mut buf = [0u8; 63];
        address.to_bech32m(&mut buf).expect("address encoding");
        let expected: &[u8] = match seed_byte {
            1 => b"aleo1tmr2hjn0dplqxfw2j0z7eh6tn58ftmwh654gk64nx92qp02a8ygq55av4w",
            2 => b"aleo1vn48c3kyejtvhyvj3rxdnnnap80anp8lk9t9tyrzecy428tf7vpsm5zkrz",
            _ => panic!("unexpected seed byte"),
        };
        assert_eq!(&buf, expected, "seed-{seed_byte} address string");
        address.point()
    }

    // Pinned snarkVM 4.12.0 MainnetV0 Request::sign with TestRng::fixed(100),
    // account seeds 1 and 2, balance 1000, send amount 250, and nonce 2 * generator.
    pub(crate) fn private_to_public_fixture() -> CreditsRequestInputs {
        let point =
            |hex| EdwardsBls12Point::from_bytes(&bytes_from_hex(hex)).expect("fixture point");
        let signer = point_from_seed(1);
        CreditsRequestInputs {
            authorization: RequestAuthorization {
                signer,
                is_root: true,
                function_id: compute_function_id_value(
                    0,
                    "credits",
                    "aleo",
                    "transfer_private_to_public",
                ),
                parent: point("f837f27b2255aa7ec934bc0aae7c37e806fa037599c0e148ec79023df6080811"),
                tpk: point("33074fced03cf1a476e6b8e016ce54412c5b4024d0eb7684b550bbf77b8a4802"),
                pk_sig: point("637d359d59154388167779a95b4c5a61ff6e0aceeac6ea1fcc87a9556806200e"),
                pr_sig: point("73eabec3e6bf4f6650e74e5a76fd65ce70c714352719755c034e7766136b7805"),
                challenge: scalar_from_be_hex(
                    "00fbaff23aac863d189dbf3f309c9ae3859490f8502a4ef3371bf86554d2afed",
                ),
                response: scalar_from_be_hex(
                    "001124b3b377bc0cfd21f65a04f705f70a97817b3062e56bf157826cd17b78b4",
                ),
                sk_tag: fr_from_be_hex(
                    "0c81270d23469fdad25e0036beb8e177ee3f93f6aa494b1bd633ba3889274bb8",
                ),
                tvk: fr_from_be_hex(
                    "052dfd47f7390507997965d6a2503b9de7344f1dc852410d4c0c5bc8b0630215",
                ),
                tcm: fr_from_be_hex(
                    "01580424cc4b70af101346d394df2b85fa8e839a800c7115b0151d315f421630",
                ),
                scm: fr_from_be_hex(
                    "029dc8d108547dce796d00b9d1233f19480bc80081d157667e8600721618b544",
                ),
            },
            inputs: alloc::vec![
                CreditsRequestInput::Record(CreditsRecordInput {
                    owner: signer,
                    nonce: point(
                        "f458505e9d41fdb86f289c812b7f39e08f251f7939d1450a0fd8385aa32b5c0c"
                    ),
                    microcredits: 1000,
                    version: CreditsRecordVersion::V1,
                    id: CreditsRecordInputId {
                        commitment: fr_from_be_hex(
                            "117877e6e831f97d9baedd0b6b348d2637bbc9a1d9fef381f3165ec99130803a"
                        ),
                        gamma: point(
                            "001aaa9575c42c707d38294e423a1bc51c364965f537f7b3cf0157fe6a6a8e0d"
                        ),
                        record_view_key: fr_from_be_hex(
                            "0c7684ae3b0817eaabea9478c3097ee4cb261b5df6803b0d0b9cb7ba99240a58"
                        ),
                        serial_number: fr_from_be_hex(
                            "12a984851b1cc1278e32a03c4bbc3a04a101af0fca1ccef02e7a59eb4c8260cf"
                        ),
                        tag: fr_from_be_hex(
                            "037af5d2babf2e20b518912fc3d585a82b250c6402efc1c11830fdc9bc0acece"
                        ),
                    },
                }),
                CreditsRequestInput::Public {
                    value: CInputValue::Address(point_from_seed(2)),
                    id: fr_from_be_hex(
                        "120f70a270c077533f988b4e2a42dad597e2f281e9376954b356d8a000acd9be"
                    ),
                },
                CreditsRequestInput::Public {
                    value: CInputValue::U64(250),
                    id: fr_from_be_hex(
                        "0916abb9512fb0d9a7423ce7b98d73fa4cbd9836f181a80e762bb06ff8a5e2b0"
                    ),
                },
            ],
        }
    }

    pub(crate) fn public_to_private_fixture() -> CreditsRequestInputs {
        // The same accounts and nonce seed give the same transition metadata.
        let mut authorization = private_to_public_fixture().authorization;
        authorization.function_id =
            compute_function_id_value(0, "credits", "aleo", "transfer_public_to_private");
        authorization.challenge =
            scalar_from_be_hex("03b4dec43b96e37da2c6c8cd8434b3d12c9d88d04772ff5f383353a4b07d97d4");
        authorization.response =
            scalar_from_be_hex("0038a57cf17061c8b0faff8a617d061b68230ed2f52675fd2fa9e8937abc75fe");
        CreditsRequestInputs {
            authorization,
            inputs: alloc::vec![
                CreditsRequestInput::Private {
                    value: CInputValue::Address(point_from_seed(2)),
                    id: fr_from_be_hex(
                        "072a9fa75044b5a0ab72c8851c6e9fdeed5684c664cbe09b90da11a10d0cf17e"
                    ),
                },
                CreditsRequestInput::Public {
                    value: CInputValue::U64(250),
                    id: fr_from_be_hex(
                        "043dff168324df421cdba8b442553bb98e3f5c843c804fa1edaff6992c0e4c26"
                    ),
                },
            ],
        }
    }

    #[test]
    fn rejects_duplicate_record_serial_numbers_before_allocation() {
        let mut request = private_to_public_fixture();
        let mut repeated = private_to_public_fixture();
        let first = request.inputs.remove(0);
        let second = repeated.inputs.remove(0);
        request.inputs = alloc::vec![first, second];

        let mut b = Builder::new();
        assert!(matches!(
            build_credits_request(&mut b, &request),
            Err(ExecError::ConstraintUnsatisfied)
        ));
        assert_eq!(
            (
                b.num_constraints(),
                b.num_private(),
                b.num_public_excl_one()
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn private_to_public_request_matches_snarkvm() {
        let request = private_to_public_fixture();
        let mut b = Builder::new();
        let circuit = build_credits_request(&mut b, &request).expect("build credits request");
        let [InjectedCreditsRequestInput::Record(record), InjectedCreditsRequestInput::Public(InjectedInput::Address(_)), InjectedCreditsRequestInput::Public(InjectedInput::U64(amount))] =
            &circuit.inputs[..]
        else {
            panic!("expected a record, address, and amount");
        };
        assert_eq!(record.microcredits().value(), 1000);
        assert_eq!(amount.value(), 250);
        assert_counts(
            &b,
            28_855,
            11,
            28_876,
            "snarkVM transfer_private_to_public request",
        );
        let built = b.finish();
        let CreditsRequestInput::Record(record) = &request.inputs[0] else {
            panic!("expected record input");
        };
        assert_eq!(built.assignment[5].ct_eq(&record.id.serial_number), 1);
        assert_eq!(built.assignment[6].ct_eq(&record.id.tag), 1);
        assert!(built.r1cs.is_satisfied(&built.assignment));
    }

    #[test]
    fn private_to_public_request_rejects_record_tampering() {
        for change_owner in [false, true] {
            let mut request = private_to_public_fixture();
            let CreditsRequestInput::Record(record) = &mut request.inputs[0] else {
                panic!("expected record input");
            };
            if change_owner {
                record.owner = point_from_seed(2);
            } else {
                // The serial is checked directly, while the signature message uses the candidate tag.
                record.id.serial_number = record.id.serial_number.add(&Fr::one());
            }
            let mut b = Builder::new();
            build_credits_request(&mut b, &request).expect("generate assignment");
            let built = b.finish();
            assert!(!built.r1cs.is_satisfied(&built.assignment));
        }
    }

    #[test]
    fn credits_request_rejects_malformed_authorization_before_injection() {
        let mut request = private_to_public_fixture();
        request.authorization.pk_sig =
            EdwardsBls12Point::from_affine_coords(Fr::zero(), Fr::zero());
        let mut b = Builder::new();
        assert!(matches!(
            build_credits_request(&mut b, &request),
            Err(ExecError::ConstraintUnsatisfied)
        ));
        assert_eq!(b.num_private(), 0);
        assert_eq!(b.num_public_excl_one(), 0);
        assert_eq!(b.num_constraints(), 0);
    }

    fn fixture_inputs() -> RequestInputs {
        let signer = point_from_seed(1);
        let recipient = point_from_seed(2);
        let challenge =
            scalar_from_be_hex("03a79107dc060c668b9857eb9f003fb227d3aff832d2093211fe625bca58df01");
        let response =
            scalar_from_be_hex("0357080282321acad38d2dcb00af02c6c316f3d275014c9b5051d4655a97d515");
        let pk_sig = EdwardsBls12Point::from_bytes(&bytes_from_hex(
            "637d359d59154388167779a95b4c5a61ff6e0aceeac6ea1fcc87a9556806200e",
        ))
        .expect("pk_sig point");
        let pr_sig = EdwardsBls12Point::from_bytes(&bytes_from_hex(
            "73eabec3e6bf4f6650e74e5a76fd65ce70c714352719755c034e7766136b7805",
        ))
        .expect("pr_sig point");
        let tpk = pk_sig
            .mul(&challenge)
            .add(&GENERATOR_G[0].point().mul(&response));
        // Fixture anchors against the oracle dump assignment.
        let (signer_x, _signer_y) = signer.affine_xy().expect("signer affine");
        assert_eq!(
            signer_x.ct_eq(&fr_from_be_hex(
                "10395dbd005431b36a8b2ad5d7ed950e9d4bdfecc593ca25037e686fcaabc65e"
            )),
            1,
            "signer x (oracle assignment 102)"
        );
        let (recipient_x, _recipient_y) = recipient.affine_xy().expect("recipient affine");
        assert_eq!(
            recipient_x.ct_eq(&fr_from_be_hex(
                "03f3691d5509ce62905556b1ff84d9df097dced9cc889291cb96ccc4467cea64"
            )),
            1,
            "recipient x (oracle assignment 24)"
        );
        let (tpk_x, tpk_y) = tpk.affine_xy().expect("tpk affine");
        assert_eq!(
            tpk_x.ct_eq(&fr_from_be_hex(
                "07071c444fe7ea632b8711796fcd0d0094550b29ea4d2af2482a857facc71bc6"
            )),
            1,
            "tpk x (oracle public 1)"
        );
        assert_eq!(
            tpk_y.ct_eq(&fr_from_be_hex(
                "0dbb2e711138ce96167bebbd25664f1800beff1f82bc0ebbad9c2c2bf73c90d9"
            )),
            1,
            "tpk y (oracle public 2)"
        );
        let parent = EdwardsBls12Point::from_affine_coords(
            fr_from_be_hex("110808f63d0279ec48e1c0997503fa06e8377cae0abc34c97eaa55227bf237f8"),
            fr_from_be_hex("088a41f8a91d6e538ba5bf328a79e2f2f4c8fae2b594c5b01a91536cc16a284f"),
        );
        RequestInputs {
            signer,
            parent,
            tpk,
            inputs: alloc::vec![CInputValue::Address(recipient), CInputValue::U64(1_000_000),],
            input_ids: alloc::vec![
                fr_from_be_hex("0b5d1311bb0f60431a478a02a4a776d34850be261144e9dc4c03aa2f78fecfaa"),
                fr_from_be_hex("089b435051fa5691debf7d33b1140cbb45c05d7062bbb2bd745850fe2e1e5bcb"),
            ],
            challenge,
            response,
            pk_sig,
            pr_sig,
            sk_tag: fr_from_be_hex(
                "0c81270d23469fdad25e0036beb8e177ee3f93f6aa494b1bd633ba3889274bb8",
            ),
            tvk: fr_from_be_hex("0de72c2a6180d62f686dbd6ad7bd0d2d493e7312c67fc857e9c8b94d4366e45b"),
            tcm: fr_from_be_hex("0d91827aaf6f9f6062a35abd6a4cc02b2124a0a8064757964a9e72ac84bc1976"),
            scm: fr_from_be_hex("0292aad9c3a9b9e62ac3cf049fb02a3a5c8b8d04ca0927abe453a35728a283e6"),
            is_root: true,
            function_id: compute_function_id_value(0, "credits.aleo", "aleo", "transfer_public"),
        }
    }

    fn assert_counts(
        b: &Builder,
        privates: usize,
        publics_excl: usize,
        constraints: usize,
        label: &str,
    ) {
        assert_eq!(b.num_private(), privates, "{label}: private count");
        assert_eq!(
            b.num_public_excl_one(),
            publics_excl,
            "{label}: public count"
        );
        assert_eq!(
            b.num_constraints(),
            constraints,
            "{label}: constraint count"
        );
    }

    fn assert_terms(actual: &[(usize, Fr)], expected: &[(usize, Fr)]) {
        assert_eq!(actual.len(), expected.len(), "term count: {actual:?}");
        for (a, e) in actual.iter().zip(expected.iter()) {
            assert_eq!(a.0, e.0, "term index");
            assert_eq!(a.1.ct_eq(&e.1), 1, "term coefficient");
        }
    }

    /// Stage-boundary subtotal trace. Deltas per stage (privates /
    /// constraints, publics where noted), derived from the
    /// component gadgets (group constructor 14/13 over coordinates,
    /// `U64` 64/64, rate-2 hash 265/270, rate-4 hash-to-scalar
    /// 845/847, field bits decomposition 505/507, rate-8 hashes
    /// 480/485 by variable lanes, scalar bits 501/503,
    /// `mul_scalar` 3753/3755, `g_scalar_multiply` 1751/1753 for a
    /// fresh scalar and 1248/1248 for the cached-bits `sk_prf`,
    /// group add 6/6, group equal 5/5, field equal 2/2, bool AND
    /// 1/1):
    ///
    /// - 1 root tvk: +1/+0
    /// - 2 tpk public group: +12p/+13c, +2 publics
    /// - 3 tcm/scm: +2 publics
    /// - 4 inputs: recipient 14/13 + amount 64/64 = +78/+77
    /// - 5 signer: +14/+13
    /// - 6 input ids: +2 publics
    /// - 7 signature: scalars 2/0 + two groups 28/26 + sk_prf
    ///   845/847 = +875/+873
    /// - 8 sk_tag/tvk: +2/+0
    /// - 9 is_root: +1c, +1 public
    /// - 10 parent public group: +12p/+13c, +2 publics
    /// - 11 caller ternary: +2/+2
    /// - 12a/b constants and free select: +0
    /// - 12c input ids: input 0 packing decomposition 505/507 +
    ///   5-field hash 485/485 + equal 2 (fold free) and input 1
    ///   packing free + 4-field hash 480/480 + equal 2 + AND 1
    ///   = +1475/+1477
    /// - 12d tpk: discarded eager root-tvk private +1/0, hashes
    ///   535/535, mul_scalar 3753/3755, g_scalar_multiply
    ///   1751/1753, add 6/6, eq_tpk 5/5, eq_tcm 2/2, AND 1/1,
    ///   eq_scm 2/2, AND 1/1 = +6057/+6060
    /// - 12e signature: challenge hash-to-scalar 1525/1527,
    ///   pk_prf g_scalar_multiply 1248/1248, adds 12/12, equals
    ///   7/7, AND 1/1 = +2793/+2795
    /// - 12f/g result ANDs + enforce: +2/+3
    ///
    /// Cumulative totals must end at 11323 privates / 11327
    /// constraints, the oracle request-segment counts.
    #[test]
    fn request_stage_subtotals() {
        let inp = fixture_inputs();
        let auth = RequestAuthorization::from(&inp);
        let mut b = Builder::new();

        let root_tvk = alloc_root_tvk(&mut b, &auth);
        assert_counts(&b, 1, 0, 0, "1 root_tvk");
        let tpk_group = alloc_tpk(&mut b, &auth).expect("tpk");
        assert_counts(&b, 13, 2, 13, "2 tpk");
        let (tcm_f, scm_f) = alloc_tcm_scm(&mut b, &auth);
        assert_counts(&b, 13, 4, 13, "3 tcm_scm");
        let inputs = alloc_inputs(&mut b, &inp).expect("inputs");
        assert_counts(&b, 91, 4, 90, "4 inputs");
        let signer = alloc_signer(&mut b, &auth).expect("signer");
        assert_counts(&b, 105, 4, 103, "5 signer");
        let input_id_fields = alloc_input_ids(&mut b, &inp);
        assert_counts(&b, 105, 6, 103, "6 input_ids");
        let (challenge, response, pk_sig, pr_sig, sk_prf) =
            alloc_signature(&mut b, &auth).expect("signature");
        assert_counts(&b, 980, 6, 976, "7 signature");
        let (sk_tag_f, tvk_f) = alloc_sk_tag_tvk(&mut b, &auth);
        assert_counts(&b, 982, 6, 976, "8 sk_tag_tvk");
        let is_root_bool = alloc_is_root(&mut b, &auth).expect("is_root");
        assert_counts(&b, 982, 7, 977, "9 is_root");
        let parent_addr = alloc_parent(&mut b, &auth).expect("parent");
        assert_counts(&b, 994, 9, 990, "10 parent");
        let caller = alloc_caller(&mut b, &is_root_bool, &signer, &parent_addr).expect("caller");
        assert_counts(&b, 996, 9, 992, "11 caller");

        let function_id_f = b.constant(inp.function_id);
        let one = b.one();
        let zero = b.zero();
        let is_root_field = b.select(&is_root_bool, &one, &zero).expect("is_root_field");
        assert_counts(&b, 996, 9, 992, "12ab function_id/is_root_field");

        let (input_checks, message_fields) =
            check_input_ids_stage(&mut b, &function_id_f, &tcm_f, &inputs, &input_id_fields)
                .expect("check_input_ids");
        assert_counts(&b, 2471, 9, 2469, "12c check_input_ids");

        let tpk_checks = tpk_checks_stage(
            &mut b, &tpk_group, &pk_sig, &challenge, &response, &signer, &root_tvk, &tvk_f, &tcm_f,
            &scm_f,
        )
        .expect("tpk_checks");
        assert_counts(&b, 8528, 9, 8529, "12d tpk_checks");

        let sig_checks = signature_checks_stage(
            &mut b,
            &tpk_group,
            &pk_sig,
            &pr_sig,
            &signer,
            &challenge,
            &sk_prf,
            &tvk_f,
            &tcm_f,
            &function_id_f,
            &is_root_field,
            &message_fields,
        )
        .expect("sig_checks");
        assert_counts(&b, 11321, 9, 11324, "12e signature_checks");

        let partial = b
            .bool_and(&sig_checks, &input_checks)
            .expect("result and 1");
        let result = b.bool_and(&partial, &tpk_checks).expect("result and 2");
        let result_field = result.to_field();
        let one = b.one();
        b.enforce_equal(&result_field, &one)
            .expect("enforce result");
        assert_counts(&b, 11323, 9, 11327, "12f/g result");
        let _ = (sk_tag_f, caller);
    }

    #[test]
    fn transfer_public_request_fixture() {
        let inp = fixture_inputs();
        assert_eq!(
            inp.function_id.ct_eq(&fr_from_be_hex(
                "116dfb05692fbd885e04f9d961ed1744c2f2e69fc3b09a87405ea22dc8f3a4f5"
            )),
            1,
            "fixture function id"
        );

        let mut b = Builder::new();
        let circuit = build_request(&mut b, &inp).expect("build request");
        assert_counts(&b, 11323, 9, 11327, "build_request totals");

        // Pre-finish typed-value checks.
        match &circuit.inputs[1] {
            InjectedInput::U64(u) => assert_eq!(u.value(), 1_000_000, "amount value"),
            other => panic!("second input must be U64, got {other:?}"),
        }
        assert!(circuit.is_root.value(), "is_root true");
        assert_eq!(circuit.tvk.value().ct_eq(&inp.tvk), 1, "tvk value");
        assert_eq!(circuit.sk_tag.value().ct_eq(&inp.sk_tag), 1, "sk_tag value");
        assert_eq!(circuit.tcm.value().ct_eq(&inp.tcm), 1, "tcm value");
        assert_eq!(circuit.scm.value().ct_eq(&inp.scm), 1, "scm value");
        assert_eq!(
            circuit.function_id.value().ct_eq(&inp.function_id),
            1,
            "function id value"
        );
        assert_eq!(
            circuit.challenge.value().ct_eq(&inp.challenge),
            1,
            "challenge value"
        );
        assert_eq!(
            circuit.response.value().ct_eq(&inp.response),
            1,
            "response value"
        );
        // is_root (top level) selects the signer as caller.
        let (caller_x, caller_y) = circuit.caller.value().affine_xy().expect("caller affine");
        let (signer_x, signer_y) = inp.signer.affine_xy().expect("signer affine");
        assert_eq!(caller_x.ct_eq(&signer_x), 1, "caller is signer x");
        assert_eq!(caller_y.ct_eq(&signer_y), 1, "caller is signer y");

        // Alignment shim (see the dump example docs): allocate the
        // response segment's future-output public (oracle entry
        // 10) so finished indices match the full-program dump.
        let _future = b.new_public(fr_from_be_hex(
            "01cefbaf26d72c5253d0c6a3ffba35bbfc8b9be667089cfcada6d157b0d33bcc",
        ));
        let built = b.finish();
        assert_eq!(built.r1cs.constraints.len(), 11327, "finished constraints");
        assert_eq!(built.assignment.len(), 11334, "finished assignment");
        assert!(
            built.r1cs.is_satisfied(&built.assignment),
            "circuit satisfied"
        );

        // Finished publics (entries 0..=10) and spot assignments.
        let expected_publics = [
            "0000000000000000000000000000000000000000000000000000000000000001",
            "07071c444fe7ea632b8711796fcd0d0094550b29ea4d2af2482a857facc71bc6",
            "0dbb2e711138ce96167bebbd25664f1800beff1f82bc0ebbad9c2c2bf73c90d9",
            "0d91827aaf6f9f6062a35abd6a4cc02b2124a0a8064757964a9e72ac84bc1976",
            "0292aad9c3a9b9e62ac3cf049fb02a3a5c8b8d04ca0927abe453a35728a283e6",
            "0b5d1311bb0f60431a478a02a4a776d34850be261144e9dc4c03aa2f78fecfaa",
            "089b435051fa5691debf7d33b1140cbb45c05d7062bbb2bd745850fe2e1e5bcb",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "110808f63d0279ec48e1c0997503fa06e8377cae0abc34c97eaa55227bf237f8",
            "088a41f8a91d6e538ba5bf328a79e2f2f4c8fae2b594c5b01a91536cc16a284f",
            "01cefbaf26d72c5253d0c6a3ffba35bbfc8b9be667089cfcada6d157b0d33bcc",
        ];
        for (i, hex) in expected_publics.iter().enumerate() {
            assert_eq!(
                built.assignment[i].ct_eq(&fr_from_be_hex(hex)),
                1,
                "assignment[{i}] public"
            );
        }
        assert_eq!(
            built.assignment[11].ct_eq(&inp.tvk),
            1,
            "assignment[11] root tvk"
        );
        let (recipient_x, _) = match &inp.inputs[0] {
            CInputValue::Address(p) => p.affine_xy().expect("recipient affine"),
            other => panic!("first input must be an address, got {other:?}"),
        };
        assert_eq!(
            built.assignment[24].ct_eq(&recipient_x),
            1,
            "assignment[24] recipient x"
        );
        for i in 0..64 {
            let expected_bit = Fr::from_u64((1_000_000u64 >> i) & 1);
            assert_eq!(
                built.assignment[38 + i].ct_eq(&expected_bit),
                1,
                "amount bit {i} at assignment[{}]",
                38 + i
            );
        }
        assert_eq!(
            built.assignment[102].ct_eq(&signer_x),
            1,
            "assignment[102] signer x"
        );
        assert_eq!(
            built.assignment[116].ct_eq(&scalar_to_fr_for_test(&inp.challenge)),
            1,
            "assignment[116] challenge"
        );
        assert_eq!(
            built.assignment[117].ct_eq(&scalar_to_fr_for_test(&inp.response)),
            1,
            "assignment[117] response"
        );

        // First three constraints, exactly as in the oracle dump.
        let one = Fr::one();
        let neg_one = Fr::zero().sub(&one);
        let d3021 = Fr::from_u64(3021);
        let c0 = &built.r1cs.constraints[0];
        assert_terms(&c0.a.terms, &[(12, one)]);
        assert_terms(&c0.b.terms, &[(12, one)]);
        assert_terms(&c0.c.terms, &[(14, one)]);
        let c1 = &built.r1cs.constraints[1];
        assert_terms(&c1.a.terms, &[(13, one)]);
        assert_terms(&c1.b.terms, &[(13, one)]);
        assert_terms(&c1.c.terms, &[(15, one)]);
        let c2 = &built.r1cs.constraints[2];
        assert_terms(&c2.a.terms, &[(15, one)]);
        assert_terms(&c2.b.terms, &[(0, neg_one), (14, d3021)]);
        assert_terms(&c2.c.terms, &[(0, neg_one), (14, neg_one)]);

        // Last request constraint: result * 1 = 1.
        let last = &built.r1cs.constraints[11326];
        assert_terms(&last.a.terms, &[(11333, one)]);
        assert_terms(&last.b.terms, &[(0, one)]);
        assert_terms(&last.c.terms, &[(0, one)]);
    }

    fn scalar_to_fr_for_test(s: &EdwardsBls12Scalar) -> Fr {
        let mut be = [0u8; 32];
        s.to_bytes_be(&mut be);
        Fr::from_bytes_be(&be).expect("scalar canonical in Fr")
    }
}
