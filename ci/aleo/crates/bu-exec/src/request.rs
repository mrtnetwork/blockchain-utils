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
    bits_le.push(CBool::constant(false));
    bits_le.push(CBool::constant(false));
    for i in 0..8 {
        bits_le.push(CBool::constant((variant >> i) & 1 == 1));
    }
    for i in 0..16 {
        bits_le.push(CBool::constant((size_in_bits >> i) & 1 == 1));
    }
    bits_le.extend(literal_bits);
    bits_le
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
    if request.inputs.len() > 16 {
        return Err(ExecError::InvalidLength);
    }
    let mut serial_numbers: Vec<Fr> = Vec::new();
    for input in &request.inputs {
        if let CreditsRequestInput::Record(record) = input {
            let serial_number = record.id.serial_number;
            if serial_numbers
                .iter()
                .any(|seen| seen.ct_eq(&serial_number) == 1)
            {
                return Err(ExecError::ConstraintUnsatisfied);
            }
            serial_numbers.push(serial_number);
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
