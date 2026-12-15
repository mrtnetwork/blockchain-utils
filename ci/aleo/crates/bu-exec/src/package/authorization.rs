use alloc::vec::Vec;

use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
    CurvePoint,
};
use bu_varuna::hash::AleoPoseidon;
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::ExecError;
use crate::compute_function_id_value;
use crate::credits_record::{
    point_coordinates, point_x, sk_tag_from_view_key, validate_point, CreditsPlaintextRecord,
    ENCRYPTION_DOMAIN,
};
use crate::generator_g_table::GENERATOR_G;
use crate::ids::field_bits_le;
use crate::poseidon::{
    domain_fr_from_bytes, network_hash_to_scalar_value, network_hash_value, scalar_to_field,
};
use crate::record_circuit::SERIAL_NUMBER_DOMAIN;
use crate::request::{
    add_record_serial, literal_prefix_bits, CInputValue, CreditsRecordInput, CreditsRequestInput,
    CreditsRequestInputs, RequestAuthorization,
};

use super::program_parent_point;

/// Value-level authorized transition for a call with public plaintext inputs.
pub struct AuthorizedTransition {
    pub signer: EdwardsBls12Point,
    pub sk_tag: Fr,
    pub tpk: EdwardsBls12Point,
    pub tvk: Fr,
    pub tcm: Fr,
    pub scm: Fr,
    pub challenge: EdwardsBls12Scalar,
    pub response: EdwardsBls12Scalar,
    pub pk_sig: EdwardsBls12Point,
    pub pr_sig: EdwardsBls12Point,
    pub input_ids: Vec<Fr>,
}

/// Supported Mainnet credits calls with private arguments or records.
pub enum CreditsCall {
    TransferPrivate {
        record: CreditsPlaintextRecord,
        recipient: EdwardsBls12Point,
        amount: u64,
    },
    TransferPrivateToPublic {
        record: CreditsPlaintextRecord,
        recipient: EdwardsBls12Point,
        amount: u64,
    },
    TransferPublicToPrivate {
        recipient: EdwardsBls12Point,
        amount: u64,
    },
    Join {
        first: CreditsPlaintextRecord,
        second: CreditsPlaintextRecord,
    },
    Split {
        record: CreditsPlaintextRecord,
        amount: u64,
    },
    FeePrivate {
        record: CreditsPlaintextRecord,
        base_fee: u64,
        priority_fee: u64,
        deployment_or_execution_id: Fr,
    },
}

enum CreditsInput<'a> {
    Public(CInputValue),
    Private(CInputValue),
    Record(&'a CreditsPlaintextRecord),
}

impl CreditsCall {
    fn inputs(&self) -> (&'static str, Vec<CreditsInput<'_>>) {
        use CInputValue::{Address, Field, U64};
        use CreditsInput::{Private, Public, Record};

        match self {
            Self::TransferPrivate {
                record,
                recipient,
                amount,
            } => (
                "transfer_private",
                alloc::vec![
                    Record(record),
                    Private(Address(*recipient)),
                    Private(U64(*amount))
                ],
            ),
            Self::TransferPrivateToPublic {
                record,
                recipient,
                amount,
            } => (
                "transfer_private_to_public",
                alloc::vec![
                    Record(record),
                    Public(Address(*recipient)),
                    Public(U64(*amount))
                ],
            ),
            Self::TransferPublicToPrivate { recipient, amount } => (
                "transfer_public_to_private",
                alloc::vec![Private(Address(*recipient)), Public(U64(*amount))],
            ),
            Self::Join { first, second } => ("join", alloc::vec![Record(first), Record(second)]),
            Self::Split { record, amount } => {
                ("split", alloc::vec![Record(record), Private(U64(*amount))])
            }
            Self::FeePrivate {
                record,
                base_fee,
                priority_fee,
                deployment_or_execution_id,
            } => (
                "fee_private",
                alloc::vec![
                    Record(record),
                    Public(U64(*base_fee)),
                    Public(U64(*priority_fee)),
                    Public(Field(*deployment_or_execution_id)),
                ],
            ),
        }
    }
}

struct SigningContext {
    signer: EdwardsBls12Point,
    signer_coordinates: (Fr, Fr),
    view_key: EdwardsBls12Scalar,
    sk_sig: EdwardsBls12Scalar,
    sk_tag: Fr,
    tpk: EdwardsBls12Point,
    tvk: Fr,
    tcm: Fr,
    scm: Fr,
    pk_sig: EdwardsBls12Point,
    pr_sig: EdwardsBls12Point,
    r: EdwardsBls12Scalar,
}

impl SigningContext {
    fn new(private_key: &AleoPrivateKey, r: &EdwardsBls12Scalar) -> Result<Self, ExecError> {
        check_randomizer(r)?;
        let compute = private_key
            .compute_key()
            .map_err(|_| ExecError::InvalidLength)?;
        let view_key = private_key
            .view_key()
            .map_err(|_| ExecError::InvalidLength)?;
        let signer = view_key
            .address()
            .map_err(|_| ExecError::InvalidLength)?
            .point();
        let signer_coordinates = point_coordinates(&signer)?;
        let tpk = GENERATOR_G[0].point().mul(r);
        let tvk = point_x(&signer.mul(r))?;
        let tcm = network_hash_value::<2>(&[tvk])?;
        let scm = network_hash_value::<2>(&[signer_coordinates.0, tvk])?;
        let view_key = view_key.scalar();

        Ok(Self {
            signer,
            signer_coordinates,
            view_key,
            sk_sig: private_key.sk_sig(),
            sk_tag: sk_tag_from_view_key(&view_key)?,
            tpk,
            tvk,
            tcm,
            scm,
            pk_sig: compute.pk_sig(),
            pr_sig: compute.pr_sig(),
            r: *r,
        })
    }

    fn sign(
        &self,
        function_id: &Fr,
        is_root: bool,
        input_message: &[Fr],
    ) -> Result<(EdwardsBls12Scalar, EdwardsBls12Scalar), ExecError> {
        let mut message = alloc::vec![
            point_x(&self.tpk)?,
            point_x(&self.pk_sig)?,
            point_x(&self.pr_sig)?,
            self.signer_coordinates.0,
            self.tvk,
            self.tcm,
            *function_id,
            Fr::from_u64(u64::from(is_root)),
        ];
        message.extend_from_slice(input_message);
        let challenge = network_hash_to_scalar_value::<8>(&message)?;
        let response = self.r.sub(&challenge.mul(&self.sk_sig));
        Ok((challenge, response))
    }
}

fn check_randomizer(r: &EdwardsBls12Scalar) -> Result<(), ExecError> {
    if r.is_zero() {
        return Err(ExecError::InvalidLength);
    }
    Ok(())
}

pub(super) fn r_from_nonce(
    private_key: &AleoPrivateKey,
    nonce: &Fr,
) -> Result<EdwardsBls12Scalar, ExecError> {
    if nonce.is_zero() {
        return Err(ExecError::InvalidLength);
    }
    let r = network_hash_to_scalar_value::<4>(&[
        domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN),
        scalar_to_field(&private_key.sk_sig())?,
        *nonce,
    ])?;
    check_randomizer(&r)?;
    Ok(r)
}

pub(super) fn distinct_request_randomizers(
    private_key: &AleoPrivateKey,
    main_nonce: &Fr,
    fee_nonce: &Fr,
) -> Result<(EdwardsBls12Scalar, EdwardsBls12Scalar), ExecError> {
    if main_nonce.ct_eq(fee_nonce) == 1 {
        return Err(ExecError::InvalidLength);
    }
    let main = r_from_nonce(private_key, main_nonce)?;
    let fee = r_from_nonce(private_key, fee_nonce)?;
    if main.ct_eq(&fee) == 1 {
        return Err(ExecError::InvalidLength);
    }
    Ok((main, fee))
}

fn packed_plaintext(value: &CInputValue) -> Result<Vec<Fr>, ExecError> {
    let (variant, size, literal_bits) = match value {
        CInputValue::Address(point) => {
            validate_point(point)?;
            (0, 253, field_bits_le(&point_x(point)?))
        }
        CInputValue::U64(value) => (12, 64, (0..64).map(|i| (value >> i) & 1 == 1).collect()),
        CInputValue::Field(value) => (2, 253, field_bits_le(value)),
    };
    let mut bits: Vec<_> = literal_prefix_bits(variant, size).collect();
    bits.extend(literal_bits);
    bits.push(true); // Plaintext packing terminus.
    bits.chunks(252)
        .map(|chunk| {
            let mut bytes = [0u8; 32];
            for (i, &bit) in chunk.iter().enumerate() {
                bytes[31 - i / 8] |= u8::from(bit) << (i % 8);
            }
            Fr::from_bytes_be(&bytes).map_err(|_| ExecError::InvalidLength)
        })
        .collect()
}

fn public_input_id(
    function: &Fr,
    value: &CInputValue,
    tcm: &Fr,
    index: u16,
) -> Result<Fr, ExecError> {
    let mut preimage = alloc::vec![*function];
    preimage.extend(packed_plaintext(value)?);
    preimage.extend([*tcm, Fr::from_u64(u64::from(index))]);
    network_hash_value::<8>(&preimage)
}

fn private_input_id(
    function: &Fr,
    value: &CInputValue,
    tvk: &Fr,
    index: u16,
) -> Result<Fr, ExecError> {
    let (_, id) = encrypt_private_input(function, value, tvk, index)?;
    Ok(id)
}

/// Derive the ledger ciphertext fields and their private-input ID from a request witness.
pub(super) fn encrypt_private_input(
    function: &Fr,
    value: &CInputValue,
    tvk: &Fr,
    index: u16,
) -> Result<(Vec<Fr>, Fr), ExecError> {
    let view_key = network_hash_value::<4>(&[*function, *tvk, Fr::from_u64(u64::from(index))])?;
    let mut fields = packed_plaintext(value)?;
    let domain = domain_fr_from_bytes(ENCRYPTION_DOMAIN);
    let randomizers = AleoPoseidon::<8>::network_hash_many(&[domain, view_key], fields.len())
        .map_err(|_| ExecError::Unsupported)?;
    for (field, randomizer) in fields.iter_mut().zip(randomizers) {
        *field = field.add(&randomizer);
    }
    let id = network_hash_value::<8>(&fields)?;
    Ok((fields, id))
}

/// Authorizes a public-input request with an explicit nonzero transition randomizer.
/// Supply a secret, fresh randomizer for each request. Invalid or zero inputs return
/// an error.
pub fn authorize_with_r(
    private_key: &AleoPrivateKey,
    r: &EdwardsBls12Scalar,
    inputs: &[CInputValue],
    function_id: &Fr,
    is_root: bool,
) -> Result<AuthorizedTransition, ExecError> {
    let context = SigningContext::new(private_key, r)?;
    let input_ids: Vec<_> = inputs
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let index = u16::try_from(index).map_err(|_| ExecError::InvalidLength)?;
            public_input_id(function_id, value, &context.tcm, index)
        })
        .collect::<Result<_, _>>()?;
    let (challenge, response) = context.sign(function_id, is_root, &input_ids)?;

    Ok(AuthorizedTransition {
        signer: context.signer,
        sk_tag: context.sk_tag,
        tpk: context.tpk,
        tvk: context.tvk,
        tcm: context.tcm,
        scm: context.scm,
        challenge,
        response,
        pk_sig: context.pk_sig,
        pr_sig: context.pr_sig,
        input_ids,
    })
}

/// Authorizes a public-input request with a fresh, nonzero nonce field.
pub fn authorize(
    private_key: &AleoPrivateKey,
    nonce_field: &Fr,
    inputs: &[CInputValue],
    function_id: &Fr,
) -> Result<AuthorizedTransition, ExecError> {
    let r = r_from_nonce(private_key, nonce_field)?;
    authorize_with_r(private_key, &r, inputs, function_id, true)
}

/// Authorizes a root credits call for Mainnet from a fresh, nonzero nonce field.
///
/// The caller must sample a fresh secret nonce for every request, including calls
/// made via the public-input authorizer. This function checks record ownership and
/// duplicate serial numbers. The result contains private inputs and witness fields.
pub fn authorize_credits(
    private_key: &AleoPrivateKey,
    nonce_field: &Fr,
    call: &CreditsCall,
) -> Result<CreditsRequestInputs, ExecError> {
    let r = r_from_nonce(private_key, nonce_field)?;
    authorize_credits_with_r(private_key, &r, call)
}

pub(super) fn authorize_credits_with_r(
    private_key: &AleoPrivateKey,
    r: &EdwardsBls12Scalar,
    call: &CreditsCall,
) -> Result<CreditsRequestInputs, ExecError> {
    let context = SigningContext::new(private_key, r)?;
    let (function, arguments) = call.inputs();
    authorize_credits_inputs(context, r, function, arguments)
}

pub(super) fn authorize_upgrade(
    private_key: &AleoPrivateKey,
    nonce_field: &Fr,
    record: &CreditsPlaintextRecord,
) -> Result<CreditsRequestInputs, ExecError> {
    let r = r_from_nonce(private_key, nonce_field)?;
    let context = SigningContext::new(private_key, &r)?;
    authorize_credits_inputs(
        context,
        &r,
        crate::credits_record_execution::UPGRADE_FUNCTION,
        alloc::vec![CreditsInput::Record(record)],
    )
}

fn authorize_credits_inputs(
    context: SigningContext,
    r: &EdwardsBls12Scalar,
    function: &str,
    arguments: Vec<CreditsInput<'_>>,
) -> Result<CreditsRequestInputs, ExecError> {
    let function_id = compute_function_id_value(0, "credits", "aleo", function);
    let mut inputs = Vec::with_capacity(arguments.len());
    let mut message = Vec::new();
    let mut serial_numbers = Vec::new();

    for (index, input) in arguments.into_iter().enumerate() {
        let index = u16::try_from(index).map_err(|_| ExecError::InvalidLength)?;
        let input = match input {
            CreditsInput::Public(value) => {
                let id = public_input_id(&function_id, &value, &context.tcm, index)?;
                message.push(id);
                CreditsRequestInput::Public { value, id }
            }
            CreditsInput::Private(value) => {
                let id = private_input_id(&function_id, &value, &context.tvk, index)?;
                message.push(id);
                CreditsRequestInput::Private { value, id }
            }
            CreditsInput::Record(record) => {
                let (id, h) = record.authorize_input(
                    &context.signer_coordinates,
                    &context.view_key,
                    &context.sk_sig,
                    &context.sk_tag,
                )?;
                add_record_serial(&mut serial_numbers, id.serial_number)?;
                message.extend([
                    point_x(&h)?,
                    point_x(&h.mul(r))?,
                    point_x(&id.gamma)?,
                    id.tag,
                ]);
                CreditsRequestInput::Record(CreditsRecordInput {
                    owner: record.owner,
                    microcredits: record.microcredits,
                    nonce: record.nonce,
                    version: record.version,
                    id,
                })
            }
        };
        inputs.push(input);
    }

    let (challenge, response) = context.sign(&function_id, true, &message)?;
    let authorization = RequestAuthorization {
        signer: context.signer,
        parent: program_parent_point("credits.aleo")?,
        tpk: context.tpk,
        challenge,
        response,
        pk_sig: context.pk_sig,
        pr_sig: context.pr_sig,
        sk_tag: context.sk_tag,
        tvk: context.tvk,
        tcm: context.tcm,
        scm: context.scm,
        is_root: true,
        function_id,
    };
    Ok(CreditsRequestInputs {
        authorization,
        inputs,
    })
}
