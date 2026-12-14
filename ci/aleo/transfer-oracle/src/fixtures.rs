use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
};
use bu_exec::credits_record::{CreditsRecordInputId, CreditsRecordVersion};
use bu_exec::request::{
    CInputValue, CreditsRecordInput, CreditsRequestInput, CreditsRequestInputs,
    RequestAuthorization,
};
use bu_exec::{authorize_credits, compute_function_id_value, CreditsCall, CreditsPlaintextRecord};
use bu_varuna::keys::aleo::AleoPrivateKey;
use rand::{rngs::StdRng, SeedableRng};
use snarkvm_console_account::{Address, PrivateKey};
use snarkvm_console_network::{prelude::Double, MainnetV0, Network};
use snarkvm_console_program::{
    Entry, Field, Group, InputID, Literal, Owner, Plaintext, ProgramID, Record, Request, Scalar,
    Value, ValueType, U64, U8,
};
use snarkvm_utilities::{ToBytes, Uniform};

pub type N = MainnetV0;
const PROGRAM: &str = "credits.aleo";
const SYNTHETIC_SIGNER_SEED: u64 = 1;
const SYNTHETIC_NONCE_SEED: u64 = 100;
const AMOUNT: u64 = 250;
const PRIORITY_FEE: u64 = 37;
const TARGET_ID: u64 = 17;

#[path = "native_authorization.rs"]
mod native_authorization;

use native_authorization::{assert_authorization_matches, credits_call};
#[derive(Clone, Copy)]
pub enum Transfer {
    PrivateToPublic,
    PublicToPrivate,
    Private,
    Join,
    Split,
    FeePrivate,
    Public,
    FeePublic,
}

impl Transfer {
    pub fn uses_native_authorization(self) -> bool {
        !matches!(self, Self::Public | Self::FeePublic)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::PrivateToPublic => "transfer_private_to_public",
            Self::PublicToPrivate => "transfer_public_to_private",
            Self::Private => "transfer_private",
            Self::Join => "join",
            Self::Split => "split",
            Self::FeePrivate => "fee_private",
            Self::Public => "transfer_public",
            Self::FeePublic => "fee_public",
        }
    }

    fn input_types(self) -> &'static [&'static str] {
        match self {
            Self::PrivateToPublic => &["credits.record", "address.public", "u64.public"],
            Self::PublicToPrivate => &["address.private", "u64.public"],
            Self::Private => &["credits.record", "address.private", "u64.private"],
            Self::Join => &["credits.record", "credits.record"],
            Self::Split => &["credits.record", "u64.private"],
            Self::FeePrivate => &["credits.record", "u64.public", "u64.public", "field.public"],
            Self::Public => &["address.public", "u64.public"],
            Self::FeePublic => &["u64.public", "u64.public", "field.public"],
        }
    }
}
pub fn bu_fr(field: &impl ToBytes) -> Result<Fr> {
    let bytes = field.to_bytes_le()?;
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow!("field width mismatch"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow!("noncanonical field"))
}

fn bu_scalar(scalar: Scalar<N>) -> Result<EdwardsBls12Scalar> {
    let mut bytes = scalar.to_bytes_le()?;
    bytes.reverse();
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow!("scalar width mismatch"))?;
    EdwardsBls12Scalar::from_bytes_be(&bytes).map_err(|_| anyhow!("noncanonical scalar"))
}

fn bu_point(group: Group<N>) -> Result<EdwardsBls12Point> {
    Ok(EdwardsBls12Point::from_affine_coords(
        bu_fr(&group.to_x_coordinate())?,
        bu_fr(&group.to_y_coordinate())?,
    ))
}

pub fn fixture(
    transfer: Transfer,
    record_version: Option<CreditsRecordVersion>,
) -> Result<(PrivateKey<N>, Request<N>, CreditsRequestInputs)> {
    let program_id: ProgramID<N> = PROGRAM.parse()?;
    let function = transfer.name().parse()?;
    let input_types = transfer
        .input_types()
        .iter()
        .map(|name| name.parse::<ValueType<N>>())
        .collect::<Result<Vec<_>>>()?;
    let account = PrivateKey::<N>::try_from(Field::from_u64(SYNTHETIC_SIGNER_SEED))?;
    let owner = Address::try_from(&account)?;
    let recipient = Address::try_from(&PrivateKey::<N>::try_from(Field::from_u64(2))?)?;
    let mut inputs = Vec::with_capacity(input_types.len());
    let mut records = Vec::new();
    let mut nonce = Group::<N>::generator();
    let mut next_amount = AMOUNT;
    for name in transfer.input_types() {
        let input = match *name {
            "credits.record" => {
                let version = record_version.context("record version missing")?;
                nonce = nonce.double();
                let balance = if matches!(transfer, Transfer::Split) {
                    20_000
                } else {
                    1000
                };
                let entry = Entry::Private(Plaintext::from(Literal::U64(U64::new(balance))));
                let record = Record::<N, Plaintext<N>>::from_plaintext(
                    Owner::Private(Plaintext::from(Literal::Address(owner))),
                    [("microcredits".parse()?, entry)].into_iter().collect(),
                    nonce,
                    U8::new(version as u8),
                )?;
                records.push(CreditsPlaintextRecord {
                    owner: bu_point(*owner.to_group())?,
                    microcredits: balance,
                    nonce: bu_point(nonce)?,
                    version,
                });
                Value::Record(record)
            }
            "address.public" | "address.private" => {
                Value::Plaintext(Plaintext::from(Literal::Address(recipient)))
            }
            "u64.public" | "u64.private" => {
                let amount = next_amount;
                next_amount = PRIORITY_FEE;
                Value::Plaintext(Plaintext::from(Literal::U64(U64::new(amount))))
            }
            "field.public" => {
                Value::Plaintext(Plaintext::from(Literal::Field(Field::from_u64(TARGET_ID))))
            }
            _ => anyhow::bail!("unsupported fixture argument"),
        };
        inputs.push(input);
    }
    let request = Request::<N>::sign(
        &account,
        program_id,
        function,
        inputs.into_iter(),
        &input_types,
        None,
        true,
        None,
        false,
        &mut StdRng::seed_from_u64(SYNTHETIC_NONCE_SEED),
    )
    .map_err(|_| anyhow!("synthetic request authorization failed"))?;
    ensure!(
        request.verify(&input_types, true, None),
        "synthetic request verification failed"
    );

    let credits_inputs = request
        .inputs()
        .iter()
        .zip(request.input_ids())
        .map(|(input, id)| match (input, id) {
            (Value::Record(record), InputID::Record(commitment, gamma, view_key, serial, tag)) => {
                let Some(Entry::Private(Plaintext::Literal(Literal::U64(balance), ..))) =
                    record.data().values().next()
                else {
                    anyhow::bail!("fixture credits balance missing");
                };
                Ok(CreditsRequestInput::Record(CreditsRecordInput {
                    owner: bu_point(*owner.to_group())?,
                    nonce: bu_point(*record.nonce())?,
                    version: record_version.context("record version missing")?,
                    microcredits: **balance,
                    id: CreditsRecordInputId {
                        commitment: bu_fr(commitment)?,
                        gamma: bu_point(*gamma)?,
                        record_view_key: bu_fr(view_key)?,
                        serial_number: bu_fr(serial)?,
                        tag: bu_fr(tag)?,
                    },
                }))
            }
            (Value::Plaintext(Plaintext::Literal(literal, ..)), id) => {
                let value = match literal {
                    Literal::Address(address) => {
                        CInputValue::Address(bu_point(*address.to_group())?)
                    }
                    Literal::U64(amount) => CInputValue::U64(**amount),
                    Literal::Field(field) => CInputValue::Field(bu_fr(field)?),
                    _ => anyhow::bail!("unexpected plaintext type"),
                };
                match id {
                    InputID::Public(id) => Ok(CreditsRequestInput::Public {
                        value,
                        id: bu_fr(id)?,
                    }),
                    InputID::Private(id) => Ok(CreditsRequestInput::Private {
                        value,
                        id: bu_fr(id)?,
                    }),
                    _ => anyhow::bail!("unexpected plaintext input ID type"),
                }
            }
            _ => anyhow::bail!("unexpected request input type"),
        })
        .collect::<Result<Vec<_>>>()?;
    let signature = request.signature();
    let credits = CreditsRequestInputs {
        authorization: RequestAuthorization {
            signer: bu_point(*owner.to_group())?,
            parent: bu_point(*program_id.to_address()?.to_group())?,
            tpk: bu_point(request.to_tpk())?,
            challenge: bu_scalar(signature.challenge())?,
            response: bu_scalar(signature.response())?,
            pk_sig: bu_point(signature.compute_key().pk_sig())?,
            pr_sig: bu_point(signature.compute_key().pr_sig())?,
            sk_tag: bu_fr(request.sk_tag())?,
            tvk: bu_fr(request.tvk())?,
            tcm: bu_fr(request.tcm())?,
            scm: bu_fr(request.scm())?,
            is_root: true,
            function_id: compute_function_id_value(N::ID, PROGRAM, "aleo", transfer.name()),
        },
        inputs: credits_inputs,
    };
    let credits = if transfer.uses_native_authorization() {
        let call = credits_call(transfer, &records, bu_point(*recipient.to_group())?)?;
        // Request::sign draws this field first. A second RNG at the same synthetic
        // seed supplies that draw without advancing the reference signer's RNG.
        let nonce = Field::<N>::rand(&mut StdRng::seed_from_u64(SYNTHETIC_NONCE_SEED));
        let native_key = AleoPrivateKey::from_seed(Fr::from_u64(SYNTHETIC_SIGNER_SEED))
            .map_err(|_| anyhow!("invalid synthetic native signer"))?;
        let native = authorize_credits(&native_key, &bu_fr(&nonce)?, &call)
            .map_err(|error| anyhow!("native credits authorization failed: {error}"))?;
        assert_authorization_matches(&native, &credits)?;
        native
    } else {
        credits
    };
    Ok((account, request, credits))
}
