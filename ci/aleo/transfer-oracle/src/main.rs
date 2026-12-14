use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
};
use bu_exec::credits_record::{CreditsRecordInputId, CreditsRecordVersion};
use bu_exec::program::{parse_program, Program};
use bu_exec::request::RequestInputs;
use bu_exec::request::{
    CInputValue, CreditsRecordInput, CreditsRequestInput, CreditsRequestInputs,
    RequestAuthorization,
};
use bu_exec::{
    build_fee_private, build_fee_public, build_join, build_split, build_transfer_private,
    build_transfer_private_to_public, build_transfer_public, build_transfer_public_to_private,
    compute_function_id_value, Builder,
};
use rand::{rngs::StdRng, SeedableRng};
use snarkvm_algorithms::r1cs::{
    errors::SynthesisError, ConstraintSynthesizer, ConstraintSystem, Index as AlgIndex,
    LinearCombination as AlgLC, Variable as AlgVariable,
};
use snarkvm_console_account::{Address, PrivateKey};
use snarkvm_console_network::{prelude::Double, MainnetV0, Network};
use snarkvm_console_program::{
    Entry, Field, Group, InputID, Literal, Owner, Plaintext, ProgramID, Record, Request, Scalar,
    Value, ValueType, U64, U8,
};
use snarkvm_synthesizer_process::{Assignments, CallStack, Process};
use snarkvm_synthesizer_program::Program as ReferenceProgram;
use snarkvm_utilities::ToBytes;
use std::{collections::BTreeMap, sync::Arc};

type N = MainnetV0;
type A = snarkvm_circuit::AleoV0;
const PROGRAM: &str = "credits.aleo";
const SEGMENTS: [&str; 3] = ["request", "function", "response"];

#[derive(Clone, Copy)]
enum Transfer {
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
    fn name(self) -> &'static str {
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

    fn allocate(
        self,
        builder: &mut Builder,
        program: &Program,
        request: &CreditsRequestInputs,
    ) -> Result<[usize; 3]> {
        let segments = match self {
            Self::PrivateToPublic => build_transfer_private_to_public(builder, request)
                .map(|circuit| circuit.segment_constraints),
            Self::PublicToPrivate => build_transfer_public_to_private(builder, request)
                .map(|circuit| circuit.segment_constraints),
            Self::Private => {
                build_transfer_private(builder, request).map(|circuit| circuit.segment_constraints)
            }
            Self::Join => build_join(builder, request).map(|circuit| circuit.segment_constraints),
            Self::Split => build_split(builder, request).map(|circuit| circuit.segment_constraints),
            Self::FeePrivate => {
                build_fee_private(builder, request).map(|circuit| circuit.segment_constraints)
            }
            Self::Public => build_transfer_public(builder, program, &public_request(request)?)
                .map(|circuit| circuit.segment_constraints),
            Self::FeePublic => build_fee_public(builder, program, &public_request(request)?)
                .map(|circuit| circuit.segment_constraints),
        };
        segments.map_err(|err| anyhow!("BU transfer build failed: {err}"))
    }
}

fn public_request(credits: &CreditsRequestInputs) -> Result<RequestInputs> {
    let (inputs, input_ids) = credits
        .inputs
        .iter()
        .map(|argument| match argument {
            CreditsRequestInput::Public { value, id } => Ok((value.clone(), *id)),
            _ => anyhow::bail!("non-public argument in public operation"),
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    let auth = &credits.authorization;
    Ok(RequestInputs {
        inputs,
        input_ids,
        signer: auth.signer,
        parent: auth.parent,
        tpk: auth.tpk,
        challenge: auth.challenge,
        response: auth.response,
        pk_sig: auth.pk_sig,
        pr_sig: auth.pr_sig,
        sk_tag: auth.sk_tag,
        tvk: auth.tvk,
        tcm: auth.tcm,
        scm: auth.scm,
        is_root: auth.is_root,
        function_id: auth.function_id,
    })
}

fn bu_fr(field: &impl ToBytes) -> Result<Fr> {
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

// Algorithm R1CS numbering uses Public(0) as the constant one.
struct CaptureCS<F> {
    num_public_total: usize, // incl One; Private(i) -> this + i
    next_public: usize,      // starts at 1
    next_private: usize,
    constraints: Vec<[Vec<(usize, F)>; 3]>,
}
impl<F: snarkvm_fields::Field> CaptureCS<F> {
    fn map_var(&self, v: AlgVariable) -> usize {
        match v.get_unchecked() {
            AlgIndex::Public(i) => i,
            AlgIndex::Private(i) => self.num_public_total + i,
        }
    }
    fn conv(&self, lc: AlgLC<F>) -> Vec<(usize, F)> {
        lc.0.iter()
            .map(|(var, c)| (self.map_var(*var), *c))
            .collect()
    }
}
impl<F: snarkvm_fields::Field> ConstraintSystem<F> for CaptureCS<F> {
    type Root = Self;
    fn alloc<FN, AN, AR>(&mut self, _a: AN, _f: FN) -> Result<AlgVariable, SynthesisError>
    where
        FN: FnOnce() -> Result<F, SynthesisError>,
        AN: FnOnce() -> AR,
        AR: AsRef<str>,
    {
        let i = self.next_private;
        self.next_private += 1;
        Ok(AlgVariable::new_unchecked(AlgIndex::Private(i)))
    }
    fn alloc_input<FN, AN, AR>(&mut self, _a: AN, _f: FN) -> Result<AlgVariable, SynthesisError>
    where
        FN: FnOnce() -> Result<F, SynthesisError>,
        AN: FnOnce() -> AR,
        AR: AsRef<str>,
    {
        let i = self.next_public;
        self.next_public += 1;
        Ok(AlgVariable::new_unchecked(AlgIndex::Public(i)))
    }
    fn enforce<AN, AR, LA, LB, LC>(&mut self, _a: AN, la: LA, lb: LB, lc: LC)
    where
        AN: FnOnce() -> AR,
        AR: AsRef<str>,
        LA: FnOnce(AlgLC<F>) -> AlgLC<F>,
        LB: FnOnce(AlgLC<F>) -> AlgLC<F>,
        LC: FnOnce(AlgLC<F>) -> AlgLC<F>,
    {
        let a = self.conv(la(AlgLC::zero()));
        let b = self.conv(lb(AlgLC::zero()));
        let c = self.conv(lc(AlgLC::zero()));
        self.constraints.push([a, b, c]);
    }
    fn push_namespace<NR, NN>(&mut self, _n: NN)
    where
        NR: AsRef<str>,
        NN: FnOnce() -> NR,
    {
    }
    fn pop_namespace(&mut self) {}
    fn get_root(&mut self) -> &mut Self {
        self
    }
    fn num_constraints(&self) -> usize {
        self.constraints.len()
    }
    fn num_public_variables(&self) -> usize {
        self.next_public
    }
    fn num_private_variables(&self) -> usize {
        self.next_private
    }
    fn is_in_setup_mode(&self) -> bool {
        false
    }
}

fn fixture(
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
    let account = PrivateKey::<N>::try_from(Field::from_u64(1))?;
    let owner = Address::try_from(&account)?;
    let recipient = Address::try_from(&PrivateKey::<N>::try_from(Field::from_u64(2))?)?;
    let mut inputs = Vec::with_capacity(input_types.len());
    let mut nonce = Group::<N>::generator();
    let mut next_amount = 250;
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
                Value::Record(record)
            }
            "address.public" | "address.private" => {
                Value::Plaintext(Plaintext::from(Literal::Address(recipient)))
            }
            "u64.public" | "u64.private" => {
                let amount = next_amount;
                next_amount = 37;
                Value::Plaintext(Plaintext::from(Literal::U64(U64::new(amount))))
            }
            "field.public" => {
                Value::Plaintext(Plaintext::from(Literal::Field(Field::from_u64(17))))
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
        &mut StdRng::seed_from_u64(100),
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
    Ok((account, request, credits))
}

fn normalized(terms: impl IntoIterator<Item = (usize, Fr)>) -> BTreeMap<usize, [u8; 32]> {
    let mut sums = BTreeMap::<usize, Fr>::new();
    for (index, coefficient) in terms {
        let sum = sums.entry(index).or_insert_with(Fr::zero);
        *sum = sum.add(&coefficient);
    }
    sums.retain(|_, value| value.ct_eq(&Fr::zero()) == 0);
    sums.into_iter()
        .map(|(index, coefficient)| {
            let mut bytes = [0u8; 32];
            coefficient.to_bytes_be(&mut bytes);
            (index, bytes)
        })
        .collect()
}

fn compare(
    process: &Process<N>,
    program: &Program,
    transfer: Transfer,
    version: Option<CreditsRecordVersion>,
) -> Result<()> {
    let (account, request, credits) = fixture(transfer, version)?;
    let label = match version {
        Some(version) => format!("{} V{}", transfer.name(), version as u8),
        None => transfer.name().to_owned(),
    };
    println!("Comparing {label}");
    let stack = process.get_stack(request.program_id())?;
    let assignments: Assignments<N> = Arc::new(parking_lot::RwLock::new(Vec::new()));
    let call_stack = CallStack::PackageRun(vec![request], account, assignments.clone());
    let response = stack
        .execute_function::<A, _>(call_stack, None, None, &mut StdRng::seed_from_u64(53))
        .map_err(|_| anyhow!("reference PackageRun failed"))?;
    ensure!(response.is_some(), "reference response missing");
    let assignments = assignments.read();
    let [(reference, metrics)] = assignments.as_slice() else {
        anyhow::bail!("expected exactly one reference assignment");
    };
    let segments = [
        metrics.num_request_constraints as usize,
        metrics.num_function_constraints as usize,
        metrics.num_response_constraints as usize,
    ];
    let num_public_total = reference.public_inputs().len();
    let mut capture = CaptureCS {
        num_public_total,
        next_public: 1,
        next_private: 0,
        constraints: Vec::new(),
    };
    reference.generate_constraints(&mut capture)?;
    ensure!(
        capture.next_public == num_public_total
            && capture.next_private == reference.private_inputs().len(),
        "reference variable counts differ from capture"
    );
    ensure!(
        capture.constraints.len() == segments.iter().sum::<usize>(),
        "reference segments do not cover R1CS"
    );

    let mut b = Builder::new();
    let actual_segments = transfer.allocate(&mut b, program, &credits)?;
    let built = b.finish();
    ensure!(
        actual_segments == segments,
        "segment row counts differ: reference {segments:?}, BU {actual_segments:?}"
    );
    ensure!(
        capture.constraints.len() == built.r1cs.constraints.len(),
        "row count differs"
    );
    ensure!(
        num_public_total == built.r1cs.num_public + 1,
        "public count differs"
    );
    ensure!(
        built.assignment.len() == num_public_total + reference.private_inputs().len(),
        "assignment length differs"
    );

    let mut mismatched = false;
    let mut offset = 0;
    for (segment, count) in SEGMENTS.into_iter().zip(segments) {
        let end = offset + count;
        let mut row_matches = true;
        'rows: for index in offset..end {
            let row = &built.r1cs.constraints[index];
            for (side, (expected, actual)) in capture.constraints[index]
                .iter()
                .zip([&row.a, &row.b, &row.c])
                .enumerate()
            {
                let expected = expected
                    .iter()
                    .map(|(index, coefficient)| Ok((*index, bu_fr(coefficient)?)))
                    .collect::<Result<Vec<_>>>()?;
                let actual = normalized(actual.terms.iter().copied());
                let expected = normalized(expected);
                if expected != actual {
                    eprintln!("{label}: {segment} row {} (overall {index}), matrix {} differs ({} reference terms, {} BU terms)",
                        index - offset, ["A", "B", "C"][side], expected.len(), actual.len());
                    row_matches = false;
                    mismatched = true;
                    break 'rows;
                }
            }
        }
        if row_matches {
            println!("{label} {segment}: {count} identical rows");
        }
        offset = end;
    }

    for (kind, expected, offset) in [
        ("public", reference.public_inputs(), 0),
        ("private", reference.private_inputs(), num_public_total),
    ] {
        for (index, value) in expected.iter().enumerate() {
            let flat_index = index + offset;
            let expected = bu_fr(&value.index_value().1)?;
            if expected.ct_eq(&built.assignment[flat_index]) != 1 {
                eprintln!("{label}: {kind} assignment slot {index} (overall {flat_index}) differs");
                mismatched = true;
                break;
            }
        }
    }
    ensure!(!mismatched, "matrix or assignment parity failed");
    ensure!(
        built.r1cs.is_satisfied(&built.assignment),
        "identical circuit and assignment are unsatisfied"
    );
    println!(
        "{label}: {} assignment slots and {} public inputs matched",
        built.assignment.len(),
        built.r1cs.num_public
    );
    Ok(())
}

fn main() -> Result<()> {
    let process = Process::<N>::load().map_err(|_| anyhow!("load the Mainnet process"))?;
    let source = ReferenceProgram::<N>::credits()?.to_string();
    let program = parse_program(&source).map_err(|err| anyhow!("parse credits program: {err}"))?;
    let mut failures = 0;
    for (transfer, version) in [
        (Transfer::PrivateToPublic, Some(CreditsRecordVersion::V0)),
        (Transfer::PrivateToPublic, Some(CreditsRecordVersion::V1)),
        (Transfer::PublicToPrivate, None),
        (Transfer::Private, Some(CreditsRecordVersion::V0)),
        (Transfer::Private, Some(CreditsRecordVersion::V1)),
        (Transfer::Join, Some(CreditsRecordVersion::V0)),
        (Transfer::Join, Some(CreditsRecordVersion::V1)),
        (Transfer::Split, Some(CreditsRecordVersion::V0)),
        (Transfer::Split, Some(CreditsRecordVersion::V1)),
        (Transfer::FeePrivate, Some(CreditsRecordVersion::V0)),
        (Transfer::FeePrivate, Some(CreditsRecordVersion::V1)),
        (Transfer::Public, None),
        (Transfer::FeePublic, None),
    ] {
        if let Err(error) = compare(&process, &program, transfer, version) {
            failures += 1;
            eprintln!(
                "{} with record version {version:?}: {error:#}",
                transfer.name()
            );
        }
    }
    ensure!(failures == 0, "{failures} credits cases failed parity");
    Ok(())
}
