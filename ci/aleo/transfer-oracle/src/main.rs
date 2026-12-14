mod fixtures;

use anyhow::{anyhow, ensure, Result};
use bu_curves::curve::bls12_377::Fr;
use bu_exec::credits_record::CreditsRecordVersion;
use bu_exec::program::{parse_program, Program};
use bu_exec::request::{CreditsRequestInput, CreditsRequestInputs, RequestInputs};
use bu_exec::{
    build_fee_private, build_fee_public, build_join, build_split, build_transfer_private,
    build_transfer_private_to_public, build_transfer_public, build_transfer_public_to_private,
    Builder,
};
use fixtures::{bu_fr, fixture, Transfer, N};
use rand::{rngs::StdRng, SeedableRng};
use snarkvm_algorithms::r1cs::{
    errors::SynthesisError, ConstraintSynthesizer, ConstraintSystem, Index as AlgIndex,
    LinearCombination as AlgLC, Variable as AlgVariable,
};
use snarkvm_synthesizer_process::{Assignments, CallStack, Process};
use snarkvm_synthesizer_program::Program as ReferenceProgram;
use std::{collections::BTreeMap, sync::Arc};

type A = snarkvm_circuit::AleoV0;
const SEGMENTS: [&str; 3] = ["request", "function", "response"];

impl Transfer {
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
    let mut matrices = 0;
    let mut native_requests = 0;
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
        } else {
            matrices += 1;
            native_requests += usize::from(transfer.uses_native_authorization());
        }
    }
    ensure!(failures == 0, "{failures} credits cases failed parity");
    ensure!(matrices == 13, "expected 13 matching credits matrices");
    ensure!(
        native_requests == 11,
        "expected 11 matching native credits requests"
    );
    println!("Matched {matrices} credits matrices and {native_requests} native authorizations");
    Ok(())
}
