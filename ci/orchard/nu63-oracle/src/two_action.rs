#[cfg(all(feature = "authorized-bundle", not(feature = "native-prove")))]
pub(super) mod authorized_bundle;
#[cfg(all(feature = "authorized-bundle", not(feature = "native-prove")))]
mod product_redpallas;

#[cfg(feature = "native-prove")]
use super::native_prove;
use super::{coordinates, note, REFERENCE_VERSION, WIRE_VERSION};

use anyhow::{anyhow, ensure, Context, Result};
use bu_halo2::orchard_halo2::{bridge, field::PallasFp, orchard::circuit::OrchardProtocolVersion};
#[cfg(feature = "native-prove")]
use bu_halo2::orchard_halo2::{
    error::OrchardError, orchard::verifier::OrchardBatchVerifyProofInputs,
};
use group::ff::PrimeField;
#[cfg(feature = "native-prove")]
use halo2_proofs::plonk::Error as ReferenceProofError;
use incrementalmerkletree::{frontier::Frontier, Hashable};
use orchard::{
    builder::SpendInfo,
    bundle::Flags,
    circuit::{Circuit, Instance, ProvingKey, VerifyingKey},
    keys::{FullViewingKey, SpendValidatingKey},
    note::{ExtractedNoteCommitment, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::{ValueCommitTrapdoor, ValueCommitment},
    Address, Anchor, Note, Proof,
};
#[cfg(feature = "native-prove")]
use orchard::{
    bundle::BundleVersion,
    keys::{Scope, SpendingKey},
};
use pasta_curves::pallas;
use rand::{rngs::Xoshiro256PlusPlus, SeedableRng};

const ACTIONS: usize = 2;
const EXPECTED_PROOF_BYTES: usize = 7_264;
const RESTRICTED: bool = true;
type Limbs = [[u8; 32]; 10];

struct ActionInput {
    values: [u64; 2],
    rho: u64,
    note_seeds: [u8; 2],
    alpha: u64,
    value_blind: u64,
}

const INPUTS: [ActionInput; ACTIONS] = [
    ActionInput {
        values: [91, 43],
        rho: 29,
        note_seeds: [0x59, 0x86],
        alpha: 67,
        value_blind: 73,
    },
    ActionInput {
        values: [84, 26],
        rho: 31,
        note_seeds: [0x5a, 0x87],
        alpha: 71,
        value_blind: 79,
    },
];

struct ActionFixture {
    spent: Note,
    output: Note,
    alpha: pallas::Scalar,
    rcv: ValueCommitTrapdoor,
}

fn action(fvk: &FullViewingKey, recipient: Address, input: ActionInput) -> Result<ActionFixture> {
    let rho = Option::from(Rho::from_bytes(&pallas::Base::from(input.rho).to_repr()))
        .context("invalid synthetic spend rho")?;
    let spent = note(recipient, input.values[0], rho, [input.note_seeds[0]; 32])?;
    let nf = spent.nullifier(fvk);
    let output_rho =
        Option::from(Rho::from_bytes(&nf.to_bytes())).context("invalid synthetic output rho")?;
    let output = note(
        recipient,
        input.values[1],
        output_rho,
        [input.note_seeds[1]; 32],
    )?;
    let alpha = pallas::Scalar::from(input.alpha);
    let rcv = Option::from(ValueCommitTrapdoor::from_bytes(
        pallas::Scalar::from(input.value_blind).to_repr(),
    ))
    .context("invalid synthetic value trapdoor")?;
    Ok(ActionFixture {
        spent,
        output,
        alpha,
        rcv,
    })
}

fn membership(actions: &[ActionFixture; ACTIONS]) -> Result<(Anchor, [MerklePath; ACTIONS])> {
    let cmx = actions
        .each_ref()
        .map(|action| ExtractedNoteCommitment::from(action.spent.commitment()));
    ensure!(
        cmx[0].to_bytes() != cmx[1].to_bytes(),
        "duplicate spent note commitment"
    );
    let leaves = cmx.map(|cmx| MerkleHashOrchard::from_cmx(&cmx));
    let mut frontier = Frontier::<MerkleHashOrchard, 32>::empty();
    for leaf in leaves {
        ensure!(frontier.append(leaf), "fixture frontier is full");
    }
    let anchor = Anchor::from(frontier.root());
    let paths = [0, 1].map(|position| {
        let siblings = core::array::from_fn(|level| match level {
            0 => leaves[1 - position],
            _ => MerkleHashOrchard::empty_root((level as u8).into()),
        });
        MerklePath::from_parts(position as u32, siblings)
    });
    for (position, path) in paths.iter().enumerate() {
        ensure!(
            path.position() as usize == position && path.root(cmx[position]) == anchor,
            "fixture path does not reach the shared anchor"
        );
    }
    Ok((anchor, paths))
}

fn statement(
    fixture: &ActionFixture,
    fvk: &FullViewingKey,
    anchor: Anchor,
    flags: Flags,
    change_cmx: bool,
) -> Result<(Instance, Limbs)> {
    let cv = ValueCommitment::derive(
        fixture.spent.value() - fixture.output.value(),
        fixture.rcv.clone(),
    );
    let nf = fixture.spent.nullifier(fvk);
    let rk = SpendValidatingKey::from(fvk.clone()).randomize(&fixture.alpha);
    let cmx = ExtractedNoteCommitment::from(fixture.output.commitment());
    let cmx = if change_cmx {
        let x = Option::<pallas::Base>::from(pallas::Base::from_repr(cmx.to_bytes()))
            .context("invalid output commitment field")?;
        Option::from(ExtractedNoteCommitment::from_bytes(
            &(x + pallas::Base::from(1u64)).to_repr(),
        ))
        .context("invalid changed output commitment")?
    } else {
        cmx
    };
    let (cv_x, cv_y) = coordinates(&cv.to_bytes(), "value commitment")?;
    let (rk_x, rk_y) = coordinates(&rk.clone().into(), "randomized key")?;
    let one = pallas::Base::from(1u64).to_repr();
    let limbs = [
        anchor.to_bytes(),
        cv_x,
        cv_y,
        nf.to_bytes(),
        rk_x,
        rk_y,
        cmx.to_bytes(),
        one,
        one,
        one,
    ];
    let instance = Instance::from_parts(anchor, cv, nf, rk, cmx, flags)
        .context("invalid typed batch instance")?;
    Ok((instance, limbs))
}

fn product_columns(
    limbs: &[Limbs; ACTIONS],
    version: OrchardProtocolVersion,
) -> Result<Vec<Vec<PallasFp>>> {
    let wire = limbs.as_flattened().as_flattened();
    ensure!(wire.len() == 640, "wrong batch statement width");
    let columns = bridge::parse_instances(wire, version, RESTRICTED)
        .map_err(|error| anyhow!("product batch statement parser: {error:?}"))?;
    ensure!(columns.len() == ACTIONS, "wrong parsed action count");
    for (column, expected) in columns.iter().zip(limbs) {
        ensure!(
            column
                .iter()
                .map(PallasFp::to_le_bytes)
                .eq(expected.iter().copied()),
            "parsed action column does not match its ordered public limbs"
        );
    }
    Ok(columns)
}

fn circuits(
    fixtures: &[ActionFixture; ACTIONS],
    fvk: &FullViewingKey,
    paths: &[MerklePath; ACTIONS],
) -> Result<[Circuit; ACTIONS]> {
    let circuit = |i: usize| {
        let action = &fixtures[i];
        let spend = SpendInfo::new(fvk.clone(), action.spent, paths[i].clone())
            .context("invalid typed batch spend")?;
        Circuit::from_action_context(
            spend,
            action.output,
            action.alpha,
            action.rcv.clone(),
            REFERENCE_VERSION,
        )
        .context("invalid typed batch action")
    };
    Ok([circuit(0)?, circuit(1)?])
}

fn reference_proof(
    circuits: &[Circuit; ACTIONS],
    instances: &[Instance; ACTIONS],
) -> Result<(Proof, VerifyingKey)> {
    let reference_key = ProvingKey::build(REFERENCE_VERSION);
    let reference_proof = Proof::create(
        &reference_key,
        circuits,
        instances,
        Xoshiro256PlusPlus::from_seed([0x79; 32]),
    )
    .context("official batch proof creation failed")?;
    let reference_verifier = reference_key.verifying_key();
    drop(reference_key);
    Ok((reference_proof, reference_verifier))
}

#[cfg(feature = "native-prove")]
pub(super) fn run() -> Result<()> {
    // All inputs, including both proof RNG seeds, are for this synthetic
    // post-NU6.3 Action circuit fixture. No bundle is constructed.
    let spending_key = Option::<SpendingKey>::from(SpendingKey::from_bytes([0x35; 32]))
        .context("invalid synthetic spending key")?;
    let fvk = FullViewingKey::from(&spending_key);
    let recipient = fvk.address_at(7u32, Scope::External);
    let [input_0, input_1] = INPUTS;
    let fixtures = [
        action(&fvk, recipient, input_0)?,
        action(&fvk, recipient, input_1)?,
    ];
    let (anchor, paths) = membership(&fixtures)?;
    let ironwood = BundleVersion::ironwood_v3();
    let flags = Flags::from_byte(0b011, ironwood).context("invalid restricted flags")?;
    ensure!(
        flags.spends_enabled()
            && flags.outputs_enabled()
            && !flags.cross_address_enabled()
            && flags.to_byte(ironwood) == Some(0b011),
        "wrong restricted Ironwood V3 selector"
    );
    let version = bridge::parse_version(WIRE_VERSION)
        .map_err(|error| anyhow!("product batch version parser: {error:?}"))?;
    ensure!(
        version == OrchardProtocolVersion::V3,
        "wrong product batch version"
    );

    let (reference_0, limbs_0) = statement(&fixtures[0], &fvk, anchor, flags, false)?;
    let (reference_1, limbs_1) = statement(&fixtures[1], &fvk, anchor, flags, false)?;
    let (changed_reference_1, changed_limbs_1) =
        statement(&fixtures[1], &fvk, anchor, flags, true)?;
    ensure!(
        limbs_0[1..3] != limbs_1[1..3]
            && limbs_0[3] != limbs_1[3]
            && limbs_0[4..6] != limbs_1[4..6]
            && limbs_0[6] != limbs_1[6],
        "duplicate batch action public value"
    );
    ensure!(
        limbs_1[..6] == changed_limbs_1[..6]
            && limbs_1[6] != changed_limbs_1[6]
            && limbs_1[7..] == changed_limbs_1[7..],
        "changed statement must change only the second output commitment"
    );

    let reference_instances = [reference_0.clone(), reference_1.clone()];
    let changed_reference_instances = [reference_0.clone(), changed_reference_1];
    let swapped_reference_instances = [reference_1, reference_0];
    let limbs = [limbs_0, limbs_1];
    let columns = product_columns(&limbs, version)?;
    let changed_columns = product_columns(&[limbs_0, changed_limbs_1], version)?;
    let swapped_columns = product_columns(&[limbs_1, limbs_0], version)?;

    let pack = |i: usize| {
        let action = &fixtures[i];
        native_prove::pack(
            &native_prove::Fixture {
                spent: &action.spent,
                output: &action.output,
                fvk: &fvk,
                output_fvk: &fvk,
                path: &paths[i],
                alpha: action.alpha,
                rcv: &action.rcv,
            },
            &limbs[i],
            i as u32,
        )
    };
    let witnesses = [pack(0)?, pack(1)?];
    let packet = witnesses.as_flattened();
    ensure!(packet.len() == 3_432, "wrong batch witness width");

    let statement_wire = limbs.as_flattened().as_flattened();
    ensure!(
        matches!(
            bridge::parse_instances(&statement_wire[..639], version, RESTRICTED),
            Err(OrchardError::InvalidLength)
        ),
        "batch parser accepted a partial second statement"
    );
    let mut wrong_flag = limbs;
    wrong_flag[1][9] = [0; 32];
    ensure!(
        matches!(
            bridge::parse_instances(
                wrong_flag.as_flattened().as_flattened(),
                version,
                RESTRICTED
            ),
            Err(OrchardError::InvalidEncoding)
        ),
        "batch parser accepted a different flag in the second statement"
    );

    let circuits = circuits(&fixtures, &fvk, &paths)?;

    #[cfg(not(feature = "two-action-transports"))]
    let (product_proofs, native_verifier) = {
        let native_prover = bridge::build_prover(version)
            .map_err(|error| anyhow!("product batch key build: {error:?}"))?;
        let seed = [0x7b; bridge::SEED_LEN];
        ensure!(
            matches!(
                bridge::create_proof(
                    &native_prover,
                    &packet[..3_431],
                    &seed,
                    version,
                    columns.clone()
                ),
                Err(OrchardError::InvalidLength)
            ),
            "batch prover accepted a partial second witness"
        );
        ensure!(
            matches!(
                bridge::create_proof(
                    &native_prover,
                    packet,
                    &seed,
                    version,
                    vec![columns[0].clone()]
                ),
                Err(OrchardError::InvalidLength)
            ),
            "batch prover accepted two witnesses with only one statement"
        );
        let native_proof = Proof::new(
            bridge::create_proof(&native_prover, packet, &seed, version, columns.clone())
                .map_err(|error| anyhow!("product batch proof: {error:?}"))?,
        );
        let native_verifier = native_prover.to_verifier();
        drop(native_prover);
        (vec![native_proof], native_verifier)
    };

    let (reference_proof, reference_verifier) = reference_proof(&circuits, &reference_instances)?;

    #[cfg(feature = "two-action-transports")]
    let (product_proofs, native_verifier) = {
        use super::two_action_wasm;
        use bu_halo2::orchard_halo2::{
            bridge::CIRCUIT_K, crypto_context::DefaultCryptoContext,
            orchard::verifier::DefaultOrchardVerifier,
        };
        ensure!(
            reference_proof.as_ref().len() == EXPECTED_PROOF_BYTES,
            "wrong official proof width for the two-action fixture"
        );
        let changed = [limbs_0, changed_limbs_1];
        let swapped = [limbs_1, limbs_0];
        let c = native_prove::native_c_result::prove_batch(
            packet,
            [
                statement_wire,
                changed.as_flattened().as_flattened(),
                swapped.as_flattened().as_flattened(),
            ],
            reference_proof.as_ref(),
            EXPECTED_PROOF_BYTES,
        )?;
        let wasm = two_action_wasm::prove(
            packet,
            statement_wire,
            &changed_limbs_1[6],
            reference_proof.as_ref(),
            EXPECTED_PROOF_BYTES,
        )?;
        ensure!(
            c != wasm
                && c.as_slice() != reference_proof.as_ref()
                && wasm.as_slice() != reference_proof.as_ref(),
            "fixture proof producers returned duplicate wires"
        );
        let verifier = DefaultOrchardVerifier::build(&DefaultCryptoContext, version, CIRCUIT_K)
            .map_err(|error| anyhow!("product batch verifier build: {error:?}"))?;
        (vec![Proof::new(c), Proof::new(wasm)], verifier)
    };

    ensure!(
        Proof::expected_proof_size(ACTIONS) == EXPECTED_PROOF_BYTES,
        "wrong official expected proof width for the two-action fixture"
    );
    for proof in std::iter::once(&reference_proof).chain(&product_proofs) {
        ensure!(
            proof.as_ref().len() == EXPECTED_PROOF_BYTES,
            "wrong returned proof width for the two-action fixture"
        );
        let verify_product = |columns: &[Vec<PallasFp>]| {
            native_verifier
                .verify_orchard_proof(&OrchardBatchVerifyProofInputs {
                    proof_bytes: proof.as_ref().to_vec(),
                    instances: columns.iter().map(|column| vec![column.clone()]).collect(),
                })
                .map_err(|error| anyhow!("product batch verification: {error:?}"))
        };
        proof
            .verify(&reference_verifier, &reference_instances)
            .context("official verifier rejected a batch proof")?;
        ensure!(
            verify_product(&columns)?,
            "product verifier rejected a batch proof"
        );
        for (reference, product) in [
            (&changed_reference_instances, &changed_columns),
            (&swapped_reference_instances, &swapped_columns),
        ] {
            ensure!(
                matches!(
                    proof.verify(&reference_verifier, reference),
                    Err(ReferenceProofError::ConstraintSystemFailure | ReferenceProofError::Opening)
                ),
                "official verifier did not reject a changed batch statement"
            );
            ensure!(
                !verify_product(product)?,
                "product verifier accepted a changed batch statement"
            );
        }
    }

    println!("Matched two ordered Orchard NU6.3 restricted Action statements at one independently checked anchor");
    println!(
        "Matched 3,432 witness bytes to 640 canonical statement bytes and checked batch framing"
    );
    println!("Verified one 7,264-byte official two-Action Orchard NU6.3 proof with both verifiers");
    #[cfg(not(feature = "two-action-transports"))]
    {
        println!(
            "Verified one 7,264-byte product two-Action Orchard NU6.3 proof with both verifiers"
        );
        println!("Rejected both Orchard NU6.3 proofs after changing the second canonical output commitment or swapping Actions");
    }
    #[cfg(feature = "two-action-transports")]
    {
        println!("Verified a 7,264-byte native C Orchard two-Action proof and copied its result after key release");
        println!("Verified a 7,264-byte generated WASM Orchard two-Action proof and checked absent-key behavior after release");
        println!("Verified all three proofs with official and product verifiers and rejected the changed second commitment and swapped Actions");
    }
    Ok(())
}
