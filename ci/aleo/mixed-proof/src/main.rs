#[allow(dead_code)]
#[path = "../../transfer-oracle/src/fixtures.rs"]
mod fixtures;
#[path = "../../inclusion-proof/src/support.rs"]
mod support;

use anyhow::{anyhow, ensure, Result};
use bu_curves::curve::bls12_377::Fr;
use bu_exec::credits_record::CreditsRecordVersion;
use bu_exec::{build_transfer_private, Builder, BuiltCircuit};
use bu_varuna::aleo::api::{prove_batch_mode, AleoMode, BatchCircuit, BatchInstance};
use fixtures::{fixture, Transfer};
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_network::Network;
use snarkvm_console_program::InputID;
use snarkvm_synthesizer_process::Process;
use snarkvm_synthesizer_snark::VerifyingKey;
use support::{
    decode_proof, framed_proof, inclusion, official_params, public_inputs, snark_fr,
    verify_index_commitments, N,
};

fn main() -> Result<()> {
    let (_account, request, credits) = fixture(Transfer::Private, Some(CreditsRecordVersion::V1))?;
    let Some(InputID::Record(commitment, gamma, _, serial, _)) = request.input_ids().first() else {
        anyhow::bail!("transfer record input ID missing");
    };
    let inclusion = inclusion(*commitment, *gamma, *serial, true)?;

    let mut builder = Builder::new();
    build_transfer_private(&mut builder, &credits)
        .map_err(|err| anyhow!("BU private transfer build failed: {err}"))?;
    let transfer = builder.finish();
    ensure!(
        transfer.r1cs.is_satisfied(&transfer.assignment),
        "invalid transfer assignment"
    );

    // The transfer request's first record serial is the fifth public input.
    ensure!(
        transfer.assignment[5].ct_eq(&inclusion.assignment[3]) == 1,
        "transfer and inclusion public serials differ"
    );

    let vk = N::inclusion_verifying_key();
    let inclusion_vk = VerifyingKey::<N>::new(
        vk.clone(),
        vk.circuit_info.num_public_and_private_variables as u64,
    );
    let process = Process::<N>::load().map_err(|_| anyhow!("load Mainnet process"))?;
    let transfer_vk = process.get_verifying_key(*request.program_id(), *request.function_name())?;
    let mut circuits = [
        ("inclusion", inclusion_vk, inclusion),
        ("transfer_private", transfer_vk, transfer),
    ];
    // The official verifier builds a BTreeMap ordered by CircuitId.
    circuits.sort_unstable_by_key(|(_, vk, _)| vk.id);
    ensure!(
        circuits[0].1.id < circuits[1].1.id,
        "mixed circuit IDs are not strictly ascending"
    );

    let params = official_params(&[
        (&circuits[0].1, &circuits[0].2.r1cs),
        (&circuits[1].1, &circuits[1].2.r1cs),
    ])?;
    let mut inputs = Vec::new();
    let mut batch = Vec::new();
    let mut inclusion_index = None;
    for (label, vk, circuit) in circuits {
        if label == "inclusion" {
            inclusion_index = Some(inputs.len());
        }
        inputs.push((vk, vec![public_inputs(&circuit)?]));
        let BuiltCircuit { r1cs, assignment } = circuit;
        let publics = assignment[1..=r1cs.num_public].to_vec();
        batch.push(BatchCircuit {
            r1cs,
            instances: vec![BatchInstance {
                assignment,
                publics,
            }],
        });
    }
    let inclusion_index = inclusion_index.ok_or_else(|| anyhow!("inclusion circuit missing"))?;

    println!("Proving a synthetic private transfer and its record inclusion with BU Varuna V3");
    let proved = prove_batch_mode(&params, AleoMode::Hiding, &batch, &[0x31; 32])
        .map_err(|err| anyhow!("BU mixed proving failed: {err:?}"))?;
    ensure!(
        proved.index_commitments.len() == inputs.len(),
        "mixed index commitment count differs"
    );
    for ((vk, _), commitments) in inputs.iter().zip(&proved.index_commitments) {
        verify_index_commitments(vk, commitments)?;
    }

    let proof = decode_proof(&framed_proof(&proved.proof)?)?;
    VerifyingKey::<N>::verify_batch("mixed", VarunaVersion::V3, inputs.clone(), &proof)?;
    let transfer_index = 1 - inclusion_index;
    let mut swapped = inputs.clone();
    let inclusion_root = swapped[inclusion_index].1[0][2];
    let transfer_commitment = swapped[transfer_index].1[0][3];
    ensure!(
        inclusion_root != transfer_commitment,
        "fixture public inputs unsuitable for swap"
    );
    swapped[inclusion_index].1[0][2] = transfer_commitment;
    swapped[transfer_index].1[0][3] = inclusion_root;
    ensure!(
        VerifyingKey::<N>::verify_batch("mixed", VarunaVersion::V3, swapped, &proof).is_err(),
        "mixed proof with swapped public inputs was accepted"
    );
    let serial = batch[inclusion_index].instances[0].assignment[3];
    inputs[inclusion_index].1[0][3] = snark_fr(&serial.add(&Fr::one()))?;
    ensure!(
        VerifyingKey::<N>::verify_batch("mixed", VarunaVersion::V3, inputs, &proof).is_err(),
        "mixed proof with modified inclusion serial was accepted"
    );
    println!("Official mixed inclusion and transfer verification passed; tampering rejected");
    Ok(())
}
