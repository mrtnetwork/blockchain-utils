mod support;

use anyhow::{anyhow, ensure, Result};
use bu_curves::curve::bls12_377::Fr;
use bu_exec::BuiltCircuit;
use bu_varuna::aleo::api::{
    prepare_proving_key, prove_with_key, required_prover_g1_powers, AleoMode,
};
use bu_varuna::aleo::AleoError;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_network::Network;
use snarkvm_console_program::{Field, Group, Plaintext, Record};
use snarkvm_synthesizer_snark::VerifyingKey;
use support::{
    decode_proof, framed_proof, inclusion, official_params, public_inputs, snark_fr,
    verify_index_commitments, N,
};

fn synthetic_inclusion(is_global: bool) -> Result<BuiltCircuit> {
    let commitment = Field::<N>::from_u64(19);
    let gamma = Group::<N>::generator();
    let serial_number = Record::<N, Plaintext<N>>::serial_number_from_gamma(&gamma, commitment)?;
    inclusion(commitment, gamma, serial_number, is_global)
}

fn main() -> Result<()> {
    let cases = [
        ("local", synthetic_inclusion(false)?, [0x29; 32]),
        ("global", synthetic_inclusion(true)?, [0x2a; 32]),
    ];
    let official_vk = N::inclusion_verifying_key();
    let vk = VerifyingKey::<N>::new(
        official_vk.clone(),
        official_vk.circuit_info.num_public_and_private_variables as u64,
    );
    let mut params = official_params(&[
        (official_vk, &cases[0].1.r1cs),
        (official_vk, &cases[1].1.r1cs),
    ])?;
    let required = required_prover_g1_powers(AleoMode::Hiding, &cases[0].1.r1cs)
        .map_err(|err| anyhow!("BU inclusion G1 capacity: {err:?}"))?;
    ensure!(
        required > 1 && params.powers_g1.len() >= required,
        "invalid inclusion G1 capacity"
    );
    let withheld = params.powers_g1.split_off(required - 1);
    ensure!(
        matches!(
            prepare_proving_key(&params, &cases[0].1.r1cs, AleoMode::Hiding),
            Err(AleoError::DegreeTooLarge),
        ),
        "prover accepted an SRS prefix one G1 power short"
    );
    params.powers_g1.extend(withheld);
    println!("BU rejected an SRS prefix one G1 power short");
    let proving_key = prepare_proving_key(&params, &cases[0].1.r1cs, AleoMode::Hiding)
        .map_err(|err| anyhow!("prepare BU inclusion key: {err:?}"))?;
    drop(params);

    for (label, circuit, seed) in cases {
        println!("Proving synthetic {label} inclusion V1 with BU Varuna V3");
        let proved = prove_with_key(&proving_key, &circuit.assignment, Some(&seed))
            .map_err(|err| anyhow!("{label} proving failed: {err:?}"))?;
        verify_index_commitments(&vk, &proved.index_commitments)?;
        ensure!(
            proved.public_inputs.len() == 5
                && proved
                    .public_inputs
                    .iter()
                    .zip(&circuit.assignment[1..6])
                    .all(|(actual, expected)| actual.ct_eq(expected) == 1),
            "{label} BU public inputs differ"
        );
        let mut framed = framed_proof(&proved.proof)?;
        let proof = decode_proof(&framed)?;
        let publics = public_inputs(&circuit)?;
        let version = VarunaVersion::V3;
        ensure!(
            vk.verify(label, version, &publics, &proof),
            "{label} official verification failed"
        );
        VerifyingKey::<N>::verify_batch(
            label,
            version,
            vec![(vk.clone(), vec![publics.clone()])],
            &proof,
        )?;

        let mut changed = publics.clone();
        changed[3] = snark_fr(&circuit.assignment[3].add(&Fr::one()))?;
        ensure!(
            !vk.verify(label, version, &changed, &proof),
            "{label} modified serial was accepted"
        );
        ensure!(
            VerifyingKey::<N>::verify_batch(
                label,
                version,
                vec![(vk.clone(), vec![changed])],
                &proof
            )
            .is_err(),
            "{label} batch accepted the modified serial"
        );
        let midpoint = framed.len() / 2;
        framed[midpoint] ^= 1;
        if let Ok(changed_proof) = decode_proof(&framed) {
            ensure!(
                !vk.verify(label, version, &publics, &changed_proof),
                "{label} modified proof was accepted"
            );
        }
        println!(
            "Official {label} inclusion V1 accepted, including batch-of-one; tampering rejected"
        );
    }
    Ok(())
}
