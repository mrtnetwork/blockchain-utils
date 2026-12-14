use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::{pairing, Fr, G1Point, G2Point};
use bu_curves::curve::EdwardsBls12Point;
use bu_exec::{build_inclusion_v1, BuiltCircuit, InclusionV1Inputs, StatePathValue};
use bu_varuna::aleo::api::{prove_mode, AleoMode, AleoParams, AleoVersion, ALEO_EXTENSION_DEGREE};
use bu_varuna::aleo::codec::sonic_proof_to_bytes;
use snarkvm_algorithms::snark::varuna::{
    AHPForR1CS, CircuitVerifyingKey, VarunaHidingMode, VarunaVersion,
};
use snarkvm_console_network::{prelude::ToBits, MainnetV0, Network};
use snarkvm_console_program::{
    BlockTree, Field, Group, HeaderLeaf, HeaderTree, Plaintext, Record, StatePath, TransactionLeaf,
    TransactionTree, TransactionsTree, TransitionLeaf, TransitionTree,
};
use snarkvm_curves::bls12_377::{Bls12_377, Fr as SnarkFr, G1Affine, G2Affine};
use snarkvm_parameters::mainnet::PowersOfG;
use snarkvm_synthesizer_snark::{Proof, VerifyingKey};
use snarkvm_utilities::{CanonicalSerialize, FromBytes, ToBytes};

type N = MainnetV0;
type InclusionAhp = AHPForR1CS<SnarkFr, VarunaHidingMode>;

fn bu_fr(f: &impl ToBytes) -> Result<Fr> {
    let bytes = f.to_bytes_le()?;
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow!("invalid field length"))?;
    Fr::from_bytes_le(&bytes).map_err(|err| anyhow!("invalid field: {err:?}"))
}

fn snark_fr(f: &Fr) -> Result<SnarkFr> {
    let mut bytes = [0; 32];
    f.to_bytes_le(&mut bytes);
    Ok(SnarkFr::read_le(&bytes[..])?)
}

fn state_path(commitment: Field<N>) -> Result<StatePath<N>> {
    let tcm = Field::<N>::from_u64(23);
    let filler = Field::<N>::from_u64(29).to_bits_le();
    let transition_index = 2;
    let transition_leaf = TransitionLeaf::new(transition_index, 3, commitment);
    let transition_bits = transition_leaf.to_bits_le();
    let mut leaves = vec![filler.clone(); transition_index as usize];
    leaves.push(transition_bits.clone());
    let transition_tree: TransitionTree<N> = N::merkle_tree_bhp(&leaves)?;
    let transition_root = *transition_tree.root();
    let transition_path = transition_tree.prove(transition_index.into(), &transition_bits)?;

    let transition_id = N::hash_bhp512(&(transition_root, tcm).to_bits_le())?;
    let transaction_leaf = TransactionLeaf::new_execution(0, transition_id);
    let transaction_bits = transaction_leaf.to_bits_le();
    let transaction_tree: TransactionTree<N> =
        N::merkle_tree_bhp(std::slice::from_ref(&transaction_bits))?;
    let transaction_id = *transaction_tree.root();
    let transaction_path = transaction_tree.prove(0, &transaction_bits)?;
    let transaction_id_bits = transaction_id.to_bits_le();
    let transactions_tree: TransactionsTree<N> =
        N::merkle_tree_bhp(&[filler.clone(), transaction_id_bits.clone()])?;
    let transactions_path = transactions_tree.prove(1, &transaction_id_bits)?;
    let header_leaf = HeaderLeaf::new(1, *transactions_tree.root());
    let header_bits = header_leaf.to_bits_le();
    let header_tree: HeaderTree<N> = N::merkle_tree_bhp(&[filler.clone(), header_bits.clone()])?;
    let header_path = header_tree.prove(1, &header_bits)?;
    let header_root = *header_tree.root();
    let previous_block_hash = Field::<N>::from_u64(37);
    let block_hash = N::hash_bhp1024(&(previous_block_hash, header_root).to_bits_le())?;
    let block_bits = block_hash.to_bits_le();
    let block_tree: BlockTree<N> =
        N::merkle_tree_bhp(&[filler.clone(), filler, block_bits.clone()])?;
    let block_path = block_tree.prove(2, &block_bits)?;

    Ok(StatePath::from(
        (*block_tree.root()).into(),
        block_path,
        block_hash.into(),
        previous_block_hash.into(),
        header_root,
        header_path,
        header_leaf,
        transactions_path,
        transaction_id.into(),
        transaction_path,
        transaction_leaf,
        transition_root,
        tcm,
        transition_path,
        transition_leaf,
    ))
}

fn synthetic_inclusion() -> Result<BuiltCircuit> {
    let commitment = Field::<N>::from_u64(19);
    let gamma = Group::<N>::generator();
    let state_path = state_path(commitment)?;
    let local_state_root = Field::<N>::from_u64(41);
    state_path.verify(true, local_state_root)?;
    let serial_number = Record::<N, Plaintext<N>>::serial_number_from_gamma(&gamma, commitment)?;
    let bu_path = StatePathValue::from_string_path(&state_path.to_string())
        .map_err(|err| anyhow!("state path decode: {err:?}"))?;
    build_inclusion_v1(&InclusionV1Inputs {
        state_path: &bu_path,
        commitment: bu_fr(&commitment)?,
        gamma: EdwardsBls12Point::from_affine_coords(
            bu_fr(&gamma.to_x_coordinate())?,
            bu_fr(&gamma.to_y_coordinate())?,
        ),
        serial_number: bu_fr(&serial_number)?,
        local_state_root: bu_fr(&local_state_root)?,
        is_global: true,
        upgrade_block_height: 2,
        is_record_block_height_reached: true,
    })
    .map_err(|err| anyhow!("build inclusion: {err:?}"))
}

fn official_g1(point: &G1Affine) -> Result<G1Point> {
    let mut bytes = Vec::new();
    point.serialize_compressed(&mut bytes)?;
    G1Point::from_bytes_compressed_official(&bytes).map_err(|err| anyhow!("decode SRS G1: {err:?}"))
}

fn official_g2(point: &G2Affine) -> Result<G2Point> {
    let mut bytes = Vec::new();
    point.serialize_compressed(&mut bytes)?;
    G2Point::from_bytes_compressed_official(&bytes).map_err(|err| anyhow!("decode SRS G2: {err:?}"))
}

fn convert_g1_slice(points: &[G1Affine]) -> Result<Vec<G1Point>> {
    let workers = std::thread::available_parallelism()?.get().min(8);
    std::thread::scope(|scope| {
        let chunks = points.chunks(points.len().div_ceil(workers).max(1));
        let jobs: Vec<_> = chunks
            .map(|chunk| {
                scope.spawn(move || chunk.iter().map(official_g1).collect::<Result<Vec<_>>>())
            })
            .collect();
        let mut result = Vec::with_capacity(points.len());
        for job in jobs {
            result.extend(
                job.join()
                    .map_err(|_| anyhow!("SRS conversion worker panicked"))??,
            );
        }
        Ok(result)
    })
}

fn official_params(vk: &CircuitVerifyingKey<Bls12_377>) -> Result<AleoParams> {
    // Use the official AHP sizing and include the full BU hiding-mask polynomial.
    let official_prefix_len = vk.circuit_info.max_degree::<SnarkFr, VarunaHidingMode>()? + 1;
    let variable_domain = vk
        .circuit_info
        .num_public_and_private_variables
        .next_power_of_two();
    let mask_coefficients = 2 * variable_domain + 2 * ALEO_EXTENSION_DEGREE - 2;
    let prefix_len = official_prefix_len.max(mask_coefficients);
    let mut bounds = InclusionAhp::get_degree_bounds(&vk.circuit_info)?.to_vec();
    bounds.sort_unstable();
    bounds.dedup();
    println!("Official SRS prefix {prefix_len}, shifted bounds {bounds:?}");
    let powers = PowersOfG::<Bls12_377>::load()?;
    let max_degree = powers.max_num_powers() - 1;
    let gamma_map = powers.powers_of_beta_gamma_g();
    let gamma_at = |index| -> Result<G1Point> {
        official_g1(
            gamma_map
                .get(&index)
                .with_context(|| format!("missing gamma power at {index}"))?,
        )
    };
    let gamma = (0..3).map(gamma_at).collect::<Result<Vec<_>>>()?;
    let h = G2Point::generator();
    let beta_h = official_g2(&powers.beta_h())?;
    let gen_pairing = pairing(&G1Point::generator(), &h);
    let gamma_pairing = pairing(&gamma[0], &h);

    let (prefix, range) = powers.shared_powers_of_beta_g(0..prefix_len)?;
    let prefix = convert_g1_slice(&prefix[range])?;
    let largest_bound = *bounds
        .last()
        .context("official key has no strict degree bounds")?;
    let (suffix, range) =
        powers.shared_powers_of_beta_g(max_degree - largest_bound..max_degree + 1)?;
    let suffix = convert_g1_slice(&suffix[range])?;
    let mut negative = Vec::new();
    let mut shifted_gamma = Vec::new();
    let mut shifted_plain = Vec::new();
    for bound in bounds {
        let start = max_degree - bound;
        let neg = powers
            .negative_powers_of_beta_h()
            .get(&bound)
            .with_context(|| format!("missing negative power for bound {bound}"))?;
        let neg = official_g2(neg)?;
        let shifted_powers = &suffix[largest_bound - bound..];
        let shifted = (start..start + 3)
            .map(gamma_at)
            .collect::<Result<Vec<_>>>()?;

        ensure!(
            pairing(&shifted_powers[0], &neg).ct_eq(&gen_pairing) == 1,
            "invalid negative shift for bound {bound}"
        );
        ensure!(
            pairing(&shifted[0], &neg).ct_eq(&gamma_pairing) == 1,
            "invalid gamma shift for bound {bound}"
        );
        for pair in shifted.windows(2) {
            ensure!(
                pairing(&pair[1], &h).ct_eq(&pairing(&pair[0], &beta_h)) == 1,
                "invalid gamma power sequence for bound {bound}"
            );
        }
        negative.push((bound, neg));
        shifted_gamma.push((bound, shifted));
        shifted_plain.push((bound, shifted_powers.to_vec()));
        println!("Authenticated SRS slices for bound {bound}");
    }

    let params = AleoParams::from_official_parts(prefix, h, beta_h, negative, gamma, shifted_gamma)
        .map_err(|err| anyhow!("official SRS: {err:?}"))?
        .with_shifted_powers_g1(shifted_plain)
        .map_err(|err| anyhow!("shifted SRS: {err:?}"))?
        .with_version(AleoVersion::V3);
    Ok(params)
}

fn main() -> Result<()> {
    let built = synthetic_inclusion()?;
    ensure!(
        built.r1cs.num_public == 5 && built.r1cs.is_satisfied(&built.assignment),
        "invalid synthetic inclusion assignment"
    );

    let official_vk = N::inclusion_verifying_key();
    let info = official_vk.circuit_info;
    let padded_publics = (1 + built.r1cs.num_public).next_power_of_two();
    ensure!(
        info.num_public_inputs == padded_publics
            && info.num_public_and_private_variables
                == built.r1cs.num_variables + padded_publics - 1 - built.r1cs.num_public + 3
            && info.num_constraints == built.r1cs.constraints.len() + 1,
        "BU hiding circuit shape differs from the official inclusion key"
    );

    let params = official_params(official_vk)?;
    // This fixed nonzero seed is only for the public synthetic test fixture.
    let seed = [0x29; 32];
    println!("Proving synthetic inclusion V1 with BU Varuna V3");
    let proved = prove_mode(
        &params,
        AleoMode::Hiding,
        &built.r1cs,
        &built.assignment,
        Some(&seed),
    )
    .map_err(|err| anyhow!("BU proving failed: {err:?}"))?;

    ensure!(
        official_vk.circuit_commitments.len() == proved.index_commitments.len(),
        "official index commitment count differs"
    );
    for (index, (actual, expected)) in proved
        .index_commitments
        .iter()
        .zip(&official_vk.circuit_commitments)
        .enumerate()
    {
        let mut actual_bytes = [0; 48];
        actual
            .0
            .to_bytes_compressed_official(&mut actual_bytes)
            .map_err(|err| anyhow!("encode BU index commitment: {err:?}"))?;
        let mut expected_bytes = Vec::new();
        expected.0.serialize_compressed(&mut expected_bytes)?;
        ensure!(
            actual_bytes.as_slice() == expected_bytes,
            "index commitment {index} differs"
        );
    }

    let mut framed = vec![1u8];
    framed.extend(
        sonic_proof_to_bytes(&proved.proof, true)
            .map_err(|err| anyhow!("encode BU proof: {err:?}"))?,
    );
    let proof = Proof::<N>::read_le(&framed[..])?;
    // The protocol verifier receives the constant-one slot followed by five public inputs.
    let publics = built.assignment[..=built.r1cs.num_public]
        .iter()
        .map(snark_fr)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        proved.public_inputs.len() == 5
            && proved
                .public_inputs
                .iter()
                .zip(&built.assignment[1..6])
                .all(|(actual, expected)| actual.ct_eq(expected) == 1),
        "BU public input order differs"
    );
    let vk = VerifyingKey::<N>::new(
        official_vk.clone(),
        info.num_public_and_private_variables as u64,
    );
    let version = VarunaVersion::V3;
    let label = "inclusion_v1";
    ensure!(
        vk.verify(label, version, &publics, &proof),
        "official single verify failed"
    );
    VerifyingKey::<N>::verify_batch(
        label,
        version,
        vec![(vk.clone(), vec![publics.clone()])],
        &proof,
    )?;

    let mut mutated_input = publics.clone();
    mutated_input[3] = snark_fr(&built.assignment[3].add(&Fr::one()))?;
    ensure!(
        !vk.verify(label, version, &mutated_input, &proof),
        "modified serial number was accepted"
    );
    ensure!(
        VerifyingKey::<N>::verify_batch(
            label,
            version,
            vec![(vk.clone(), vec![mutated_input])],
            &proof
        )
        .is_err(),
        "batch accepted the modified serial number"
    );

    let midpoint = framed.len() / 2;
    framed[midpoint] ^= 1;
    if let Ok(modified_proof) = Proof::<N>::read_le(&framed[..]) {
        ensure!(
            !vk.verify(label, version, &publics, &modified_proof),
            "modified proof was accepted"
        );
    }
    println!("Official inclusion V1 accepted, including batch-of-one; tampering rejected");
    Ok(())
}
