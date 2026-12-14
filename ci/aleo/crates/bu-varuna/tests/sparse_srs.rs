use std::sync::OnceLock;

use bu_curves::curve::{
    bls12_377::{Fr, G1Point, G2Point},
    CurvePoint,
};
use bu_varuna::aleo::{
    api::{
        prepare_proving_key, prepare_verifying_key, required_prover_g1_powers, AleoMode, AleoParams,
    },
    domain::Domain,
    error::AleoError,
    r1cs::{Constraint, LinearCombination, R1cs},
    varuna_prover::{index_circuit, CircuitDomains},
};

fn domain_points(size: usize) -> Vec<Fr> {
    let root = Domain::new(size).expect("synthetic domain").omega;
    let mut point = Fr::one();
    (0..size)
        .map(|_| {
            let current = point;
            point = point.mul(&root);
            current
        })
        .collect()
}

fn toy_params() -> AleoParams {
    let tau = Fr::from_u64(987654321);
    let mut powers_g1 = Vec::new();
    let mut p = G1Point::generator();
    for _ in 0..128 {
        powers_g1.push(p.clone());
        p = p.mul(&tau);
    }
    let mut powers_g2 = Vec::new();
    let mut q = G2Point::generator();
    for _ in 0..128 {
        powers_g2.push(q.clone());
        q = q.mul(&tau);
    }
    let gamma = Fr::from_u64(12345);
    let mut gamma_powers = Vec::new();
    let mut gp = G1Point::generator().mul(&gamma);
    for _ in 0..3 {
        gamma_powers.push(gp.clone());
        gp = gp.mul(&tau);
    }
    AleoParams::new(powers_g1, powers_g2)
        .expect("toy SRS params")
        .with_srs_degree_bound(64)
        .expect("degree bound 64 within 128 powers")
        .with_gamma_powers_g1(gamma_powers)
        .expect("toy gamma powers")
}

fn cached_toy_params() -> AleoParams {
    static PARAMS: OnceLock<AleoParams> = OnceLock::new();
    PARAMS.get_or_init(toy_params).clone()
}

#[test]
fn unshifted_power_capacity_matches_hiding_mask() {
    let r1cs = R1cs::mult_circuit();
    assert_eq!(required_prover_g1_powers(AleoMode::NonHiding, &r1cs), Ok(3));
    assert_eq!(required_prover_g1_powers(AleoMode::Hiding, &r1cs), Ok(18));

    let mut params = cached_toy_params();
    params.powers_g1.truncate(18);
    assert!(prepare_proving_key(&params, &r1cs, AleoMode::Hiding).is_ok());
    params.powers_g1.truncate(17);
    assert!(matches!(
        prepare_proving_key(&params, &r1cs, AleoMode::Hiding),
        Err(AleoError::DegreeTooLarge)
    ));
    assert!(prepare_proving_key(&params, &r1cs, AleoMode::NonHiding).is_ok());
    assert!(prepare_verifying_key(&params, &r1cs, AleoMode::Hiding).is_ok());
}

#[test]
fn verifying_key_accepts_exact_trimmed_index_powers() {
    let r1cs = R1cs {
        num_public: 0,
        num_variables: 2,
        constraints: Vec::new(),
    };
    let mut params = cached_toy_params();
    params.powers_g1.truncate(1);

    assert_eq!(required_prover_g1_powers(AleoMode::NonHiding, &r1cs), Ok(2));
    assert!(prepare_verifying_key(&params, &r1cs, AleoMode::NonHiding).is_ok());
}

#[test]
fn sparse_sizing_and_index_preserve_coalesced_entry_order() {
    let mut combination = LinearCombination::new();
    for (variable, coefficient) in [
        (2, Fr::zero()),
        (1, Fr::one()),
        (2, Fr::from_u64(2)),
        (0, Fr::from_u64(5)),
        (1, Fr::one().neg()),
        (1, Fr::from_u64(3)),
        (2, Fr::from_u64(2).neg()),
    ] {
        combination.add_term(variable, coefficient);
    }
    let row = Constraint {
        a: combination,
        b: LinearCombination::new(),
        c: LinearCombination::new(),
    };
    let mut r1cs = R1cs {
        num_public: 0,
        num_variables: 3,
        constraints: vec![row; 2],
    };
    assert_eq!(required_prover_g1_powers(AleoMode::NonHiding, &r1cs), Ok(4));
    let domains = CircuitDomains {
        constraint_domain: domain_points(2),
        variable_domain: domain_points(4),
        k_domains: [domain_points(4), domain_points(2), domain_points(2)],
        input_domain_size: 1,
    };
    let indexed = index_circuit(&r1cs, &domains).unwrap();
    assert_eq!(indexed.info.nonzero_counts, [4, 0, 0]);
    assert_eq!(indexed.info.k_domain_sizes, [4, 2, 2]);
    let expected = [(0, 1, 3), (0, 0, 5), (1, 1, 3), (1, 0, 5)];
    for (entry, (row, column, value)) in indexed.matrices[0].iter().zip(expected) {
        assert_eq!((entry.row, entry.col), (row, column));
        assert_eq!(entry.value.ct_eq(&Fr::from_u64(value)), 1);
    }

    assert_eq!(required_prover_g1_powers(AleoMode::Hiding, &r1cs), Ok(18));

    r1cs.constraints[0]
        .a
        .add_term(r1cs.num_variables, Fr::zero());
    assert_eq!(
        required_prover_g1_powers(AleoMode::Hiding, &r1cs),
        Err(AleoError::InvalidLength)
    );
}
#[cfg(target_pointer_width = "64")]
#[test]
fn extreme_sparse_domain_sizing_and_preflight() {
    let max_domain = 1usize << 47;
    let r1cs = R1cs {
        num_public: 0,
        num_variables: max_domain,
        constraints: Vec::new(),
    };
    assert_eq!(
        required_prover_g1_powers(AleoMode::NonHiding, &r1cs),
        Ok(max_domain - 1)
    );
    assert_eq!(
        required_prover_g1_powers(AleoMode::Hiding, &r1cs),
        Err(AleoError::InvalidLength)
    );

    let params = cached_toy_params();
    assert!(matches!(
        prepare_verifying_key(&params, &r1cs, AleoMode::NonHiding),
        Err(AleoError::DegreeTooLarge)
    ));
    let mut too_large = r1cs;
    too_large.num_variables += 1;
    assert_eq!(
        required_prover_g1_powers(AleoMode::NonHiding, &too_large),
        Err(AleoError::InvalidLength)
    );

    let hiding_domain = 1usize << 46;
    let hiding = R1cs {
        num_variables: hiding_domain - 3,
        ..too_large
    };
    assert_eq!(
        required_prover_g1_powers(AleoMode::Hiding, &hiding),
        Ok(2 * (hiding_domain + 1))
    );
    assert!(matches!(
        prepare_proving_key(&params, &hiding, AleoMode::Hiding),
        Err(AleoError::DegreeTooLarge)
    ));
}
