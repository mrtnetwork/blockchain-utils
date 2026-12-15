use std::{env, path::Path};

use anyhow::{anyhow, ensure, Context, Result};
use bellman::VerificationError;
use bls12_381::{Bls12, Scalar as ReferenceScalar};
use bu_core::rng::ChaCha20Rng;
use bu_curves::curve::bls::Scalar as ProductScalar;
use bu_groth16::groth16::{Groth16Error, VerifyingKey as ProductVerifyingKey, ZcashProofBytes};
#[cfg(not(any(feature = "native-prove", feature = "wasm-prove-spend")))]
use bu_zcash::sapling::prove_spend_under_ceremony_params_with_randomness;
use bu_zcash::sapling::verify_with_scalars;
use group::ff::Field;

#[path = "../../spend-oracle/src/fixture.rs"]
mod fixture;
mod parameters;

#[cfg(feature = "published-loader")]
#[path = "../../published_loader.rs"]
mod published_loader;

#[cfg(all(
    any(feature = "wasm-verify", feature = "published-bridges"),
    not(feature = "wasm-prove-spend")
))]
#[path = "../../wasm-verify/bridge.rs"]
mod wasm_verify;

#[cfg(feature = "wasm-prove-spend")]
#[path = "../../wasm-verify/prove_spend.rs"]
mod wasm_prove;

#[cfg(not(any(feature = "native-prove", feature = "wasm-prove-spend")))]
use fixture::DEPTH;
use fixture::{Fixture, INPUT_LABELS};

const PROOF_BYTES: usize = 192;
const PUBLIC_FIELDS: usize = 7;
const ANCHOR_INDEX: usize = 4;
#[cfg(feature = "native-prove")]
const C_PROVE_FIXTURE_SEED: [u8; 32] = [0x6b; 32];
#[cfg(feature = "wasm-prove-spend")]
const WASM_PROVE_FIXTURE_SEED: [u8; 32] = [0xb7; 32];

fn fixture_blinders(seed: &[u8; 32]) -> [ReferenceScalar; 2] {
    let mut rng = ChaCha20Rng::from_seed(seed);
    std::array::from_fn(|_| loop {
        let mut bytes = [0; 32];
        rng.next_bytes(bytes.len(), &mut bytes);
        if let Some(scalar) = Option::<ReferenceScalar>::from(ReferenceScalar::from_bytes(&bytes)) {
            if scalar != ReferenceScalar::ZERO {
                return scalar;
            }
        }
    })
}

fn product_scalar(value: ReferenceScalar) -> ProductScalar {
    ProductScalar::from_bytes_le(&value.to_bytes()).expect("canonical BLS12-381 scalar")
}

fn verify_proof_wire(
    writer: &str,
    wire: &[u8; PROOF_BYTES],
    official_key: &groth16::PreparedVerifyingKey<Bls12>,
    product_key: &ProductVerifyingKey,
    public: [ReferenceScalar; PUBLIC_FIELDS],
) -> Result<()> {
    let mut reader = &wire[..];
    let official = groth16::Proof::<Bls12>::read(&mut reader)
        .with_context(|| format!("official decode of {writer} proof"))?;
    let mut official_roundtrip = Vec::with_capacity(PROOF_BYTES);
    official.write(&mut official_roundtrip)?;
    ensure!(
        reader.is_empty() && &official_roundtrip[..] == wire,
        "official canonical 192-byte {writer} Spend proof round-trip"
    );
    let product = ZcashProofBytes::decode(wire)
        .map_err(|error| anyhow!("product decode of {writer} proof: {error:?}"))?;
    ensure!(
        ZcashProofBytes::encode(&product)
            .map_err(|error| anyhow!("product re-encode: {error:?}"))?
            == *wire,
        "product canonical 192-byte {writer} Spend proof round-trip"
    );

    groth16::verify_proof(official_key, &official, &public)
        .with_context(|| format!("official verification of {writer} Spend proof"))?;
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Verified 192-byte {writer} Sapling Spend proof with official verifier");
    verify_with_scalars(product_key, wire, &public.map(product_scalar))
        .map_err(|error| anyhow!("product verification of {writer} Spend proof: {error:?}"))?;
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Verified 192-byte {writer} Sapling Spend proof with product verifier");

    let mut changed_public = public;
    changed_public[ANCHOR_INDEX] += ReferenceScalar::ONE;
    ensure!(
        matches!(
            groth16::verify_proof(official_key, &official, &changed_public),
            Err(VerificationError::InvalidProof)
        ),
        "official verifier did not reject the altered anchor for {writer} Spend proof"
    );
    ensure!(
        verify_with_scalars(product_key, wire, &changed_public.map(product_scalar))
            == Err(Groth16Error::VerificationFailed),
        "product verifier did not reject the altered anchor for {writer} Spend proof"
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .context("supply the Sapling Spend parameter file path")?;
    ensure!(
        args.next().is_none(),
        "expected exactly one parameter file path"
    );
    let loaded = parameters::load(Path::new(&path))?;
    let official_params = loaded.official;
    let product_params = loaded.product;
    let official_key = groth16::prepare_verifying_key(&official_params.vk);
    #[cfg(not(feature = "published-loader"))]
    let product_key = product_params.verifying_key();
    #[cfg(feature = "published-loader")]
    let product_key = loaded.lean_key;

    let Fixture {
        reference,
        product,
        public,
    } = fixture::build()?;
    ensure!(
        public[0] == ReferenceScalar::ONE,
        "invalid synthetic Spend One slot"
    );
    let public: [ReferenceScalar; PUBLIC_FIELDS] = public[1..].try_into()?;

    // Domain-separated deterministic streams for this public synthetic test.
    let official_blinders = fixture_blinders(&[0x5c; 32]);
    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-spend")))]
    let product_blinders = fixture_blinders(&[0xc5; 32]);
    #[cfg(all(feature = "native-prove", not(feature = "wasm-prove-spend")))]
    let product_blinders = fixture_blinders(&C_PROVE_FIXTURE_SEED);
    #[cfg(feature = "wasm-prove-spend")]
    let product_blinders = fixture_blinders(&WASM_PROVE_FIXTURE_SEED);
    ensure!(
        official_blinders[0] != official_blinders[1]
            && product_blinders[0] != product_blinders[1]
            && official_blinders
                .iter()
                .all(|value| !product_blinders.contains(value)),
        "Spend fixture uses repeated proof blinders"
    );
    let [r_official, s_official] = official_blinders;
    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-spend")))]
    let [r_product, s_product] = product_blinders.map(product_scalar);
    let official_proof = groth16::create_proof(reference, &official_params, r_official, s_official)
        .context("official Sapling Spend proof creation")?;
    drop(official_params);
    let mut official_wire = Vec::with_capacity(PROOF_BYTES);
    official_proof.write(&mut official_wire)?;
    let official_wire: [u8; PROOF_BYTES] = official_wire
        .try_into()
        .map_err(|_| anyhow!("official Sapling Spend proof length"))?;

    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-spend")))]
    let (product_wire, product_public) = {
        let (product_proof, product_public) = prove_spend_under_ceremony_params_with_randomness(
            product_params,
            &product,
            DEPTH,
            &r_product,
            &s_product,
        )
        .map_err(|error| anyhow!("product Sapling Spend proof creation: {error:?}"))?;
        let product_wire = ZcashProofBytes::encode(&product_proof)
            .map_err(|error| anyhow!("product encode: {error:?}"))?;
        (product_wire, product_public)
    };
    #[cfg(all(feature = "native-prove", not(feature = "wasm-prove-spend")))]
    let (product_wire, product_public_le) = {
        drop(product_params);
        sapling_native_verify::prove_spend(&loaded.bytes, &product, &C_PROVE_FIXTURE_SEED)?
    };
    #[cfg(all(feature = "wasm-prove-spend", not(feature = "prepared-reuse")))]
    let (product_wire, product_public_le) = {
        drop(product_params);
        wasm_prove::prove(&loaded.bytes, product, &WASM_PROVE_FIXTURE_SEED)?
    };
    #[cfg(feature = "prepared-reuse")]
    let (product_wire, product_public_le) = {
        drop(product_params);
        let c_proofs = sapling_native_verify::prove_spend_repeated(
            &loaded.bytes, &product, &C_PROVE_FIXTURE_SEED,
        )?;
        let wasm_proofs = wasm_prove::prove_repeated(&loaded.bytes, product, &WASM_PROVE_FIXTURE_SEED)?;
        let expected = public.map(|field| field.to_bytes());
        let proof_statements = [c_proofs[0], c_proofs[1], wasm_proofs[0], wasm_proofs[1]];
        for (index, (wire, limbs)) in proof_statements.iter().enumerate() {
            ensure!(
                *limbs == expected,
                "prepared Spend proof public inputs differ from fixture"
            );
            ensure!(
                *wire != official_wire
                    && proof_statements[..index].iter().all(|(other, _)| other != wire),
                "prepared Spend proof reused fixture randomness"
            );
            verify_proof_wire("repeated", wire, &official_key, &product_key, public)?;
        }
        wasm_proofs[0]
    };
    ensure!(
        official_wire != product_wire,
        "Spend fixture proofs must be distinct"
    );

    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-spend")))]
    {
        ensure!(
            product_public.len() == PUBLIC_FIELDS,
            "wrong product Spend public input count"
        );
        for ((label, expected), actual) in INPUT_LABELS[1..].iter().zip(public).zip(product_public) {
            let mut bytes = [0; 32];
            actual.to_bytes_le(&mut bytes);
            ensure!(
                bytes == expected.to_bytes(),
                "product Spend input mismatch at {label}"
            );
        }
    }
    #[cfg(all(feature = "native-prove", not(feature = "wasm-prove-spend")))]
    let producer = "native C";
    #[cfg(feature = "wasm-prove-spend")]
    let producer = "WASM";
    #[cfg(any(feature = "native-prove", feature = "wasm-prove-spend"))]
    for ((label, expected), actual) in INPUT_LABELS[1..].iter().zip(public).zip(product_public_le) {
        ensure!(
            actual == expected.to_bytes(),
            "{producer} Spend input mismatch at {label}"
        );
    }
    println!("Matched 7 canonical Sapling Spend public inputs");

    verify_proof_wire(
        "official",
        &official_wire,
        &official_key,
        &product_key,
        public,
    )?;
    #[cfg(not(feature = "prepared-reuse"))]
    verify_proof_wire(
        "product",
        &product_wire,
        &official_key,
        &product_key,
        public,
    )?;
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Rejected altered Sapling Spend anchor with both verifiers for both proofs");
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Verified Sapling Spend ceremony interoperability");
    #[cfg(all(
        feature = "native-verify",
        not(any(feature = "published-bridges", feature = "wasm-prove-spend"))
    ))]
    sapling_native_verify::verify_spend(
        &loaded.bytes,
        &official_wire,
        &product_wire,
        &public.map(|field| field.to_bytes()),
    )?;
    #[cfg(all(
        feature = "wasm-verify",
        not(any(feature = "published-bridges", feature = "wasm-prove-spend"))
    ))]
    wasm_verify::verify(
        &loaded.bytes,
        &official_wire,
        &product_wire,
        &public.map(|field| field.to_bytes()),
    )?;
    #[cfg(all(
        feature = "published-bridges",
        not(any(feature = "published-lean", feature = "wasm-prove-spend"))
    ))]
    {
        let public_le = public.map(|field| field.to_bytes());
        sapling_native_verify::verify_published_spend(
            &loaded.bytes,
            &official_wire,
            &product_wire,
            &public_le,
        )?;
        wasm_verify::verify_published(&loaded.bytes, &official_wire, &product_wire, &public_le)?;
    }
    #[cfg(all(feature = "published-lean", not(feature = "wasm-prove-spend")))]
    {
        let inputs = &public.map(|field| field.to_bytes());
        sapling_native_verify::published_lean::verify(&loaded.bytes, &official_wire, &product_wire, inputs)?;
        wasm_verify::verify_published_lean(&loaded.bytes, &official_wire, &product_wire, inputs)?;
    }
    #[cfg(all(feature = "native-prove", not(feature = "wasm-prove-spend")))]
    println!("Created a 192-byte Sapling Spend proof through native C ABI and cross-verified it with 224 public input bytes");
    #[cfg(all(feature = "wasm-prove-spend", not(feature = "prepared-reuse")))]
    println!("Created a 192-byte Sapling Spend proof through WASM and cross-verified it with 224 public input bytes");
    #[cfg(all(feature = "published-loader", not(feature = "prepared-reuse")))]
    println!("Validated published Sapling Spend parameter tables and verified both proofs with the lean key");
    #[cfg(feature = "prepared-reuse")]
    {
        println!("Verified two 192-byte Sapling Spend proofs with 224 public input bytes from one authenticated native C owner");
        println!("Verified two 192-byte Sapling Spend proofs with 224 public input bytes from one authenticated generated WASM owner and checked its release");
        println!("Verified all four Sapling Spend proofs with official and lean verifiers and rejected the changed canonical anchor");
    }
    Ok(())
}
