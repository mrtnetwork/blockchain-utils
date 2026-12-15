use std::{env, fs::File, io::Read, path::Path};

use anyhow::{anyhow, ensure, Context, Result};
use bls12_381::{Bls12, Scalar as ReferenceScalar};
use bu_core::{encoding::hex::decode, rng::ChaCha20Rng};
#[cfg(not(any(feature = "native-prove", feature = "wasm-prove-output")))]
use bu_curves::curve::bls::Scalar as ProductScalar;
use bu_groth16::groth16::{Groth16Error, VerifyingKey as ProductVerifyingKey, ZcashProofBytes};
#[cfg(not(any(feature = "native-prove", feature = "wasm-prove-output")))]
use bu_zcash::sapling::prove_output_under_ceremony_params_with_randomness;
#[cfg(not(feature = "published-loader"))]
use bu_zcash::sapling::load_parameters;
#[cfg(feature = "published-loader")]
use bu_zcash::sapling::{load_published_parameters, SaplingParameterKind};
use bu_zcash::sapling::{verify_output, OutputPublicInputs, OutputWitness};
use group::{ff::Field, GroupEncoding};
use sapling_crypto::{
    circuit::{Output, ValueCommitmentOpening},
    value::NoteValue,
    zip32::ExtendedSpendingKey,
};

#[cfg(feature = "published-loader")]
#[path = "../../published_loader.rs"]
mod published_loader;

#[cfg(all(
    any(feature = "wasm-verify", feature = "published-bridges"),
    not(feature = "wasm-prove-output")
))]
#[path = "../../wasm-verify/bridge.rs"]
mod wasm_verify;

#[cfg(feature = "wasm-prove-output")]
#[path = "../../wasm-verify/prove_output.rs"]
mod wasm_prove;

const PARAMETER_BYTES: usize = 3_592_860;
#[cfg(not(feature = "published-loader"))]
const PARAMETER_BLAKE2B_512: &str = "657e3d38dbb5cb5e7dd2970e8b03d69b4787dd907285b5a7f0790dcc8072f60bf593b32cc2d1c030e00ff5ae64bf84c5c3beb84ddc841d48264b4a171744d028";
const PROOF_BYTES: usize = 192;
#[cfg(any(not(feature = "wasm-prove-output"), feature = "prepared-reuse"))]
const PRODUCT_FIXTURE_SEED: [u8; 32] = [0x91; 32];
#[cfg(feature = "wasm-prove-output")]
const WASM_FIXTURE_SEED: [u8; 32] = [0x73; 32];

const DIVERSIFIER: &str = "d8621b981cf300e9d4cc89";
const G_D: &str = "3f75693af108609069d610a8445cc1bf0114817441ee9c7eb185a09aa84cb9c6";
const PK_D: &str = "c9caf24d58de249f97323c53f179b761979a470d003cd355d34a34272b824402";
const PUBLIC_INPUTS: [&str; 5] = [
    "8657457eb88bad32727c8caa5d2b1cdf74e91af219f6a0b38cda2f87a677ce46", // cv.u
    "bf23bf19aba38a44cf7516078b509847243e4a9305b5b269091db551be43a547", // cv.v
    "9f45705354c7f45fde3619b6692b998788fe59091f1fa1b3eb1b53514cf8e24f", // epk.u
    "112f17f0e106625b79337dfbaabe87aa58932bdfe8441875ea523cca0da6025b", // epk.v
    "79642f48492d0e032c53ef26269c30b466a346aa4ce9685ddc73b90e3fe47310", // cm.u
];

fn decoded<const N: usize>(fixture_hex: &str) -> [u8; N] {
    decode(fixture_hex)
        .expect("fixture hex")
        .try_into()
        .expect("fixture width")
}

fn read_parameters(path: &Path) -> Result<Vec<u8>> {
    let mut parameters = Vec::with_capacity(PARAMETER_BYTES);
    File::open(path)
        .context("open Sapling Output parameters")?
        .take(PARAMETER_BYTES as u64 + 1)
        .read_to_end(&mut parameters)
        .context("read bounded Sapling Output parameters")?;
    ensure!(
        parameters.len() == PARAMETER_BYTES,
        "Sapling Output parameter length mismatch"
    );
    #[cfg(not(feature = "published-loader"))]
    ensure!(
        blake2b_simd::blake2b(&parameters).to_hex().as_str() == PARAMETER_BLAKE2B_512,
        "Sapling Output parameter digest mismatch"
    );
    Ok(parameters)
}

fn fixture() -> Result<(Output, OutputWitness)> {
    let key_seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let key = ExtendedSpendingKey::master(&key_seed).context("synthetic ZIP32 master key")?;
    let (_, address) = key.default_address();
    let g_d = address
        .diversifier()
        .g_d()
        .context("synthetic address diversifier")?
        .to_bytes();
    let pk_d = address.pk_d().inner().to_bytes();
    ensure!(
        address.diversifier().0 == decoded::<11>(DIVERSIFIER)
            && g_d == decoded::<32>(G_D)
            && pk_d == decoded::<32>(PK_D),
        "synthetic ZIP32 address differs from the synthesis fixture"
    );

    // These keys and coins belong exclusively to the public synthetic fixture.
    let value = 42_195_217;
    let rcv = fixture_jubjub_scalar(0x42, 0x06);
    let rcm = fixture_jubjub_scalar(0x35, 0x02);
    let esk = fixture_jubjub_scalar(0x8a, 0x08);
    let official = Output {
        value_commitment_opening: Some(ValueCommitmentOpening {
            value: NoteValue::from_raw(value),
            randomness: rcv,
        }),
        payment_address: Some(address),
        commitment_randomness: Some(rcm),
        esk: Some(esk),
    };
    let product = OutputWitness {
        value,
        g_d,
        pk_d,
        rcv: rcv.to_bytes(),
        rcm: rcm.to_bytes(),
        esk: esk.to_bytes(),
    };
    Ok((official, product))
}

fn fixture_jubjub_scalar(fill: u8, high: u8) -> jubjub::Fr {
    let mut bytes = [fill; 32];
    bytes[31] = high;
    Option::from(jubjub::Fr::from_bytes(&bytes)).expect("canonical synthetic Jubjub scalar")
}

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

fn official_scalars(inputs: [[u8; 32]; 5]) -> Result<[ReferenceScalar; 5]> {
    let mut scalars = [ReferenceScalar::ZERO; 5];
    for (scalar, bytes) in scalars.iter_mut().zip(inputs) {
        *scalar =
            Option::from(ReferenceScalar::from_bytes(&bytes)).context("canonical fixture Fr")?;
    }
    Ok(scalars)
}

fn product_inputs([cv_u, cv_v, epk_u, epk_v, cm_u]: [[u8; 32]; 5]) -> OutputPublicInputs {
    OutputPublicInputs {
        cv_u,
        cv_v,
        epk_u,
        epk_v,
        cm_u,
    }
}

fn verify_proof_wire(
    writer: &str,
    wire: &[u8; PROOF_BYTES],
    official_key: &groth16::PreparedVerifyingKey<Bls12>,
    product_key: &ProductVerifyingKey,
    public_le: [[u8; 32]; 5],
) -> Result<()> {
    let mut reader = &wire[..];
    let official = groth16::Proof::<Bls12>::read(&mut reader)
        .with_context(|| format!("official decode of {writer} proof"))?;
    let mut official_roundtrip = Vec::new();
    official.write(&mut official_roundtrip)?;
    ensure!(
        reader.is_empty() && official_roundtrip == wire,
        "official canonical 192-byte {writer} proof round-trip"
    );
    let product = ZcashProofBytes::decode(wire)
        .map_err(|error| anyhow!("product decode of {writer} proof: {error:?}"))?;
    ensure!(
        ZcashProofBytes::encode(&product)
            .map_err(|error| anyhow!("product re-encode: {error:?}"))?
            == *wire,
        "product canonical 192-byte {writer} proof round-trip"
    );

    let official_public = official_scalars(public_le)?;
    groth16::verify_proof(official_key, &official, &official_public)
        .with_context(|| format!("official verification of {writer} proof"))?;
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Verified 192-byte {writer} Sapling Output proof with official verifier");

    verify_output(product_key, wire, &product_inputs(public_le))
        .map_err(|error| anyhow!("product verification of {writer} proof: {error:?}"))?;
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Verified 192-byte {writer} Sapling Output proof with product verifier");

    let mut changed_public = official_public;
    changed_public[4] += ReferenceScalar::ONE;
    ensure!(
        groth16::verify_proof(official_key, &official, &changed_public).is_err(),
        "official verifier accepted altered cm.u for {writer} proof"
    );
    let changed_le = changed_public.map(|scalar| scalar.to_bytes());
    ensure!(
        verify_output(product_key, wire, &product_inputs(changed_le))
            == Err(Groth16Error::VerificationFailed),
        "product verifier did not reject altered cm.u for {writer} proof"
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .context("supply the Sapling Output parameter file path")?;
    ensure!(args.next().is_none(), "expected one parameter file path");
    let parameters = read_parameters(Path::new(&path))?;
    #[cfg(feature = "published-loader")]
    let native_params = load_published_parameters(&parameters, SaplingParameterKind::Output)
        .map_err(|error| anyhow!("published Sapling Output parameter decode: {error:?}"))?;
    println!("Authenticated Sapling Output ceremony parameters");

    // Both checked decoders see the same authenticated buffer, including the
    // trailing ceremony transcript covered by the published digest.
    let official_params = groth16::Parameters::<Bls12>::read(parameters.as_slice(), true)
        .context("official Sapling Output parameter decode")?;
    #[cfg(not(feature = "published-loader"))]
    let native_params = load_parameters(&parameters, true)
        .map_err(|error| anyhow!("product Sapling Output parameter decode: {error:?}"))?;
    let official_key = groth16::prepare_verifying_key(&official_params.vk);
    #[cfg(not(feature = "published-loader"))]
    let native_key = native_params.verifying_key();
    #[cfg(feature = "published-loader")]
    let native_key = {
        let official_counts = [
            official_params.vk.ic.len(),
            official_params.h.len(),
            official_params.l.len(),
            official_params.a.len(),
            official_params.b_g1.len(),
            official_params.b_g2.len(),
        ];
        ensure!(
            official_counts[..3] == [6, 8_191, 7_821] && official_counts[4] == official_counts[5],
            "unexpected official Sapling Output table lengths: {official_counts:?}"
        );
        let loaded_counts = [
            native_params.vk.ic.len(),
            native_params.h.len(),
            native_params.l.len(),
            native_params.a.len(),
            native_params.b_g1.len(),
            native_params.b_g2.len(),
        ];
        ensure!(
            loaded_counts == official_counts,
            "published Sapling Output table lengths {loaded_counts:?} differ from official {official_counts:?}"
        );
        published_loader::lean_key(&parameters, SaplingParameterKind::Output, &native_params)?
    };

    let (official_witness, native_witness) = fixture()?;
    let official_blinders = fixture_blinders(&[0x37; 32]);
    #[cfg(not(feature = "wasm-prove-output"))]
    let product_blinders = fixture_blinders(&PRODUCT_FIXTURE_SEED);
    #[cfg(feature = "wasm-prove-output")]
    let product_blinders = fixture_blinders(&WASM_FIXTURE_SEED);
    ensure!(
        official_blinders[0] != official_blinders[1]
            && product_blinders[0] != product_blinders[1]
            && official_blinders
                .iter()
                .all(|scalar| !product_blinders.contains(scalar)),
        "fixture uses repeated proof blinders"
    );
    let [r_official, s_official] = official_blinders;
    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-output")))]
    let [r_product, s_product] = product_blinders.map(|scalar| {
        ProductScalar::from_bytes_le(&scalar.to_bytes()).expect("canonical fixture blinder")
    });
    let official_proof =
        groth16::create_proof(official_witness, &official_params, r_official, s_official)
            .context("official Sapling Output proof creation")?;
    #[cfg(any(feature = "published-bridges", feature = "wasm-prove-output"))]
    drop(official_params);
    let mut official_wire = Vec::with_capacity(PROOF_BYTES);
    official_proof.write(&mut official_wire)?;
    let official_wire: [u8; PROOF_BYTES] = official_wire
        .try_into()
        .map_err(|_| anyhow!("official proof length"))?;

    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-output")))]
    let (native_wire, native_public) = {
        let (native_proof, native_public) = prove_output_under_ceremony_params_with_randomness(
            native_params,
            &native_witness,
            &r_product,
            &s_product,
        )
        .map_err(|error| anyhow!("product Sapling Output proof creation: {error:?}"))?;
        let wire: [u8; PROOF_BYTES] = ZcashProofBytes::encode(&native_proof)
            .map_err(|error| anyhow!("product encode: {error:?}"))?;
        (wire, native_public)
    };
    #[cfg(all(feature = "native-prove", not(feature = "wasm-prove-output")))]
    let (native_wire, native_public_le) = {
        drop(native_params);
        sapling_native_verify::prove_output(&parameters, &native_witness, &PRODUCT_FIXTURE_SEED)?
    };
    #[cfg(all(feature = "wasm-prove-output", not(feature = "prepared-reuse")))]
    let (native_wire, native_public_le) = {
        drop(native_params);
        wasm_prove::prove(&parameters, native_witness, &WASM_FIXTURE_SEED)?
    };
    #[cfg(feature = "prepared-reuse")]
    let (native_wire, native_public_le) = {
        drop(native_params);
        let c_proofs = sapling_native_verify::prove_output_repeated(
            &parameters, &native_witness, &PRODUCT_FIXTURE_SEED,
        )?;
        let wasm_proofs = wasm_prove::prove_repeated(&parameters, native_witness, &WASM_FIXTURE_SEED)?;
        let expected = PUBLIC_INPUTS.map(decoded::<32>);
        let proof_statements = [c_proofs[0], c_proofs[1], wasm_proofs[0], wasm_proofs[1]];
        for (index, (wire, limbs)) in proof_statements.iter().enumerate() {
            ensure!(
                *limbs == expected,
                "prepared Output proof public inputs differ from fixture"
            );
            ensure!(
                *wire != official_wire
                    && proof_statements[..index].iter().all(|(other, _)| other != wire),
                "prepared Output proof reused fixture randomness"
            );
            verify_proof_wire("repeated", wire, &official_key, &native_key, expected)?;
        }
        wasm_proofs[0]
    };
    ensure!(
        official_wire != native_wire,
        "fixture proofs must be distinct"
    );

    let public_le = PUBLIC_INPUTS.map(decoded::<32>);
    #[cfg(not(any(feature = "native-prove", feature = "wasm-prove-output")))]
    let matched_public = native_public
        .iter()
        .map(|scalar| {
            let mut bytes = [0; 32];
            scalar.to_bytes_le(&mut bytes);
            bytes
        })
        .eq(public_le);
    #[cfg(any(feature = "native-prove", feature = "wasm-prove-output"))]
    let matched_public = native_public_le == public_le;
    ensure!(
        matched_public,
        "product public inputs differ from the five ordered synthesis fixture fields"
    );
    println!("Matched 5 canonical Sapling Output public inputs");

    verify_proof_wire(
        "official",
        &official_wire,
        &official_key,
        &native_key,
        public_le,
    )?;
    #[cfg(not(feature = "prepared-reuse"))]
    verify_proof_wire(
        "product",
        &native_wire,
        &official_key,
        &native_key,
        public_le,
    )?;
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Rejected altered Sapling Output public input with both verifiers for both proofs");
    #[cfg(not(feature = "prepared-reuse"))]
    println!("Verified Sapling Output ceremony interoperability");
    #[cfg(all(
        feature = "native-verify",
        not(any(feature = "published-bridges", feature = "wasm-prove-output"))
    ))]
    sapling_native_verify::verify_output(&parameters, &official_wire, &native_wire, &public_le)?;
    #[cfg(all(
        feature = "wasm-verify",
        not(any(feature = "published-bridges", feature = "wasm-prove-output"))
    ))]
    wasm_verify::verify(&parameters, &official_wire, &native_wire, &public_le)?;
    #[cfg(all(
        feature = "published-bridges",
        not(any(feature = "published-lean", feature = "wasm-prove-output"))
    ))]
    {
        sapling_native_verify::verify_published_output(
            &parameters,
            &official_wire,
            &native_wire,
            &public_le,
        )?;
        wasm_verify::verify_published(&parameters, &official_wire, &native_wire, &public_le)?;
    }
    #[cfg(all(feature = "published-lean", not(feature = "wasm-prove-output")))]
    {
        let inputs = &public_le;
        sapling_native_verify::published_lean::verify(&parameters, &official_wire, &native_wire, inputs)?;
        wasm_verify::verify_published_lean(&parameters, &official_wire, &native_wire, inputs)?;
    }
    #[cfg(all(feature = "native-prove", not(feature = "wasm-prove-output")))]
    println!("Created a 192-byte Sapling Output proof through native C ABI and cross-verified it with 160 public input bytes");
    #[cfg(all(feature = "wasm-prove-output", not(feature = "prepared-reuse")))]
    println!("Created a 192-byte Sapling Output proof through WASM and cross-verified it with 160 public input bytes");
    #[cfg(all(feature = "published-loader", not(feature = "prepared-reuse")))]
    println!("Validated published Sapling Output parameter tables and verified both proofs with the lean key");
    #[cfg(feature = "prepared-reuse")]
    {
        println!("Verified two 192-byte Sapling Output proofs with 160 public input bytes from one authenticated native C owner");
        println!("Verified two 192-byte Sapling Output proofs with 160 public input bytes from one authenticated generated WASM owner and checked its release");
        println!("Verified all four Sapling Output proofs with official and lean verifiers and rejected the changed canonical cm.u");
    }
    Ok(())
}
