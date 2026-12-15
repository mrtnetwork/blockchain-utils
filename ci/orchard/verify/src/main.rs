use std::{collections::BTreeSet, env, fs, path::Path, slice};

use anyhow::{anyhow, ensure, Context, Result};
use bu_halo2::orchard_halo2::{
    bridge::{self, CIRCUIT_K, INSTANCE_BLOB_LEN, PROOF_LEN},
    crypto_context::DefaultCryptoContext,
    field::PallasFp,
    orchard::verifier::{DefaultOrchardVerifier, OrchardBatchVerifyProofInputs},
};
use group::{ff::PrimeField, GroupEncoding};
use orchard::{
    bundle::{BundleVersion, Flags},
    circuit::{Instance, OrchardCircuitVersion, VerifyingKey},
    note::{ExtractedNoteCommitment, Nullifier},
    value::ValueCommitment,
    Anchor, Proof,
};
use pasta_curves::{
    arithmetic::{Coordinates, CurveAffine},
    pallas,
};
use sha2::{Digest, Sha256};

#[cfg(any(feature = "native-fixed-verify", feature = "historical-transports"))]
mod native_fixed;
#[cfg(any(feature = "native-fixed-verify", feature = "historical-transports"))]
mod native_fixed_ffi;
#[cfg(any(feature = "wasm-fixed-verify", feature = "historical-transports"))]
mod wasm_fixed;
#[cfg(feature = "historical-transports")]
mod historical_transports;

struct Case {
    name: &'static str,
    file: &'static str,
    flags: &'static [u8],
    sha256: &'static str,
}

const CASES: [Case; 4] = [
    Case {
        name: "fixed",
        file: "circuit_proof_test_case_fixed.bin",
        flags: &[1, 1],
        sha256: "628b03e73f5533e3a21103d8c041414191f56b2b3a3affe468adfe92e99ae468",
    },
    Case {
        name: "nu6_3_cross_address_enabled",
        file: "circuit_proof_test_case_post_nu6_3.bin",
        flags: &[1, 1, 0],
        sha256: "3be9c159e5f238566a814b5446716b31bade2c1fd82c45ee8582ddf500df165a",
    },
    Case {
        name: "nu6_3_cross_address_disabled",
        file: "circuit_proof_test_case_post_nu6_3_restricted.bin",
        flags: &[1, 1, 1],
        sha256: "994492e214928e03456767c7c1ee7359d161f00a54d4ecb4ad55883968600c72",
    },
    Case {
        name: "historical_pre_nu6_2",
        file: "circuit_proof_test_case_insecure.bin",
        flags: &[1, 1],
        sha256: "40347437e6bf604f51af059ee7d560ee893507c2ba35b61e3dd0db5ec1358662",
    },
];

struct Fixture {
    name: &'static str,
    reference_instance: Instance,
    product_columns: Vec<Vec<PallasFp>>,
    proof: Vec<u8>,
    #[cfg(any(
        feature = "native-fixed-verify",
        feature = "wasm-fixed-verify",
        feature = "historical-transports"
    ))]
    instance_wire: [u8; INSTANCE_BLOB_LEN],
}

fn coordinates(
    encoded: &[u8; 32],
    name: &str,
    allow_identity: bool,
) -> Result<([u8; 32], [u8; 32])> {
    let point = Option::<pallas::Affine>::from(pallas::Affine::from_bytes(encoded))
        .with_context(|| format!("invalid compressed {name}"))?;
    ensure!(
        point.to_bytes() == *encoded,
        "noncanonical compressed {name}"
    );
    if let Some(coords) = Option::<Coordinates<pallas::Affine>>::from(point.coordinates()) {
        return Ok((coords.x().to_repr(), coords.y().to_repr()));
    }
    ensure!(allow_identity, "identity {name}");
    Ok(([0; 32], [0; 32]))
}

fn load_fixture(fixture_dir: &Path, case: &Case, wire_version: u32) -> Result<Fixture> {
    const PUBLIC_FIELDS_LEN: usize = 5 * 32;
    let bytes =
        fs::read(fixture_dir.join(case.file)).with_context(|| format!("read {}", case.file))?;
    let proof_offset = PUBLIC_FIELDS_LEN + case.flags.len();
    ensure!(
        bytes.len() == proof_offset + PROOF_LEN,
        "wrong fixture length"
    );
    ensure!(
        format!("{:x}", Sha256::digest(&bytes)) == case.sha256,
        "wrong fixture SHA-256"
    );
    let (fields, rest) = bytes.split_at(PUBLIC_FIELDS_LEN);
    let (flags, proof) = rest.split_at(case.flags.len());
    ensure!(flags == case.flags, "wrong fixture flags");
    let [anchor, cv, nf, rk, cmx] = <[[u8; 32]; 5]>::try_from(fields.as_chunks::<32>().0)?;

    // NU6.3 fixtures store the circuit's disable bit. Orchard's Flags expects
    // an enable bit, which Ironwood can express in both directions.
    let (bundle_version, disable_cross_address, flag_byte) = match (wire_version, flags) {
        (0 | 1, [1, 1]) => (BundleVersion::orchard_v2(), false, 0b011),
        (2, [1, 1, disabled @ (0 | 1)]) => {
            let disabled = *disabled == 1;
            (
                BundleVersion::ironwood_v3(),
                disabled,
                0b011 | (u8::from(!disabled) << 2),
            )
        }
        _ => return Err(anyhow!("unexpected circuit version or flag encoding")),
    };
    let flags =
        Flags::from_byte(flag_byte, bundle_version).context("noncanonical Orchard flags")?;
    ensure!(
        flags.spends_enabled() && flags.outputs_enabled(),
        "wrong spend or output flags"
    );
    ensure!(
        flags.cross_address_enabled() != disable_cross_address,
        "wrong cross-address polarity"
    );

    let (cv_x, cv_y) = coordinates(&cv, "value commitment", true)?;
    let (rk_x, rk_y) = coordinates(&rk, "randomized key", false)?;
    let reference_instance = Instance::from_parts(
        Option::from(Anchor::from_bytes(anchor)).context("invalid anchor")?,
        Option::from(ValueCommitment::from_bytes(&cv)).context("invalid value commitment")?,
        Option::from(Nullifier::from_bytes(&nf)).context("invalid nullifier")?,
        rk.try_into()
            .map_err(|error| anyhow!("invalid randomized key: {error:?}"))?,
        Option::from(ExtractedNoteCommitment::from_bytes(&cmx))
            .context("invalid output commitment")?,
        flags,
    )
    .context("invalid Orchard instance")?;
    let limbs = [
        anchor,
        cv_x,
        cv_y,
        nf,
        rk_x,
        rk_y,
        cmx,
        pallas::Base::from(u64::from(flags.spends_enabled())).to_repr(),
        pallas::Base::from(u64::from(flags.outputs_enabled())).to_repr(),
        pallas::Base::from(u64::from(disable_cross_address)).to_repr(),
    ];
    let wire: [u8; INSTANCE_BLOB_LEN] = limbs.as_flattened().try_into()?;
    let version = bridge::parse_version(wire_version).map_err(|error| anyhow!("{error:?}"))?;
    let columns = bridge::parse_instances(&wire, version, disable_cross_address)
        .map_err(|error| anyhow!("product instance parser: {error:?}"))?;
    let [column] = columns.as_slice() else {
        return Err(anyhow!("expected one action"));
    };
    ensure!(
        column.iter().map(PallasFp::to_le_bytes).eq(limbs),
        "product instance limbs differ"
    );
    Ok(Fixture {
        name: case.name,
        reference_instance,
        product_columns: columns,
        proof: proof.to_vec(),
        #[cfg(any(
        feature = "native-fixed-verify",
        feature = "wasm-fixed-verify",
        feature = "historical-transports"
    ))]
        instance_wire: wire,
    })
}

fn verify_cases(
    reference_version: OrchardCircuitVersion,
    wire_version: u32,
    fixtures: Vec<Fixture>,
    accepted: &mut BTreeSet<&'static str>,
) -> Result<()> {
    let reference = VerifyingKey::build(reference_version);
    let product_version =
        bridge::parse_version(wire_version).map_err(|error| anyhow!("{error:?}"))?;
    let product = DefaultOrchardVerifier::build(&DefaultCryptoContext, product_version, CIRCUIT_K)
        .map_err(|error| anyhow!("build product verifier: {error:?}"))?;

    for fixture in fixtures {
        Proof::new(fixture.proof.clone())
            .verify(&reference, slice::from_ref(&fixture.reference_instance))
            .with_context(|| format!("official verification failed for {}", fixture.name))?;
        let verified = product
            .verify_orchard_proof(&OrchardBatchVerifyProofInputs {
                proof_bytes: fixture.proof,
                instances: fixture
                    .product_columns
                    .into_iter()
                    .map(|column| vec![column])
                    .collect(),
            })
            .map_err(|error| {
                anyhow!(
                    "product verification failed for {}: {error:?}",
                    fixture.name
                )
            })?;
        ensure!(verified, "product rejected {}", fixture.name);
        ensure!(
            accepted.insert(fixture.name),
            "duplicate fixture {}",
            fixture.name
        );
        println!("Verified Orchard fixture {}", fixture.name);
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let manifest = args
        .next()
        .context("supply the pinned Orchard Cargo.toml from cargo metadata")?;
    ensure!(args.next().is_none(), "expected one Orchard manifest path");
    let manifest = Path::new(&manifest);
    ensure!(
        manifest.is_file()
            && manifest
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
    );
    let fixture_dir = manifest
        .parent()
        .context("invalid Orchard manifest path")?
        .join("src/circuit_data");
    ensure!(CIRCUIT_K == 11 && PROOF_LEN == 4992 && INSTANCE_BLOB_LEN == 320);

    let [fixed_case, nu6_3_enabled, nu6_3_disabled, historical_case] = &CASES;
    let fixed = load_fixture(&fixture_dir, fixed_case, 1).context(fixed_case.name)?;
    #[cfg(any(feature = "native-fixed-verify", feature = "wasm-fixed-verify"))]
    let (fixed_proof, fixed_instance) = (fixed.proof.clone(), fixed.instance_wire);
    let nu6_3 = [nu6_3_enabled, nu6_3_disabled]
        .into_iter()
        .map(|case| load_fixture(&fixture_dir, case, 2).context(case.name))
        .collect::<Result<Vec<_>>>()?;
    let historical =
        load_fixture(&fixture_dir, historical_case, 0).context(historical_case.name)?;
    #[cfg(feature = "historical-transports")]
    let (historical_proof, historical_instance) = (historical.proof.clone(), historical.instance_wire);
    let mut accepted = BTreeSet::new();
    verify_cases(
        OrchardCircuitVersion::FixedPostNu6_2,
        1,
        vec![fixed],
        &mut accepted,
    )?;
    verify_cases(OrchardCircuitVersion::PostNu6_3, 2, nu6_3, &mut accepted)?;
    verify_cases(
        OrchardCircuitVersion::InsecurePreNu6_2,
        0,
        vec![historical],
        &mut accepted,
    )?;
    ensure!(CASES.iter().all(|case| accepted.contains(case.name)) && accepted.len() == CASES.len());
    println!("Verified 4 pinned Orchard proofs with official and product verifiers");
    #[cfg(feature = "native-fixed-verify")]
    {
        native_fixed::verify(&fixed_proof, &fixed_instance)?;
        println!("Verified pinned fixed Orchard proof and input guards through native C ABI");
    }
    #[cfg(feature = "wasm-fixed-verify")]
    {
        wasm_fixed::verify(&fixed_proof, &fixed_instance)?;
        println!("{}", wasm_fixed::MARKER);
    }
    #[cfg(feature = "historical-transports")]
    historical_transports::verify(&historical_proof, &historical_instance)?;
    Ok(())
}
