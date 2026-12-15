#[cfg(feature = "native-prove")]
mod native_prove;
#[cfg(all(
    any(
        feature = "two-action-native",
        feature = "two-action-transports",
        feature = "authorized-bundle"
    ),
    not(any(feature = "native-c-prove", feature = "cross-address-native"))
))]
mod two_action;
#[cfg(feature = "two-action-transports")]
mod two_action_wasm;

use std::slice;

use anyhow::{anyhow, ensure, Context, Result};
#[cfg(not(feature = "native-prove"))]
use bu_halo2::orchard_halo2::{
    bridge::CIRCUIT_K, crypto_context::DefaultCryptoContext,
    orchard::verifier::DefaultOrchardVerifier,
};
use bu_halo2::orchard_halo2::{
    bridge::{self, INSTANCE_BLOB_LEN, PROOF_LEN},
    field::PallasFp,
    orchard::circuit::OrchardProtocolVersion,
    orchard::verifier::OrchardBatchVerifyProofInputs,
};
use group::{ff::PrimeField, GroupEncoding};
use halo2_proofs::plonk::Error as ReferenceProofError;
use incrementalmerkletree::{frontier::Frontier, Hashable};
use orchard::{
    builder::SpendInfo,
    bundle::{BundleVersion, Flags},
    circuit::{Circuit, Instance, OrchardCircuitVersion, ProvingKey},
    keys::{FullViewingKey, Scope, SpendValidatingKey, SpendingKey},
    note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
    Address, Anchor, Note, Proof,
};
use pasta_curves::{
    arithmetic::{Coordinates, CurveAffine},
    pallas,
};
use rand::{rngs::Xoshiro256PlusPlus, SeedableRng};

const WIRE_VERSION: u32 = 2;
// The C result mode keeps its reviewed restricted fixture if both features are enabled.
const CROSS_ADDRESS_ENABLED: bool = cfg!(all(
    feature = "cross-address-native",
    not(feature = "native-c-prove")
));
const DISABLE_CROSS_ADDRESS: bool = !CROSS_ADDRESS_ENABLED;
const POSITION: u32 = 5;
const REFERENCE_VERSION: OrchardCircuitVersion = OrchardCircuitVersion::PostNu6_3;

fn note(address: Address, value: u64, rho: Rho, seed: [u8; 32]) -> Result<Note> {
    let rseed =
        Option::from(RandomSeed::from_bytes(seed, &rho)).context("invalid fixture rseed")?;
    Option::from(Note::from_parts(
        address,
        NoteValue::from_raw(value),
        rho,
        rseed,
        NoteVersion::V2,
    ))
    .context("invalid fixture note")
}

fn membership(cmx: ExtractedNoteCommitment) -> Result<(Anchor, MerklePath)> {
    let mut frontier = Frontier::<MerkleHashOrchard, 32>::empty();
    for index in 0..POSITION {
        let leaf = pallas::Base::from(u64::from(index) + 37).to_repr();
        let leaf = Option::from(MerkleHashOrchard::from_bytes(&leaf))
            .context("invalid fixture prefix leaf")?;
        ensure!(frontier.append(leaf), "fixture prefix is full");
    }
    ensure!(
        frontier.append(MerkleHashOrchard::from_cmx(&cmx)),
        "fixture tree is full"
    );
    let anchor = Anchor::from(frontier.root());
    let path = frontier
        .witness(|address| Some(MerkleHashOrchard::empty_root(address.level())))
        .map_err(|_| anyhow!("fixture authentication path is incomplete"))?
        .context("fixture authentication path is missing")?;
    let path = MerklePath::from(path);
    ensure!(
        path.position() == POSITION && path.root(cmx) == anchor,
        "fixture path does not authenticate the consumed note"
    );
    Ok((anchor, path))
}

fn coordinates(encoded: &[u8; 32], name: &str) -> Result<([u8; 32], [u8; 32])> {
    let point = Option::<pallas::Affine>::from(pallas::Affine::from_bytes(encoded))
        .with_context(|| format!("invalid compressed {name}"))?;
    ensure!(
        point.to_bytes() == *encoded,
        "noncanonical compressed {name}"
    );
    let coords = Option::<Coordinates<pallas::Affine>>::from(point.coordinates())
        .with_context(|| format!("identity {name}"))?;
    Ok((coords.x().to_repr(), coords.y().to_repr()))
}

fn product_instances(
    limbs: &[[u8; 32]; 10],
    version: OrchardProtocolVersion,
) -> Result<Vec<Vec<Vec<PallasFp>>>> {
    let wire: &[u8; 320] = limbs.as_flattened().try_into()?;
    ensure!(wire.len() == INSTANCE_BLOB_LEN, "wrong instance wire width");
    let columns = bridge::parse_instances(wire, version, DISABLE_CROSS_ADDRESS)
        .map_err(|error| anyhow!("product instance parser: {error:?}"))?;
    let [column] = columns.as_slice() else {
        return Err(anyhow!("expected exactly one product action"));
    };
    let names = [
        "anchor",
        "cv.x",
        "cv.y",
        "nf",
        "rk.x",
        "rk.y",
        "cmx",
        "enable_spend",
        "enable_output",
        "disable_cross_address",
    ];
    ensure!(
        column.len() == names.len(),
        "wrong product instance row count"
    );
    for ((field, expected), name) in column.iter().zip(limbs).zip(names) {
        ensure!(
            field.to_le_bytes() == *expected,
            "different instance limb {name}"
        );
    }
    Ok(columns.into_iter().map(|column| vec![column]).collect())
}

fn main() -> Result<()> {
    #[cfg(all(
        any(feature = "two-action-native", feature = "two-action-transports"),
        not(any(feature = "native-c-prove", feature = "cross-address-native"))
    ))]
    if cfg!(any(feature = "two-action-native", feature = "two-action-transports")) {
        return two_action::run();
    }
    #[cfg(all(feature = "authorized-bundle", not(feature = "native-prove")))]
    if cfg!(feature = "authorized-bundle") {
        return two_action::authorized_bundle::run();
    }

    // These fixed inputs and RNG seed are for this synthetic Action.
    let spending_key = Option::<SpendingKey>::from(SpendingKey::from_bytes([0x35; 32]))
        .context("invalid fixture spending key")?;
    let fvk = FullViewingKey::from(&spending_key);
    let recipient = fvk.address_at(7u32, Scope::External);
    let rho = Option::from(Rho::from_bytes(&pallas::Base::from(29u64).to_repr()))
        .context("invalid spent-note rho")?;
    let spent = note(recipient, 91, rho, [0x59; 32])?;
    let nf = spent.nullifier(&fvk);
    let output_rho =
        Option::from(Rho::from_bytes(&nf.to_bytes())).context("invalid output-note rho")?;
    #[cfg(not(feature = "native-prove"))]
    let output_recipient = recipient;
    #[cfg(feature = "native-prove")]
    let (output_fvk, output_recipient) = if CROSS_ADDRESS_ENABLED {
        let output_key = Option::<SpendingKey>::from(SpendingKey::from_bytes([0x36; 32]))
            .context("invalid synthetic output spending key")?;
        let output_fvk = FullViewingKey::from(&output_key);
        let output_recipient = output_fvk.address_at(11u32, Scope::External);
        (output_fvk, output_recipient)
    } else {
        (fvk.clone(), recipient)
    };
    let output = note(output_recipient, 43, output_rho, [0x86; 32])?;
    let (anchor, path) = membership(spent.commitment().into())?;
    let cmx = ExtractedNoteCommitment::from(output.commitment());

    let alpha = pallas::Scalar::from(67u64);
    let rk = SpendValidatingKey::from(fvk.clone()).randomize(&alpha);
    let rcv = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(
        pallas::Scalar::from(73u64).to_repr(),
    ))
    .context("invalid fixture value commitment trapdoor")?;
    let cv = ValueCommitment::derive(spent.value() - output.value(), rcv.clone());
    // This exercises the post-NU6.3 Action circuit with Ironwood V3 selector
    // semantics on synthetic V2 notes. It does not construct a bundle.
    let flag_byte = if CROSS_ADDRESS_ENABLED { 0b111 } else { 0b011 };
    let ironwood_v3 = BundleVersion::ironwood_v3();
    let flags = Flags::from_byte(flag_byte, ironwood_v3).context("invalid fixture flags")?;
    ensure!(
        flags.spends_enabled()
            && flags.outputs_enabled()
            && flags.cross_address_enabled() == CROSS_ADDRESS_ENABLED
            && flags.to_byte(ironwood_v3) == Some(flag_byte),
        "wrong Ironwood V3 selector flags"
    );
    if CROSS_ADDRESS_ENABLED {
        ensure!(
            Flags::from_byte(flag_byte, BundleVersion::orchard_v3()).is_none(),
            "enabled fixture flags must be rejected for Orchard pool V3"
        );
    }

    let (cv_x, cv_y) = coordinates(&cv.to_bytes(), "value commitment")?;
    let (rk_x, rk_y) = coordinates(&rk.clone().into(), "randomized key")?;
    let enabled = pallas::Base::from(1u64).to_repr();
    let limbs = [
        anchor.to_bytes(),
        cv_x,
        cv_y,
        nf.to_bytes(),
        rk_x,
        rk_y,
        cmx.to_bytes(),
        enabled,
        enabled,
        pallas::Base::from(u64::from(DISABLE_CROSS_ADDRESS)).to_repr(),
    ];
    let product_version = bridge::parse_version(WIRE_VERSION)
        .map_err(|error| anyhow!("product wire version: {error:?}"))?;
    ensure!(
        product_version == OrchardProtocolVersion::V3,
        "wrong product circuit version"
    );
    let instances = product_instances(&limbs, product_version)?;

    let anchor_field = Option::<pallas::Base>::from(pallas::Base::from_repr(limbs[0]))
        .context("invalid fixture anchor")?;
    let changed_anchor = Anchor::from(anchor_field + pallas::Base::from(1u64));
    let mut changed_limbs = limbs;
    changed_limbs[0] = changed_anchor.to_bytes();
    ensure!(changed_limbs[0] != limbs[0], "changed anchor is unchanged");
    let changed_instances = product_instances(&changed_limbs, product_version)?;

    let reference_instance = Instance::from_parts(anchor, cv.clone(), nf, rk.clone(), cmx, flags)
        .context("invalid reference instance")?;
    let changed_reference_instance = Instance::from_parts(changed_anchor, cv, nf, rk, cmx, flags)
        .context("invalid changed reference instance")?;

    #[cfg(feature = "native-prove")]
    let (native_proof, product) = native_prove::prove(
        &native_prove::Fixture {
            spent: &spent,
            output: &output,
            fvk: &fvk,
            output_fvk: &output_fvk,
            path: &path,
            alpha,
            rcv: &rcv,
        },
        &limbs,
        product_version,
    )?;

    let spend = SpendInfo::new(fvk, spent, path).context("invalid fixture spend")?;
    let circuit = Circuit::from_action_context(spend, output, alpha, rcv, REFERENCE_VERSION)
        .context("invalid fixture Action")?;

    let reference_key = ProvingKey::build(REFERENCE_VERSION);
    let proof = Proof::create(
        &reference_key,
        &[circuit],
        slice::from_ref(&reference_instance),
        // Reproducible randomness for this public synthetic proof only.
        Xoshiro256PlusPlus::from_seed([0x78; 32]),
    )
    .context("official NU6.3 proof creation failed")?;
    let reference_verifier = reference_key.verifying_key();
    drop(reference_key);

    let proof_bytes = proof.as_ref();
    ensure!(
        proof_bytes.len() == 4992
            && proof_bytes.len() == PROOF_LEN
            && proof_bytes.len() == Proof::expected_proof_size(1),
        "wrong single-Action proof width"
    );
    proof
        .verify(&reference_verifier, slice::from_ref(&reference_instance))
        .context("official verifier rejected the NU6.3 proof")?;
    ensure!(
        matches!(
            proof.verify(
                &reference_verifier,
                slice::from_ref(&changed_reference_instance)
            ),
            Err(ReferenceProofError::ConstraintSystemFailure | ReferenceProofError::Opening)
        ),
        "official verifier did not reject the changed canonical anchor as a proof failure"
    );
    #[cfg(feature = "native-prove")]
    native_prove::verify_reference(
        &native_proof,
        &reference_verifier,
        &reference_instance,
        &changed_reference_instance,
    )?;
    drop(reference_verifier);

    #[cfg(not(feature = "native-prove"))]
    let product = DefaultOrchardVerifier::build(&DefaultCryptoContext, product_version, CIRCUIT_K)
        .map_err(|error| anyhow!("build product verifier: {error:?}"))?;
    ensure!(
        product
            .verify_orchard_proof(&OrchardBatchVerifyProofInputs {
                proof_bytes: proof_bytes.to_vec(),
                instances,
            })
            .map_err(|error| anyhow!("product NU6.3 verification: {error:?}"))?,
        "product verifier rejected the NU6.3 proof"
    );
    ensure!(
        !product
            .verify_orchard_proof(&OrchardBatchVerifyProofInputs {
                proof_bytes: proof_bytes.to_vec(),
                instances: changed_instances,
            })
            .map_err(|error| anyhow!("product changed-anchor verification: {error:?}"))?,
        "product verifier accepted the changed canonical anchor"
    );

    #[cfg(feature = "native-prove")]
    native_prove::verify_product(
        &native_proof,
        &product,
        &limbs,
        &changed_limbs,
        product_version,
    )?;

    if CROSS_ADDRESS_ENABLED {
        println!("Validated two distinct external recipients under the Ironwood V3 selector");
        println!("Matched 10 canonical Orchard NU6.3 instance limbs for one cross-address-enabled Action");
    } else {
        println!("Matched 10 canonical Orchard NU6.3 instance limbs for one restricted Action");
    }
    println!("Verified one 4,992-byte Orchard NU6.3 proof with official and product verifiers");
    println!("Rejected the Orchard NU6.3 proof with a changed canonical anchor");
    #[cfg(feature = "native-prove")]
    native_prove::print_markers();
    Ok(())
}
