#[cfg(any(feature = "native-c-prove", feature = "two-action-transports"))]
#[path = "native_c_result.rs"]
pub(super) mod native_c_result;

use std::{
    io::{Cursor, Write},
    slice,
};

use anyhow::{anyhow, ensure, Context, Result};
#[cfg(not(feature = "native-c-prove"))]
use bu_halo2::orchard_halo2::bridge::{PROOF_LEN, SEED_LEN};
#[cfg(feature = "native-c-prove")]
use bu_halo2::orchard_halo2::{bridge::CIRCUIT_K, crypto_context::DefaultCryptoContext};
use bu_halo2::orchard_halo2::{
    bridge::{self, CIRCUIT_BLOB_LEN},
    error::OrchardError,
    orchard::circuit::OrchardProtocolVersion,
    orchard::verifier::{DefaultOrchardVerifier, OrchardBatchVerifyProofInputs},
};
use group::{
    ff::{FromUniformBytes, PrimeField},
    Curve, Group, GroupEncoding,
};
use halo2_poseidon::{ConstantLength, Hash, P128Pow5T3};
use orchard::{
    circuit::{Instance, VerifyingKey},
    keys::{FullViewingKey, Scope},
    note::ExtractedNoteCommitment,
    tree::{MerkleHashOrchard, MerklePath},
    value::ValueCommitTrapdoor,
    Address, Anchor, Note, Proof,
};
use pasta_curves::{arithmetic::CurveExt, pallas};
use sinsemilla::CommitDomain;
use zcash_spec::PrfExpand;

use super::{coordinates, product_instances, ReferenceProofError, DISABLE_CROSS_ADDRESS, POSITION};

type InstanceLimbs = [[u8; 32]; 10];

pub(super) struct Fixture<'a> {
    pub spent: &'a Note,
    pub output: &'a Note,
    pub fvk: &'a FullViewingKey,
    pub output_fvk: &'a FullViewingKey,
    pub path: &'a MerklePath,
    pub alpha: pallas::Scalar,
    pub rcv: &'a ValueCommitTrapdoor,
}

fn le_bits(bytes: &[u8]) -> impl Iterator<Item = bool> + '_ {
    bytes
        .iter()
        .flat_map(|byte| (0..8).map(move |bit| ((byte >> bit) & 1) != 0))
}

fn point(encoded: &[u8; 32], name: &str) -> Result<pallas::Point> {
    let result = Option::<pallas::Point>::from(pallas::Point::from_bytes(encoded))
        .with_context(|| format!("invalid fixture {name}"))?;
    ensure!(
        result.to_bytes() == *encoded && !bool::from(result.is_identity()),
        "noncanonical or identity fixture {name}"
    );
    Ok(result)
}

fn affine(point: pallas::Point, name: &str) -> Result<([u8; 32], [u8; 32])> {
    coordinates(&point.to_affine().to_bytes(), name)
}

struct NoteCommitment {
    rho: pallas::Base,
    psi: pallas::Base,
    rcm: pallas::Scalar,
    point: pallas::Point,
}

impl NoteCommitment {
    fn derive(note: &Note, gd: &[u8; 32], pkd: &[u8; 32]) -> Result<Self> {
        let rho_bytes = note.rho().to_bytes();
        let rho =
            Option::from(pallas::Base::from_repr(rho_bytes)).context("invalid fixture rho")?;
        let rseed = note.rseed().as_bytes();
        let psi = pallas::Base::from_uniform_bytes(&PrfExpand::PSI.with(rseed, &rho_bytes));
        let rcm =
            pallas::Scalar::from_uniform_bytes(&PrfExpand::ORCHARD_RCM.with(rseed, &rho_bytes));
        let psi_bytes = psi.to_repr();
        let value = note.value().inner().to_le_bytes();
        let msg = le_bits(gd)
            .chain(le_bits(pkd))
            .chain(le_bits(&value))
            .chain(le_bits(&rho_bytes).take(255))
            .chain(le_bits(&psi_bytes).take(255));
        let point = Option::from(CommitDomain::new("z.cash:Orchard-NoteCommit").commit(msg, &rcm))
            .context("derive fixture note commitment")?;
        let (x, _) = affine(point, "note commitment")?;
        ensure!(
            x == ExtractedNoteCommitment::from(note.commitment()).to_bytes(),
            "derived and typed note commitments differ"
        );
        Ok(Self {
            rho,
            psi,
            rcm,
            point,
        })
    }
}

fn checked_recipient_points(
    address: Address,
    fvk: &FullViewingKey,
) -> Result<(pallas::Point, pallas::Point)> {
    let raw = address.to_raw_address_bytes();
    let decoded = Option::<Address>::from(Address::from_raw_address_bytes(&raw))
        .context("invalid fixture address encoding")?;
    ensure!(
        decoded == address
            && decoded.to_raw_address_bytes() == raw
            && fvk.scope_for_address(&decoded) == Some(Scope::External),
        "fixture address is not canonical under its external viewing key"
    );

    let (diversifier, pkd_bytes) = raw.split_at(11);
    let diversify = pallas::Point::hash_to_curve("z.cash:Orchard-gd");
    let mut gd = diversify(diversifier);
    if bool::from(gd.is_identity()) {
        gd = diversify(&[]);
    }
    let pkd = point(pkd_bytes.try_into()?, "pk_d")?;

    let fvk_bytes = fvk.to_bytes();
    let [ak_bytes, nk_bytes, rivk_bytes] =
        <[[u8; 32]; 3]>::try_from(fvk_bytes.as_chunks::<32>().0)?;
    let ak = point(&ak_bytes, "ak")?;
    let (ak_x, _) = affine(ak, "ak")?;
    ensure!(ak_x == ak_bytes, "wrong fixture ak sign");
    let rivk = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(rivk_bytes))
        .context("invalid fixture rivk")?;
    let ivk =
        Option::<pallas::Base>::from(CommitDomain::new("z.cash:Orchard-CommitIvk").short_commit(
            le_bits(&ak_x).take(255).chain(le_bits(&nk_bytes).take(255)),
            &rivk,
        ))
        .context("derive fixture ivk")?;
    let ivk_bytes = ivk.to_repr();
    ensure!(
        ivk_bytes == fvk.to_ivk(Scope::External).to_bytes()[32..],
        "derived and typed Orchard ivk differ"
    );
    let ivk = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(ivk_bytes))
        .context("convert fixture ivk to scalar")?;
    ensure!(gd * ivk == pkd, "derived and typed Orchard pk_d differ");
    Ok((gd, pkd))
}

pub(super) fn pack(
    fixture: &Fixture<'_>,
    expected: &InstanceLimbs,
    position: u32,
) -> Result<[u8; CIRCUIT_BLOB_LEN]> {
    let Fixture {
        spent,
        output,
        fvk,
        output_fvk,
        path,
        alpha,
        rcv,
    } = *fixture;
    let spent_recipient = spent.recipient();
    let output_recipient = output.recipient();
    let (gd_old, pkd_old) = checked_recipient_points(spent_recipient, fvk)?;
    let (gd_new, pkd_new) = if DISABLE_CROSS_ADDRESS {
        ensure!(
            spent_recipient == output_recipient && fvk == output_fvk,
            "restricted fixture receivers differ"
        );
        (gd_old, pkd_old)
    } else {
        ensure!(
            spent_recipient.to_raw_address_bytes() != output_recipient.to_raw_address_bytes()
                && fvk != output_fvk
                && fvk.to_ivk(Scope::External).to_bytes()[32..]
                    != output_fvk.to_ivk(Scope::External).to_bytes()[32..]
                && fvk.scope_for_address(&output_recipient).is_none()
                && output_fvk.scope_for_address(&spent_recipient).is_none(),
            "cross-address fixture receivers are not independent"
        );
        let (gd_new, pkd_new) = checked_recipient_points(output_recipient, output_fvk)?;
        ensure!(
            gd_old != gd_new && pkd_old != pkd_new,
            "cross-address fixture points are not distinct"
        );
        (gd_new, pkd_new)
    };

    let fvk_bytes = fvk.to_bytes();
    let [ak_bytes, nk_bytes, rivk_bytes] =
        <[[u8; 32]; 3]>::try_from(fvk_bytes.as_chunks::<32>().0)?;
    let ak = point(&ak_bytes, "ak")?;
    let (ak_x, ak_y) = affine(ak, "ak")?;
    let nk = Option::<pallas::Base>::from(pallas::Base::from_repr(nk_bytes))
        .context("invalid fixture nk")?;
    let old = NoteCommitment::derive(spent, &gd_old.to_bytes(), &pkd_old.to_bytes())?;
    let new = NoteCommitment::derive(output, &gd_new.to_bytes(), &pkd_new.to_bytes())?;
    let (old_x, old_y) = affine(old.point, "spent note commitment")?;
    let (new_x, _) = affine(new.point, "output note commitment")?;

    let nf_scalar =
        Hash::<_, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([nk, old.rho]) + old.psi;
    let nf_scalar = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(nf_scalar.to_repr()))
        .context("convert fixture nullifier scalar")?;
    let nf_point = pallas::Point::hash_to_curve("z.cash:Orchard")(b"K") * nf_scalar + old.point;
    let (nf, _) = affine(nf_point, "nullifier point")?;
    ensure!(
        nf == spent.nullifier(fvk).to_bytes() && nf == output.rho().to_bytes(),
        "derived nullifier or output rho differs"
    );

    let rk = ak + pallas::Point::hash_to_curve("z.cash:Orchard")(b"G") * alpha;
    let (rk_x, rk_y) = affine(rk, "randomized key")?;
    let cv_generator = pallas::Point::hash_to_curve("z.cash:Orchard-cv");
    let rcv_bytes = rcv.to_bytes();
    let rcv = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(rcv_bytes))
        .context("invalid fixture rcv")?;
    let v_old = pallas::Scalar::from(spent.value().inner());
    let v_new = pallas::Scalar::from(output.value().inner());
    let cv = cv_generator(b"v") * (v_old - v_new) + cv_generator(b"r") * rcv;
    let (cv_x, cv_y) = affine(cv, "value commitment")?;

    let siblings = path.auth_path();
    let pos = path.position();
    ensure!(pos == position, "wrong fixture path position");
    let leaf =
        Option::from(MerkleHashOrchard::from_bytes(&old_x)).context("invalid fixture leaf")?;
    use incrementalmerkletree::Hashable;
    let root = siblings
        .iter()
        .enumerate()
        .fold(leaf, |node, (level, sibling)| {
            let depth = (level as u8).into();
            if (pos >> level) & 1 == 0 {
                MerkleHashOrchard::combine(depth, &node, sibling)
            } else {
                MerkleHashOrchard::combine(depth, sibling, &node)
            }
        });
    let one = pallas::Base::from(1u64).to_repr();
    ensure!(
        expected
            == &[
                Anchor::from(root).to_bytes(),
                cv_x,
                cv_y,
                nf,
                rk_x,
                rk_y,
                new_x,
                one,
                one,
                pallas::Base::from(u64::from(DISABLE_CROSS_ADDRESS)).to_repr()
            ],
        "native witness public fields differ from the official statement"
    );

    let (gd_old_x, gd_old_y) = affine(gd_old, "spent g_d")?;
    let (pkd_old_x, pkd_old_y) = affine(pkd_old, "spent pk_d")?;
    let (gd_new_x, gd_new_y) = affine(gd_new, "output g_d")?;
    let (pkd_new_x, pkd_new_y) = affine(pkd_new, "output pk_d")?;
    let mut packed = [0u8; 1716];
    let mut writer = Cursor::new(packed.as_mut_slice());
    for sibling in &siblings {
        writer.write_all(&sibling.to_bytes())?;
    }
    for part in [
        pos.to_le_bytes().as_slice(),
        &gd_old_x,
        &gd_old_y,
        &pkd_old_x,
        &pkd_old_y,
        &spent.value().inner().to_le_bytes(),
        &old.rho.to_repr(),
        &old.psi.to_repr(),
        &old.rcm.to_repr(),
        &old_x,
        &old_y,
        &alpha.to_repr(),
        &ak_x,
        &ak_y,
        &nk_bytes,
        &rivk_bytes,
        &gd_new_x,
        &gd_new_y,
        &pkd_new_x,
        &pkd_new_y,
        &output.value().inner().to_le_bytes(),
        &new.psi.to_repr(),
        &new.rcm.to_repr(),
        &rcv_bytes,
    ] {
        writer.write_all(part)?;
    }
    ensure!(writer.position() == 1716, "wrong fixture witness width");
    Ok(packed)
}

pub(super) fn prove(
    fixture: &Fixture<'_>,
    limbs: &InstanceLimbs,
    version: OrchardProtocolVersion,
) -> Result<(Proof, DefaultOrchardVerifier)> {
    let packet = pack(fixture, limbs, POSITION)?;
    let wire: &[u8; 320] = limbs.as_flattened().try_into()?;
    ensure!(
        matches!(
            bridge::parse_circuit(&packet[..1715], version),
            Err(OrchardError::InvalidLength)
        ),
        "product parser accepted a short witness"
    );
    ensure!(
        matches!(
            bridge::parse_instances(&wire[..319], version, DISABLE_CROSS_ADDRESS),
            Err(OrchardError::InvalidLength)
        ),
        "product parser accepted a short instance"
    );
    ensure!(
        matches!(
            bridge::parse_instances(wire, version, !DISABLE_CROSS_ADDRESS),
            Err(OrchardError::InvalidEncoding)
        ),
        "product parser accepted an inconsistent cross-address flag"
    );
    let mut noncanonical = *wire;
    noncanonical[..32].fill(0xff);
    ensure!(
        matches!(
            bridge::parse_instances(&noncanonical, version, DISABLE_CROSS_ADDRESS),
            Err(OrchardError::InvalidEncoding)
        ),
        "product parser accepted a noncanonical public limb"
    );

    #[cfg(feature = "native-c-prove")]
    {
        let bytes = native_c_result::prove_once(&packet, wire)?;
        let verifier = DefaultOrchardVerifier::build(&DefaultCryptoContext, version, CIRCUIT_K)
            .map_err(|error| anyhow!("build product verifier: {error:?}"))?;
        Ok((Proof::new(bytes), verifier))
    }
    #[cfg(not(feature = "native-c-prove"))]
    {
        let columns = bridge::parse_instances(wire, version, DISABLE_CROSS_ADDRESS)
            .map_err(|error| anyhow!("native instance parser: {error:?}"))?;
        let prover = bridge::build_prover(version)
            .map_err(|error| anyhow!("native prover build: {error:?}"))?;
        // A distinct fixed seed keeps this synthetic proof reproducible.
        let seed: [u8; SEED_LEN] = [0x7e; 32];
        let bytes = bridge::create_proof(&prover, &packet, &seed, version, columns)
            .map_err(|error| anyhow!("native proof creation: {error:?}"))?;
        ensure!(
            bytes.len() == PROOF_LEN && bytes.len() == 4992,
            "wrong native proof width"
        );
        Ok((Proof::new(bytes), prover.to_verifier()))
    }
}

pub(super) fn verify_reference(
    proof: &Proof,
    verifier: &VerifyingKey,
    instance: &Instance,
    changed_instance: &Instance,
) -> Result<()> {
    proof
        .verify(verifier, slice::from_ref(instance))
        .context("official verifier rejected the native Orchard proof")?;
    ensure!(
        matches!(
            proof.verify(verifier, slice::from_ref(changed_instance)),
            Err(ReferenceProofError::ConstraintSystemFailure | ReferenceProofError::Opening)
        ),
        "official verifier did not reject the native proof with the changed canonical anchor"
    );
    Ok(())
}

pub(super) fn verify_product(
    proof: &Proof,
    product: &DefaultOrchardVerifier,
    limbs: &InstanceLimbs,
    changed_limbs: &InstanceLimbs,
    version: OrchardProtocolVersion,
) -> Result<()> {
    let verify = |limbs| -> Result<bool> {
        product
            .verify_orchard_proof(&OrchardBatchVerifyProofInputs {
                proof_bytes: proof.as_ref().to_vec(),
                instances: product_instances(limbs, version)?,
            })
            .map_err(|error| anyhow!("native Orchard proof verification: {error:?}"))
    };
    ensure!(
        verify(limbs)?,
        "product verifier rejected the native Orchard proof"
    );
    ensure!(
        !verify(changed_limbs)?,
        "product verifier accepted the native proof with the changed canonical anchor"
    );
    Ok(())
}

pub(super) fn print_markers() {
    println!("Matched one 1,716-byte Orchard NU6.3 witness to its canonical 320-byte statement and checked codec guards");
    #[cfg(not(feature = "native-c-prove"))]
    {
        println!(
            "Verified one 4,992-byte native Orchard NU6.3 proof with product and official verifiers"
        );
        println!("Rejected the native Orchard NU6.3 proof with a changed canonical anchor");
    }
    #[cfg(feature = "native-c-prove")]
    {
        println!("Copied the owned Orchard NU6.3 C proof after freeing its proving key");
        println!("Verified the Orchard NU6.3 C proof with product and official verifiers");
        println!("Rejected the Orchard NU6.3 C proof with a changed canonical anchor");
    }
}
