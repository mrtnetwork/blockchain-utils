//! V6 digest comparison for one Orchard-only NU6.3 transaction.

mod product_merkle;
mod product_v6;

use core::{marker::PhantomData, ops::Range};

use anyhow::{ensure, Context, Result};
use bu_core::error::Error;
use group::ff::PrimeField;
use halo2_proofs::plonk::Error as ProofError;
use incrementalmerkletree::{frontier::Frontier, Hashable};
use orchard::{
    bundle::{Authorization, Authorized, BundleVersion, EffectsOnly},
    circuit::VerifyingKey,
    keys::{FullViewingKey, OutgoingViewingKey},
    note::ExtractedNoteCommitment,
    tree::{MerkleHashOrchard, MerklePath},
    Anchor, Bundle,
};
use pasta_curves::pallas;
use rand::{rngs::ChaCha20Rng, SeedableRng};
use zcash_primitives::transaction::{
    sighash::{PrecomputedSighashData, SignableInput},
    Authorization as TransactionAuthorization, Authorized as AuthorizedTransaction, Transaction,
    TransactionData, TxVersion,
};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};
use zcash_transparent::bundle::EffectsOnly as TransparentEffects;

use super::{
    check_ordered_statements, check_recovered_outputs, ActionFixture, BatchValidator, Limbs,
    ACTIONS, EXPECTED_PROOF_BYTES,
};
use product_merkle::{CommitmentTree, IncrementalWitness, OrchardNode, ORCHARD_DEPTH};
use product_v6::V6OrchardVerifier;

const BRANCH: BranchId = BranchId::Nu6_3;
const EXPIRY_HEIGHT: u32 = 4_134_020;
const HEADER: [u8; 20] = [
    0x06, 0, 0, 0x80, 0x98, 0xb6, 0x84, 0xd8, 0x5b, 0x16, 0xa5, 0x37, 0, 0, 0, 0, 0x84, 0x14, 0x3f,
    0,
];
const TRANSACTION_WIDTH: usize = 9_166;
const FLAGS_OFFSET: usize = 1665;
const BALANCE: Range<usize> = 1666..1674;
const ANCHOR: Range<usize> = 1674..1706;
const PROOF_SIZE: Range<usize> = 1706..1709;
const PROOF: Range<usize> = 1709..8973;
const SPEND_SIGNATURES: Range<usize> = 8973..9101;
const BINDING_SIGNATURE: Range<usize> = 9101..9165;
// Header and absent bundles (25), one Action (820), five fields (160),
// and the 52-byte compact portion of the second Orchard note ciphertext.
const SECOND_MEMO_OFFSET: usize = 25 + 820 + 160 + 52;

struct OrchardSighash<A>(PhantomData<A>);

impl<A: Authorization> TransactionAuthorization for OrchardSighash<A> {
    type TransparentAuth = TransparentEffects;
    type SaplingAuth = <AuthorizedTransaction as TransactionAuthorization>::SaplingAuth;
    type OrchardAuth = A;
}

#[derive(Clone, Copy)]
struct DigestSet {
    txid: [u8; 32],
    auth: [u8; 32],
    shielded: [u8; 32],
}

fn balance_to_zat<A: Authorization>(bundle: Bundle<A, i64>) -> Result<Bundle<A, ZatBalance>> {
    bundle
        .try_map_value_balance(ZatBalance::from_i64)
        .map_err(|_| anyhow::anyhow!("invalid fixture value balance"))
}

fn shielded_sighash<A: Authorization>(data: TransactionData<OrchardSighash<A>>) -> [u8; 32] {
    *PrecomputedSighashData::new(data)
        .signature_hash(&SignableInput::Shielded)
        .as_ref()
}

pub(super) fn effects_sighash(bundle: &Bundle<EffectsOnly, i64>) -> Result<[u8; 32]> {
    Ok(shielded_sighash(TransactionData::from_parts_v6(
        BRANCH,
        0,
        EXPIRY_HEIGHT.into(),
        None,
        None,
        Some(balance_to_zat(bundle.clone())?),
        None,
    )))
}

fn encode(tx: &Transaction) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    tx.write(&mut wire).context("V6 transaction write failed")?;
    Ok(wire)
}

fn parse_exact(wire: &[u8]) -> Result<Transaction> {
    let mut input = wire;
    let parsed = Transaction::read(&mut input, BRANCH).context("V6 transaction read failed")?;
    ensure!(input.is_empty(), "V6 transaction has trailing bytes");
    ensure!(
        encode(&parsed)? == wire,
        "V6 transaction wire failed canonical re-encoding"
    );
    ensure!(
        parsed.version() == TxVersion::V6
            && parsed.consensus_branch_id() == BRANCH
            && parsed.lock_time() == 0
            && u32::from(parsed.expiry_height()) == EXPIRY_HEIGHT
            && parsed.transparent_bundle().is_none()
            && parsed.sprout_bundle().is_none()
            && parsed.sapling_bundle().is_none()
            && parsed.ironwood_bundle().is_none(),
        "wrong V6 header or component presence"
    );
    Ok(parsed)
}

fn auth_digest(tx: &Transaction) -> Result<[u8; 32]> {
    tx.auth_commitment()
        .as_bytes()
        .try_into()
        .context("wrong official auth digest width")
}

fn reference_digests(
    tx: &Transaction,
    bundle: &Bundle<Authorized, ZatBalance>,
) -> Result<DigestSet> {
    let shielded = shielded_sighash(TransactionData::from_parts_v6(
        tx.consensus_branch_id(),
        tx.lock_time(),
        tx.expiry_height(),
        None,
        None,
        Some(bundle.clone()),
        None,
    ));
    Ok(DigestSet {
        txid: *tx.txid().as_ref(),
        auth: auth_digest(tx)?,
        shielded,
    })
}

fn check_product_digests(wire: &[u8], reference: DigestSet) -> Result<()> {
    let digests = product_v6::v6_transaction_digests(wire)
        .map_err(|_| anyhow::anyhow!("product rejected a canonical V6 fixture"))?;
    let shielded = product_v6::v6_shielded_signature_digest(wire)
        .map_err(|_| anyhow::anyhow!("product V6 Shielded digest failed"))?;
    ensure!(
        digests.txid == reference.txid
            && digests.auth_digest == reference.auth
            && shielded == reference.shielded,
        "product and official V6 digests differ"
    );
    Ok(())
}

fn check_layout(wire: &[u8], bundle: &Bundle<Authorized, ZatBalance>) -> Result<()> {
    ensure!(
        wire.len() == TRANSACTION_WIDTH
            && wire[..20] == HEADER
            && wire[20..25] == [0, 0, 0, 0, ACTIONS as u8]
            && wire[FLAGS_OFFSET] == 0x03
            && wire[BALANCE] == super::VALUE_BALANCE.to_le_bytes()
            && wire[ANCHOR] == bundle.anchor().to_bytes()
            && wire[PROOF_SIZE] == [0xfd, 0x60, 0x1c]
            && wire[PROOF].len() == EXPECTED_PROOF_BYTES
            && wire[PROOF] == *bundle.authorization().proof().as_ref()
            && wire[BINDING_SIGNATURE]
                == <[u8; 64]>::from(bundle.authorization().binding_signature())
            && wire[TRANSACTION_WIDTH - 1] == 0,
        "wrong canonical Orchard-only V6 framing"
    );
    for (signature, action) in wire[SPEND_SIGNATURES]
        .chunks_exact(64)
        .zip(bundle.actions().iter())
    {
        ensure!(
            signature == <[u8; 64]>::from(action.authorization()),
            "wrong ordered spend authorization wire"
        );
    }
    Ok(())
}

fn check_output_tree(cmx: [ExtractedNoteCommitment; ACTIONS]) -> Result<()> {
    ensure!(
        cmx[0].to_bytes() != cmx[1].to_bytes(),
        "duplicate recovered commitments"
    );
    // These leaves start a fresh synthetic output tree, at positions 0 and 1.
    let first = OrchardNode::from_bytes(&cmx[0].to_bytes())?;
    let second = OrchardNode::from_bytes(&cmx[1].to_bytes())?;
    let mut tree = CommitmentTree::<OrchardNode, ORCHARD_DEPTH>::empty();
    tree.append(first)?;
    let mut first_witness =
        IncrementalWitness::from_tree(tree.clone()).context("missing first output witness")?;
    tree.append(second)?;
    first_witness.append(second)?;
    let product_root = tree.root();
    let second_witness =
        IncrementalWitness::from_tree(tree).context("missing second output witness")?;

    let leaves = cmx.map(|commitment| MerkleHashOrchard::from_cmx(&commitment));
    let mut reference = Frontier::<MerkleHashOrchard, 32>::empty();
    for leaf in leaves {
        ensure!(reference.append(leaf), "reference output tree is full");
    }
    let reference_root = Anchor::from(reference.root());
    ensure!(
        product_root.as_bytes() == &reference_root.to_bytes(),
        "output roots differ"
    );

    for (position, (leaf, witness)) in [first, second]
        .into_iter()
        .zip([first_witness, second_witness])
        .enumerate()
    {
        let siblings = core::array::from_fn(|level| {
            if level == 0 {
                leaves[1 - position]
            } else {
                MerkleHashOrchard::empty_root((level as u8).into())
            }
        });
        let reference_path = MerklePath::from_parts(position as u32, siblings);
        let path = witness.path().context("missing current output path")?;
        ensure!(
            u64::from(path.position()) == u64::from(reference_path.position())
                && path.position() == witness.witnessed_position()
                && path
                    .path_elems()
                    .iter()
                    .map(|node| *node.as_bytes())
                    .eq(reference_path
                        .auth_path()
                        .iter()
                        .map(MerkleHashOrchard::to_bytes))
                && path.root(leaf) == product_root
                && witness.root() == product_root
                && reference_path.root(cmx[position]) == reference_root,
            "recovered output path or position differs"
        );
    }
    Ok(())
}

pub(super) fn verify(
    authorized: Bundle<Authorized, i64>,
    verifier: &VerifyingKey,
    limbs: &[Limbs; ACTIONS],
    message: [u8; 32],
    fvk: &FullViewingKey,
    ovk: &OutgoingViewingKey,
    fixtures: &[ActionFixture; ACTIONS],
) -> Result<()> {
    let tx = TransactionData::<AuthorizedTransaction>::from_parts_v6(
        BRANCH,
        0,
        EXPIRY_HEIGHT.into(),
        None,
        None,
        Some(balance_to_zat(authorized)?),
        None,
    )
    .freeze()
    .context("canonical V6 transaction construction failed")?;
    let wire = encode(&tx)?;
    let parsed = parse_exact(&wire)?;
    let bundle = parsed
        .orchard_bundle()
        .context("missing Orchard V3 bundle")?;
    ensure!(
        bundle.bundle_version() == BundleVersion::orchard_v3(),
        "wrong parsed Orchard pool or version"
    );
    check_layout(&wire, bundle)?;
    let i64_bundle = bundle
        .clone()
        .try_map_value_balance(|value| Ok::<_, core::convert::Infallible>(i64::from(value)))?;
    check_ordered_statements(&i64_bundle, limbs)?;
    let reference = reference_digests(&parsed, bundle)?;
    check_product_digests(&wire, reference)?;
    ensure!(
        reference.txid == *tx.txid().as_ref()
            && reference.auth == auth_digest(&tx)?
            && reference.shielded == reference.txid
            && reference.shielded == message,
        "V6 digests changed between signed effects and canonical wire"
    );

    let product = V6OrchardVerifier::new()
        .map_err(|error| anyhow::anyhow!("product V6 verifier preparation: {}", error.as_str()))?;
    product.verify(&wire).map_err(|error| {
        anyhow::anyhow!(
            "product rejected canonical signed V6 wire: {}",
            error.as_str()
        )
    })?;

    let mut validator = BatchValidator::new(verifier);
    validator.add_bundle(bundle, reference.shielded)?;
    ensure!(
        validator.validate(ChaCha20Rng::from_seed([0x93; 32])),
        "official V6 proof or RedPallas verification failed"
    );
    let recovered_cmx = check_recovered_outputs(bundle, fvk, ovk, fixtures)?;
    check_output_tree(recovered_cmx)?;

    let anchor_field =
        Option::<pallas::Base>::from(pallas::Base::from_repr(bundle.anchor().to_bytes()))
            .context("noncanonical fixture anchor")?;
    let changed_anchor = (anchor_field + pallas::Base::from(1u64)).to_repr();
    let mut changed_wire = wire.clone();
    changed_wire[ANCHOR].copy_from_slice(&changed_anchor);
    let anchor_tx = parse_exact(&changed_wire)?;
    let anchor_bundle = anchor_tx
        .orchard_bundle()
        .context("missing changed-anchor bundle")?;
    let anchor_digest = reference_digests(&anchor_tx, anchor_bundle)?;
    check_product_digests(&changed_wire, anchor_digest)?;
    ensure!(
        anchor_bundle.anchor().to_bytes() == changed_anchor
            && anchor_digest.txid == reference.txid
            && anchor_digest.shielded == reference.shielded
            && anchor_digest.auth != reference.auth,
        "V6 anchor was committed to the wrong digest"
    );
    let anchor_instances = anchor_bundle
        .actions()
        .iter()
        .map(|action| action.to_instance(*anchor_bundle.flags(), *anchor_bundle.anchor()))
        .collect::<Vec<_>>();
    ensure!(
        matches!(
            anchor_bundle
                .authorization()
                .proof()
                .verify(verifier, &anchor_instances),
            Err(ProofError::ConstraintSystemFailure | ProofError::Opening)
        ),
        "official proof accepted a changed canonical V6 anchor"
    );
    ensure!(
        product.verify(&changed_wire) == Err(Error::VerificationFailed),
        "product proof accepted a changed canonical V6 anchor"
    );

    changed_wire[ANCHOR].copy_from_slice(&wire[ANCHOR]);
    changed_wire[SECOND_MEMO_OFFSET] ^= 1;
    let memo_tx = parse_exact(&changed_wire)?;
    let memo_bundle = memo_tx
        .orchard_bundle()
        .context("missing changed-memo bundle")?;
    let memo_digest = reference_digests(&memo_tx, memo_bundle)?;
    check_product_digests(&changed_wire, memo_digest)?;
    ensure!(
        memo_digest.txid != reference.txid
            && memo_digest.shielded != reference.shielded
            && memo_digest.shielded == memo_digest.txid
            && memo_digest.auth == reference.auth,
        "V6 memo ciphertext was committed to the wrong digest"
    );
    let mut memo_validator = BatchValidator::new(verifier);
    memo_validator.add_bundle(memo_bundle, memo_digest.shielded)?;
    ensure!(
        !memo_validator.validate(ChaCha20Rng::from_seed([0x94; 32])),
        "original RedPallas authorization accepted a changed encrypted memo"
    );
    ensure!(
        product.verify(&changed_wire) == Err(Error::VerificationFailed),
        "product accepted a changed encrypted memo with the original signatures"
    );

    let mut swapped = wire.clone();
    let (first, second) = swapped[SPEND_SIGNATURES].split_at_mut(64);
    first.swap_with_slice(second);
    ensure!(
        product.verify(&swapped) == Err(Error::VerificationFailed),
        "product accepted swapped SpendAuth signatures"
    );

    // Change s while keeping its encoding canonical, with the other
    // signatures, the message and the proof intact in each control.
    for signature_start in [SPEND_SIGNATURES.start, BINDING_SIGNATURE.start] {
        let scalar = signature_start + 32..signature_start + 64;
        let encoded: [u8; 32] = wire[scalar.clone()].try_into()?;
        let s = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(encoded))
            .context("noncanonical reference signature scalar")?;
        let mut tampered = wire.clone();
        tampered[scalar].copy_from_slice(&(s + pallas::Scalar::from(1u64)).to_repr());
        ensure!(
            product_v6::v6_shielded_signature_digest(&tampered) == Ok(reference.shielded)
                && product.verify(&tampered) == Err(Error::VerificationFailed),
            "product accepted tampered canonical V6 authorization"
        );
    }

    let mut trailing_wire = wire.clone();
    trailing_wire.push(0);
    let mut reserved_flags = wire.clone();
    reserved_flags[FLAGS_OFFSET] |= 0x04;
    ensure!(
        parse_exact(&wire[..wire.len() - 1]).is_err()
            && parse_exact(&trailing_wire).is_err()
            && parse_exact(&reserved_flags).is_err(),
        "V6 canonical reader accepted malformed fixture framing"
    );

    use Error::{InvalidEncoding, InvalidLength};
    for (malformed, expected) in [
        (&wire[..wire.len() - 1], InvalidLength),
        (trailing_wire.as_slice(), InvalidLength),
        (reserved_flags.as_slice(), InvalidEncoding),
    ] {
        ensure!(
            product_v6::v6_transaction_digests(malformed).err() == Some(expected)
                && product_v6::v6_shielded_signature_digest(malformed).err() == Some(expected)
                && product.verify(malformed).err() == Some(expected),
            "product V6 malformed wire status mismatch"
        );
    }
    let mut empty = [0; 26];
    empty[..HEADER.len()].copy_from_slice(&HEADER);
    let mut ironwood = wire.clone();
    ironwood[TRANSACTION_WIDTH - 1] = 1;
    ensure!(
        parse_exact(&empty)?.orchard_bundle().is_none()
            && product.verify(&empty) == Err(Error::Unsupported)
            && product.verify(&ironwood) == Err(Error::Unsupported),
        "product V6 unsupported pool status mismatch"
    );

    println!(
        "Round-tripped one canonical 9,166-byte NU6.3 V6 transaction with two Orchard V3 Actions"
    );
    println!("Verified the Orchard proof and V6 Shielded RedPallas authorizations with official and product implementations");
    println!("Matched official and product V6 digest triples for canonical, changed-anchor and changed-memo wires");
    println!("Rejected truncated, trailing and reserved-flag V6 encodings");
    println!("Recovered both V6 Orchard outputs and matched their synthetic depth-32 positions, paths and root");
    println!("Verified the signed V6 wire with the product guard and rejected altered anchors, memos and signatures");
    Ok(())
}
