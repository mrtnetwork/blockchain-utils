//! Orchard V3 authorization for the shared restricted two-Action fixture.

#[cfg(feature = "signed-v6")]
mod signed_v6;

use super::product_redpallas::{pallas_auth_verify, pallas_binding_verify};
use super::{
    action, circuits, membership, product_columns, reference_proof, statement, ActionFixture,
    Limbs, ACTIONS, EXPECTED_PROOF_BYTES, INPUTS, REFERENCE_VERSION, WIRE_VERSION,
};

use anyhow::{anyhow, ensure, Context, Result};
#[cfg(not(feature = "signed-v6"))]
use bu_core::hash::blake2b::Blake2b;
use bu_curves::curve::{
    pallas::{from_bytes_pasta, to_bytes_pasta, PallasPoint, Scalar},
    traits::CurvePoint,
};
use bu_halo2::orchard_halo2::{
    bridge::{self, CIRCUIT_K},
    crypto_context::DefaultCryptoContext,
    orchard::{
        circuit::OrchardProtocolVersion,
        constants::fixed_bases::{FixedBase, ValueCommitV},
        verifier::{DefaultOrchardVerifier, OrchardBatchVerifyProofInputs},
    },
};
use nonempty::NonEmpty;
use orchard::{
    bundle::{
        Authorization, Authorized, BatchValidator, BundleVersion, EffectsOnly, Flags, TxVersion,
    },
    keys::{
        FullViewingKey, OutgoingViewingKey, Scope, SpendAuthorizingKey, SpendValidatingKey,
        SpendingKey,
    },
    note::{ExtractedNoteCommitment, TransmittedNoteCiphertext},
    note_encryption::{OrchardDomain, OrchardNoteEncryption},
    primitives::redpallas::{Binding, SigningKey, VerificationKey},
    value::{ValueCommitTrapdoor, ValueCommitment},
    Action, Anchor, Bundle, NoteVersion, Proof, ProtocolVersion, ValuePool,
};
use rand::{rngs::ChaCha20Rng, SeedableRng};
use zcash_note_encryption::Domain;

const VALUE_BALANCE: i64 = 106;
const MEMOS: [[u8; 512]; ACTIONS] = [[0x31; 512], [0x32; 512]];

fn encrypted_action(
    fixture: &ActionFixture,
    fvk: &FullViewingKey,
    ovk: &OutgoingViewingKey,
    memo: [u8; 512],
    rng: &mut ChaCha20Rng,
) -> Result<Action<()>> {
    let cv = ValueCommitment::derive(
        fixture.spent.value() - fixture.output.value(),
        fixture.rcv.clone(),
    );
    let cmx = fixture.output.commitment().into();
    let encryptor = OrchardNoteEncryption::new(Some(ovk.clone()), fixture.output, memo);
    let encrypted = TransmittedNoteCiphertext {
        epk_bytes: OrchardDomain::epk_bytes(encryptor.epk()).0,
        enc_ciphertext: encryptor.encrypt_note_plaintext(),
        out_ciphertext: encryptor.encrypt_outgoing_plaintext(&cv, &cmx, rng),
    };
    Action::from_parts(
        fixture.spent.nullifier(fvk),
        SpendValidatingKey::from(fvk.clone()).randomize(&fixture.alpha),
        cmx,
        encrypted,
        cv,
        (),
    )
    .context("invalid official encrypted action")
}

fn effects(
    actions: [Action<()>; ACTIONS],
    flags: Flags,
    anchor: Anchor,
    version: BundleVersion,
) -> Result<Bundle<EffectsOnly, i64>> {
    let [first, second] = actions;
    Bundle::from_parts(
        NonEmpty::from((first, vec![second])),
        flags,
        VALUE_BALANCE,
        anchor,
        EffectsOnly,
        version,
    )
    .context("invalid Orchard V3 bundle effects")
}

fn check_ordered_statements<T: Authorization>(
    bundle: &Bundle<T, i64>,
    limbs: &[Limbs; ACTIONS],
) -> Result<()> {
    ensure!(
        bundle.actions().len() == ACTIONS
            && bundle.flag_byte() == 0x03
            && *bundle.value_balance() == VALUE_BALANCE,
        "wrong authorized fixture shape"
    );
    let mut enabled = [0; 32];
    enabled[0] = 1;
    for (action, expected) in bundle.actions().iter().zip(limbs) {
        let (cv_x, cv_y) = super::coordinates(&action.cv_net().to_bytes(), "bundle cv")?;
        let (rk_x, rk_y) = super::coordinates(&action.rk().into(), "bundle rk")?;
        ensure!(
            [
                bundle.anchor().to_bytes(),
                cv_x,
                cv_y,
                action.nullifier().to_bytes(),
                rk_x,
                rk_y,
                action.cmx().to_bytes(),
                enabled,
                enabled,
                enabled,
            ] == *expected,
            "bundle and ordered proof statement differ"
        );
    }
    Ok(())
}

fn check_recovered_outputs<V>(
    bundle: &Bundle<Authorized, V>,
    fvk: &FullViewingKey,
    ovk: &OutgoingViewingKey,
    fixtures: &[ActionFixture; ACTIONS],
) -> Result<[ExtractedNoteCommitment; ACTIONS]> {
    let ivk = fvk.to_ivk(Scope::External);
    let wrong_ivk = fvk.to_ivk(Scope::Internal);
    let wrong_ovk = fvk.to_ovk(Scope::Internal);
    let mut recovered = Vec::with_capacity(ACTIONS);
    for (index, (fixture, memo)) in fixtures.iter().zip(MEMOS).enumerate() {
        let action = bundle
            .actions()
            .get(index)
            .context("missing Orchard output action")?;
        for (key_index, (note, recipient, actual_memo)) in [
            bundle
                .decrypt_output_with_key(index, &ivk)
                .context("incoming output decryption failed")?,
            bundle
                .recover_output_with_ovk(index, ovk)
                .context("outgoing output recovery failed")?,
        ]
        .into_iter()
        .enumerate()
        {
            let cmx = ExtractedNoteCommitment::from(note.commitment());
            ensure!(
                note.version() == NoteVersion::V2
                    && note.recipient() == fixture.output.recipient()
                    && recipient == fixture.output.recipient()
                    && note.value() == fixture.output.value()
                    && note.rho() == fixture.output.rho()
                    && note.rseed().as_bytes() == fixture.output.rseed().as_bytes()
                    && cmx.to_bytes() == action.cmx().to_bytes()
                    && actual_memo == memo,
                "wrong recovered Orchard V2 output"
            );
            if key_index == 0 {
                recovered.push(cmx);
            }
        }
        ensure!(
            bundle.decrypt_output_with_key(index, &wrong_ivk).is_none()
                && bundle.recover_output_with_ovk(index, &wrong_ovk).is_none(),
            "unrelated viewing key recovered an output"
        );
    }
    recovered
        .try_into()
        .map_err(|_| anyhow!("wrong recovered output count"))
}

fn product_binding_key(bundle: &Bundle<Authorized, i64>) -> Result<[u8; 32]> {
    let sum = bundle
        .actions()
        .iter()
        .try_fold(PallasPoint::identity(), |sum, action| {
            let point = from_bytes_pasta(&action.cv_net().to_bytes())
                .map_err(|error| anyhow!("product value commitment decode: {error:?}"))?;
            Ok::<_, anyhow::Error>(sum.add(&point))
        })?;
    let (x, y) = ValueCommitV.generator_le();
    let value_generator = PallasPoint::from_affine_le(&x, &y)
        .map_err(|error| anyhow!("product value generator decode: {error:?}"))?;
    let balance = u64::try_from(*bundle.value_balance()).context("negative fixture balance")?;
    Ok(to_bytes_pasta(&sum.add(
        &value_generator.mul(&Scalar::from_u64(balance)).neg(),
    )))
}

pub(crate) fn run() -> Result<()> {
    let version = BundleVersion::orchard_v3();
    let flags = Flags::from_byte(0x03, version).context("invalid Orchard V3 flags")?;
    ensure!(
        version.protocol_version() == ProtocolVersion::V3
            && version.value_pool() == ValuePool::Orchard
            && version.circuit_version() == REFERENCE_VERSION
            && version.note_version() == NoteVersion::V2
            && flags.spends_enabled()
            && flags.outputs_enabled()
            && !flags.cross_address_enabled()
            && Flags::from_byte(0x07, version).is_none(),
        "wrong restricted Orchard V3 domain"
    );
    let sk = Option::from(SpendingKey::from_bytes([0x35; 32])).context("invalid fixture key")?;
    let fvk = FullViewingKey::from(&sk);
    let recipient = fvk.address_at(7u32, Scope::External);
    let ovk = fvk.to_ovk(Scope::External);
    let [input_0, input_1] = INPUTS;
    let fixtures = [
        action(&fvk, recipient, input_0)?,
        action(&fvk, recipient, input_1)?,
    ];
    let total = fixtures
        .iter()
        .map(|fixture| fixture.spent.value().inner() as i64 - fixture.output.value().inner() as i64)
        .sum::<i64>();
    ensure!(total == VALUE_BALANCE, "wrong fixture value balance");
    let (anchor, paths) = membership(&fixtures)?;
    let (instance_0, limbs_0) = statement(&fixtures[0], &fvk, anchor, flags, false)?;
    let (instance_1, limbs_1) = statement(&fixtures[1], &fvk, anchor, flags, false)?;
    let limbs = [limbs_0, limbs_1];
    ensure!(
        limbs_0[1..3] != limbs_1[1..3]
            && limbs_0[3] != limbs_1[3]
            && limbs_0[4..6] != limbs_1[4..6]
            && limbs_0[6] != limbs_1[6],
        "fixture actions must have different public values"
    );
    let product_version = bridge::parse_version(WIRE_VERSION)
        .map_err(|error| anyhow!("product version decode: {error:?}"))?;
    ensure!(
        product_version == OrchardProtocolVersion::V3,
        "wrong product proof domain"
    );
    let columns = product_columns(&limbs, product_version)?;
    let mut encryption_rng = ChaCha20Rng::from_seed([0x81; 32]);
    let first = encrypted_action(&fixtures[0], &fvk, &ovk, MEMOS[0], &mut encryption_rng)?;
    let second = encrypted_action(&fixtures[1], &fvk, &ovk, MEMOS[1], &mut encryption_rng)?;
    let effect = effects([first.clone(), second.clone()], flags, anchor, version)?;
    check_ordered_statements(&effect, &limbs)?;
    let commitment: [u8; 32] = effect.commitment(TxVersion::V6)?.into();

    let swapped = effects([second, first.clone()], flags, anchor, version)?;
    let swapped_commitment: [u8; 32] = swapped.commitment(TxVersion::V6)?.into();
    let mut changed_memo = MEMOS[1];
    changed_memo[0] ^= 1;
    let changed_second =
        encrypted_action(&fixtures[1], &fvk, &ovk, changed_memo, &mut encryption_rng)?;
    let changed = effects([first, changed_second], flags, anchor, version)?;
    check_ordered_statements(&changed, &limbs)?;
    let changed_commitment: [u8; 32] = changed.commitment(TxVersion::V6)?.into();
    ensure!(
        commitment != swapped_commitment && commitment != changed_commitment,
        "Orchard V6 effects commitment omits action order or encrypted memo"
    );

    #[cfg(feature = "signed-v6")]
    let (message, signing_seed) = (signed_v6::effects_sighash(&effect)?, [0x92; 32]);
    #[cfg(not(feature = "signed-v6"))]
    let (message, signing_seed) = {
        // Bind the effects and anchor under the bundle-only fixture domain.
        let mut test_message = Blake2b::new(32, None, None, Some(b"OrchV3BundleTest"));
        test_message.update(&commitment);
        test_message.update(&anchor.to_bytes());
        (test_message.finalize_256(), [0x82; 32])
    };

    let spend_key = SpendAuthorizingKey::from(&sk);
    let mut sign_rng = ChaCha20Rng::from_seed(signing_seed);
    let sign = |index: usize, rng: &mut ChaCha20Rng| {
        let key = spend_key.randomize(&fixtures[index].alpha);
        ensure!(
            &VerificationKey::from(&key)
                == effect.actions().get(index).context("missing action")?.rk(),
            "spend authorization signer does not match proved key"
        );
        Ok(key.sign(rng, &message))
    };
    let spend_signatures = [sign(0, &mut sign_rng)?, sign(1, &mut sign_rng)?];
    let balance_blind: ValueCommitTrapdoor = fixtures.iter().map(|fixture| &fixture.rcv).sum();
    let binding_key = SigningKey::<Binding>::try_from(balance_blind.to_bytes())
        .context("invalid fixture binding key")?;
    ensure!(
        VerificationKey::from(&binding_key) == effect.binding_validating_key(),
        "binding signer does not match the official public balance equation"
    );
    let binding_signature = binding_key.sign(&mut sign_rng, &message);
    let signed_actions = NonEmpty::from((
        effect
            .actions()
            .first()
            .clone()
            .map(|()| spend_signatures[0].clone()),
        vec![effect
            .actions()
            .last()
            .clone()
            .map(|()| spend_signatures[1].clone())],
    ));

    let circuits = circuits(&fixtures, &fvk, &paths)?;
    let (proof, reference_verifier) = reference_proof(&circuits, &[instance_0, instance_1])?;
    ensure!(
        Proof::expected_proof_size(ACTIONS) == EXPECTED_PROOF_BYTES
            && proof.as_ref().len() == EXPECTED_PROOF_BYTES,
        "wrong official bundle proof width"
    );
    let bundle = Bundle::try_from_parts(
        signed_actions,
        flags,
        VALUE_BALANCE,
        anchor,
        Authorized::from_parts(proof, binding_signature),
        version,
    )
    .context("invalid authorized Orchard V3 bundle")?;
    check_ordered_statements(&bundle, &limbs)?;
    #[cfg(not(feature = "signed-v6"))]
    check_recovered_outputs(&bundle, &fvk, &ovk, &fixtures)?;
    ensure!(
        commitment == <[u8; 32]>::from(bundle.commitment(TxVersion::V6)?),
        "authorization changed the Orchard V6 effects commitment"
    );

    #[cfg(feature = "signed-v6")]
    if cfg!(feature = "signed-v6") {
        return signed_v6::verify(
            bundle,
            &reference_verifier,
            &limbs,
            message,
            &fvk,
            &ovk,
            &fixtures,
        );
    }

    #[cfg(not(feature = "signed-v6"))]
    {
        let mut official = BatchValidator::new(&reference_verifier);
        official.add_bundle(&bundle, message)?;
        ensure!(
            official.validate(ChaCha20Rng::from_seed([0x83; 32])),
            "official batch verifier rejected the proof or RedPallas authorizations"
        );
    }
    let product = DefaultOrchardVerifier::build(&DefaultCryptoContext, product_version, CIRCUIT_K)
        .map_err(|error| anyhow!("product verifier build: {error:?}"))?;
    ensure!(
        product
            .verify_orchard_proof(&OrchardBatchVerifyProofInputs {
                proof_bytes: bundle.authorization().proof().as_ref().to_vec(),
                instances: columns.into_iter().map(|column| vec![column]).collect(),
            })
            .map_err(|error| anyhow!("product proof verification: {error:?}"))?,
        "product verifier rejected the authorized bundle proof"
    );
    let mut wrong_message = message;
    wrong_message[0] ^= 1;
    #[cfg(not(feature = "signed-v6"))]
    {
        let mut official_wrong = BatchValidator::new(&reference_verifier);
        official_wrong.add_bundle(&bundle, wrong_message)?;
        ensure!(
            !official_wrong.validate(ChaCha20Rng::from_seed([0x84; 32])),
            "official batch verifier accepted a changed fixture message"
        );
    }
    for (index, action) in bundle.actions().iter().enumerate() {
        let rk = action.rk().into();
        let sig = action.authorization().into();
        ensure!(
            pallas_auth_verify(&rk, &message, &sig)
                && !pallas_auth_verify(&rk, &wrong_message, &sig)
                && !pallas_auth_verify(&rk, &message, &(&spend_signatures[1 - index]).into()),
            "product spend signature decision disagreed with fixture"
        );
    }
    let bvk = product_binding_key(&bundle)?;
    let binding_signature = bundle.authorization().binding_signature().into();
    ensure!(
        bvk == <[u8; 32]>::from(bundle.binding_validating_key())
            && pallas_binding_verify(&bvk, &message, &binding_signature)
            && !pallas_binding_verify(&bvk, &wrong_message, &binding_signature),
        "product binding equation or signature decision disagreed with fixture"
    );

    println!("Matched two ordered Orchard V3 Action statements at one shared checked anchor");
    println!("Recovered both Orchard V2 outputs with the incoming and outgoing viewing keys");
    println!("Checked V6-format Orchard bundle effects order and encrypted memo binding");
    println!("Verified the 7,264-byte Orchard V3 bundle proof and ordered RedPallas authorizations with both verifiers");
    println!("Rejected an altered fixture authorization message and swapped spend signatures");
    Ok(())
}
