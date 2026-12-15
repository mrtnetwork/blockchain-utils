use std::{convert::Infallible, env, fs::File, io::Read, path::Path};

use anyhow::{anyhow, ensure, Context, Result};
use bls12_381::{Bls12, Scalar as ReferenceScalar};
use bu_core::{ct::ct_zeroize, rng::ChaCha20Rng};
use bu_curves::curve::{
    bls::Scalar as ProductScalar,
    jubjub::{JubJubPoint, Scalar as ProductJubjubScalar},
    traits::CurvePoint,
};
use bu_groth16::groth16::{Proof as ProductProof, VerifyingKey, ZcashParameters, ZcashProofBytes};
use bu_zcash::sapling::{
    load_published_parameters, prove_output_under_ceremony_params_with_randomness,
    prove_spend_under_ceremony_params_with_randomness, value_commitment_value_generator,
    verify_with_scalars, OutputWitness, SaplingParameterKind, SpendWitness,
};
use group::{ff::Field, Curve, GroupEncoding};
use rand_core::{TryCryptoRng, TryRng};
use redjubjub::{Binding, SigType, Signature, SigningKey, SpendAuth, VerificationKey};
use sapling_crypto::{
    circuit::{
        OutputParameters, PreparedOutputVerifyingKey, PreparedSpendVerifyingKey, SpendParameters,
    },
    note::ExtractedNoteCommitment,
    value::{CommitmentSum, NoteValue, ValueCommitTrapdoor, ValueCommitment},
    zip32::ExtendedSpendingKey,
    Note, Rseed, SaplingVerificationContext,
};

mod reddsa;
#[path = "../../spend-oracle/src/fixture.rs"]
mod spend_fixture;

const SPEND_BYTES: usize = 47_958_396;
const OUTPUT_BYTES: usize = 3_592_860;
const PROOF_BYTES: usize = 192;
const MESSAGE: [u8; 32] = [0x24; 32];
const AUTH_ENTROPY: [u8; 80] = [0x51; 80];
const BINDING_ENTROPY: [u8; 80] = [0x52; 80];

struct SpendProof {
    wire: [u8; PROOF_BYTES],
    key: PreparedSpendVerifyingKey,
    cv: ValueCommitment,
    anchor: ReferenceScalar,
    nullifier: [u8; 32],
    rk: VerificationKey<SpendAuth>,
}

struct OutputProof {
    wire: [u8; PROOF_BYTES],
    key: PreparedOutputVerifyingKey,
    cv: ValueCommitment,
    cmu: ExtractedNoteCommitment,
    epk: jubjub::ExtendedPoint,
}

fn load(
    path: &Path,
    width: usize,
    kind: SaplingParameterKind,
) -> Result<(Vec<u8>, ZcashParameters)> {
    let mut bytes = Vec::with_capacity(width);
    File::open(path)
        .context("open pinned Sapling parameters")?
        .take((width + 1) as u64)
        .read_to_end(&mut bytes)
        .context("read pinned Sapling parameters")?;
    ensure!(
        bytes.len() == width,
        "wrong published Sapling parameter length"
    );
    let native = load_published_parameters(&bytes, kind)
        .map_err(|_| anyhow!("authenticate or decode published Sapling {kind:?} parameters"))?;
    Ok((bytes, native))
}

fn field(bytes: [u8; 32]) -> Result<ReferenceScalar> {
    Option::from(ReferenceScalar::from_bytes(&bytes)).context("noncanonical public field")
}

fn jubjub_scalar(bytes: &[u8; 32]) -> Result<jubjub::Fr> {
    Option::from(jubjub::Fr::from_bytes(bytes)).context("noncanonical fixture scalar")
}

fn native_scalar(bytes: &[u8; 32]) -> Result<ProductJubjubScalar> {
    ProductJubjubScalar::from_bytes_le(bytes)
        .map_err(|_| anyhow!("noncanonical native fixture scalar"))
}

fn trapdoor(bytes: [u8; 32]) -> Result<ValueCommitTrapdoor> {
    Option::from(ValueCommitTrapdoor::from_bytes(bytes)).context("noncanonical value trapdoor")
}

fn commitment(value: u64, blind: &ValueCommitTrapdoor) -> Result<ValueCommitment> {
    let bytes = ValueCommitment::derive(NoteValue::from_raw(value), blind.clone()).to_bytes();
    Option::from(ValueCommitment::from_bytes_not_small_order(&bytes))
        .context("invalid Sapling value commitment")
}

fn point_wire(u: ReferenceScalar, v: ReferenceScalar) -> [u8; 32] {
    let mut bytes = v.to_bytes();
    bytes[31] |= (u.to_bytes()[0] & 1) << 7;
    bytes
}

fn native_binding_key(
    spend: &ValueCommitment,
    output: &ValueCommitment,
    balance: i64,
) -> Result<[u8; 32]> {
    ensure!(balance == -1, "wrong signed synthetic balance");
    let spend = JubJubPoint::from_bytes(&spend.to_bytes())
        .map_err(|_| anyhow!("bad proved Spend commitment"))?;
    let output = JubJubPoint::from_bytes(&output.to_bytes())
        .map_err(|_| anyhow!("bad proved Output commitment"))?;
    // Subtracting the value generator times the fixture's balance adds the generator.
    let binding_key = spend
        .add(&output.neg())
        .add(&value_commitment_value_generator());
    let mut bytes = [0; 32];
    binding_key
        .to_bytes_compressed(&mut bytes)
        .map_err(|_| anyhow!("encode native binding key"))?;
    Ok(bytes)
}

fn blinders(seed: [u8; 32]) -> [ReferenceScalar; 2] {
    let mut rng = ChaCha20Rng::from_seed(&seed);
    std::array::from_fn(|_| loop {
        let mut bytes = [0; 32];
        rng.next_bytes(bytes.len(), &mut bytes);
        let scalar = Option::<ReferenceScalar>::from(ReferenceScalar::from_bytes(&bytes));
        ct_zeroize(&mut bytes);
        if let Some(scalar) = scalar.filter(|scalar| *scalar != ReferenceScalar::ZERO) {
            return scalar;
        }
    })
}

fn product_blinders(values: [ReferenceScalar; 2]) -> [ProductScalar; 2] {
    values.map(|value| {
        ProductScalar::from_bytes_le(&value.to_bytes()).expect("canonical fixture blinder")
    })
}

fn read_proof(wire: &[u8; PROOF_BYTES]) -> Result<groth16::Proof<Bls12>> {
    let mut bytes = wire.as_slice();
    let proof =
        groth16::Proof::<Bls12>::read(&mut bytes).context("decode canonical Sapling proof")?;
    ensure!(bytes.is_empty(), "trailing bytes after Sapling proof");
    Ok(proof)
}

fn check_proof<const N: usize>(
    proof: &ProductProof,
    public: &[ProductScalar],
    expected: &[ReferenceScalar; N],
    key: &VerifyingKey,
) -> Result<[u8; PROOF_BYTES]> {
    ensure!(public.len() == N, "wrong positional Sapling public width");
    for (index, (actual, expected)) in public.iter().zip(expected).enumerate() {
        let mut bytes = [0; 32];
        actual.to_bytes_le(&mut bytes);
        ensure!(
            bytes == expected.to_bytes(),
            "Sapling public field {index} differs"
        );
    }
    let wire =
        ZcashProofBytes::encode(proof).map_err(|_| anyhow!("encode native Sapling proof"))?;
    let mut roundtrip = Vec::with_capacity(PROOF_BYTES);
    read_proof(&wire)?.write(&mut roundtrip)?;
    ensure!(
        roundtrip == wire,
        "official Sapling proof round-trip differs"
    );
    verify_with_scalars(key, &wire, public).map_err(|_| anyhow!("verify native Sapling proof"))?;
    Ok(wire)
}

fn prove_spend(
    path: &Path,
    witness: &SpendWitness,
    expected: &[ReferenceScalar; 7],
    blinders: [ReferenceScalar; 2],
) -> Result<([u8; PROOF_BYTES], PreparedSpendVerifyingKey)> {
    let (bytes, product) = load(path, SPEND_BYTES, SaplingParameterKind::Spend)?;
    let reference = SpendParameters::read(bytes.as_slice(), true)
        .context("decode official Spend parameters")?
        .prepared_verifying_key();
    drop(bytes);
    let key = product.verifying_key();
    let [r, s] = product_blinders(blinders);
    let (proof, inputs) = prove_spend_under_ceremony_params_with_randomness(
        product,
        witness,
        spend_fixture::DEPTH,
        &r,
        &s,
    )
    .map_err(|_| anyhow!("create native Sapling Spend proof"))?;
    Ok((check_proof(&proof, &inputs, expected, &key)?, reference))
}

fn prove_output(
    path: &Path,
    witness: &OutputWitness,
    expected: &[ReferenceScalar; 5],
    blinders: [ReferenceScalar; 2],
) -> Result<([u8; PROOF_BYTES], PreparedOutputVerifyingKey)> {
    let (bytes, product) = load(path, OUTPUT_BYTES, SaplingParameterKind::Output)?;
    let reference = OutputParameters::read(bytes.as_slice(), true)
        .context("decode official Output parameters")?
        .prepared_verifying_key();
    drop(bytes);
    let key = product.verifying_key();
    let [r, s] = product_blinders(blinders);
    let (proof, inputs) =
        prove_output_under_ceremony_params_with_randomness(product, witness, &r, &s)
            .map_err(|_| anyhow!("create native Sapling Output proof"))?;
    Ok((check_proof(&proof, &inputs, expected, &key)?, reference))
}

struct SignatureEntropy<'a> {
    bytes: &'a [u8; 80],
    used: bool,
}

impl TryRng for SignatureEntropy<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("pinned RedJubjub signer requests one 80-byte fill")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("pinned RedJubjub signer requests one 80-byte fill")
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        assert!(
            !self.used && destination.len() == self.bytes.len(),
            "wrong reference signer entropy request"
        );
        destination.copy_from_slice(self.bytes);
        self.used = true;
        Ok(())
    }
}

impl TryCryptoRng for SignatureEntropy<'_> {}

fn reference_sign<T: SigType>(key: &SigningKey<T>, entropy: &[u8; 80]) -> Result<[u8; 64]> {
    let mut entropy = SignatureEntropy {
        bytes: entropy,
        used: false,
    };
    let signature = key.sign(&mut entropy, &MESSAGE);
    ensure!(
        entropy.used,
        "reference signer did not read fixture entropy"
    );
    Ok(signature.into())
}

fn check_spend(
    context: &mut SaplingVerificationContext,
    spend: &SpendProof,
    message: &[u8; 32],
    auth: [u8; 64],
) -> Result<bool> {
    Ok(context.check_spend(
        &spend.cv,
        spend.anchor,
        &spend.nullifier,
        spend.rk,
        message,
        Signature::from(auth),
        read_proof(&spend.wire)?,
        &spend.key,
    ))
}

fn checked_pair(
    spend: &SpendProof,
    output: &OutputProof,
    auth: [u8; 64],
) -> Result<SaplingVerificationContext> {
    let mut context = SaplingVerificationContext::new();
    ensure!(
        check_spend(&mut context, spend, &MESSAGE, auth)?,
        "official context rejected Spend proof or authorization"
    );
    ensure!(
        context.check_output(
            &output.cv,
            output.cmu,
            output.epk,
            read_proof(&output.wire)?,
            &output.key,
        ),
        "official context rejected Output proof"
    );
    Ok(context)
}

fn main() -> Result<()> {
    let mut paths = env::args_os().skip(1);
    let spend_path = paths
        .next()
        .context("supply the pinned Spend parameter file")?;
    let output_path = paths
        .next()
        .context("supply the pinned Output parameter file")?;
    ensure!(
        paths.next().is_none(),
        "expected Spend and Output parameter files only"
    );

    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let key = ExtendedSpendingKey::master(&seed).context("synthetic ZIP32 key")?;
    let (_, address) = key.default_address();
    let viewing = key.expsk().proof_generation_key().to_viewing_key();
    let fixture = spend_fixture::build()?;
    let spend_witness = fixture.product;
    let spend_public: [ReferenceScalar; 7] = fixture.public[1..].try_into()?;
    ensure!(
        fixture.public[0] == ReferenceScalar::ONE,
        "wrong Spend fixture One slot"
    );
    let gd = address
        .diversifier()
        .g_d()
        .context("synthetic ZIP32 diversifier")?;
    ensure!(
        gd.to_bytes() == spend_witness.g_d
            && address.pk_d().inner().to_bytes() == spend_witness.pk_d,
        "ZIP32 address differs from Spend fixture"
    );
    let position = spend_witness
        .auth_path
        .iter()
        .enumerate()
        .fold(0u64, |pos, (height, (_, right))| {
            pos | (u64::from(*right) << height)
        });
    ensure!(position == 5, "wrong Spend fixture position");
    let spend_rcm = jubjub_scalar(&spend_witness.rcm)?;
    let spend_note = Note::from_parts(
        address,
        NoteValue::from_raw(spend_witness.value),
        Rseed::BeforeZip212(spend_rcm),
    );
    let raw_nf = spend_note.nf(viewing.nk(), position).0;
    let mut nf_low = raw_nf;
    nf_low[31] &= 0x3f;
    ensure!(
        [
            field(nf_low)?,
            ReferenceScalar::from(u64::from(raw_nf[31] >> 6))
        ] == spend_public[5..],
        "raw Spend nullifier differs from proved limbs"
    );

    let output_value = spend_witness
        .value
        .checked_add(1)
        .context("synthetic Output amount overflow")?;
    let balance = i64::try_from(spend_witness.value)? - i64::try_from(output_value)?;
    ensure!(balance == -1, "wrong synthetic balance");
    let mut output_rcv = [0x43; 32];
    output_rcv[31] = 0x06;
    let mut output_esk = [0x8a; 32];
    output_esk[31] = 0x08;
    let output_witness = OutputWitness {
        value: output_value,
        rcv: output_rcv,
        g_d: spend_witness.g_d,
        pk_d: spend_witness.pk_d,
        rcm: spend_witness.rcm,
        esk: output_esk,
    };
    let output_note = Note::from_parts(
        address,
        NoteValue::from_raw(output_value),
        Rseed::BeforeZip212(spend_rcm),
    );
    let cmu = output_note.cmu();
    let epk = jubjub::ExtendedPoint::from(gd * jubjub_scalar(&output_esk)?);
    let spend_trapdoor = trapdoor(spend_witness.rcv)?;
    let output_trapdoor = trapdoor(output_rcv)?;
    let spend_cv = commitment(spend_witness.value, &spend_trapdoor)?;
    let output_cv = commitment(output_value, &output_trapdoor)?;
    ensure!(
        spend_cv.to_bytes() == point_wire(spend_public[2], spend_public[3]),
        "wrong Spend value commitment fields"
    );
    let cv = output_cv.as_inner().to_affine();
    let epk_affine = epk.to_affine();
    let output_public = [
        cv.get_u(),
        cv.get_v(),
        epk_affine.get_u(),
        epk_affine.get_v(),
        field(cmu.to_bytes())?,
    ];

    let spend_blinders = blinders([0x61; 32]);
    let output_blinders = blinders([0x62; 32]);
    ensure!(
        spend_blinders[0] != spend_blinders[1]
            && output_blinders[0] != output_blinders[1]
            && spend_blinders
                .iter()
                .all(|value| !output_blinders.contains(value)),
        "repeated fixture proof blinders"
    );
    let (spend_wire, spend_vk) = prove_spend(
        Path::new(&spend_path),
        &spend_witness,
        &spend_public,
        spend_blinders,
    )?;
    let (output_wire, output_vk) = prove_output(
        Path::new(&output_path),
        &output_witness,
        &output_public,
        output_blinders,
    )?;
    ensure!(
        spend_wire != output_wire,
        "fixture Spend and Output proofs must be distinct"
    );
    println!("Authenticated published Sapling Spend and Output ceremony parameters");
    println!("Matched 7 canonical Sapling Spend and 5 canonical Sapling Output public inputs");

    let ar = jubjub_scalar(&spend_witness.ar)?;
    let rsk = key.expsk().ask().randomize(&ar);
    let rk = VerificationKey::<SpendAuth>::from(&rsk);
    let rk_bytes: [u8; 32] = rk.into();
    let mut ask_bytes = key.expsk().ask().to_bytes();
    let native_ask = native_scalar(&ask_bytes);
    ct_zeroize(&mut ask_bytes);
    let mut native_rsk = [0; 32];
    native_ask?
        .add(&native_scalar(&spend_witness.ar)?)
        .to_bytes_le(&mut native_rsk);
    let native_rk =
        reddsa::jubjub_public_from_secret(&native_rsk, &reddsa::jubjub_spend_auth_generator());
    let auth = reddsa::jubjub_auth_sign(&native_rsk, &MESSAGE, &AUTH_ENTROPY);
    ct_zeroize(&mut native_rsk);
    let auth = auth.map_err(|_| anyhow!("native Sapling SpendAuth signing"))?;
    ensure!(
        native_rk.map_err(|_| anyhow!("native Sapling randomized key"))? == rk_bytes
            && rk_bytes == point_wire(spend_public[0], spend_public[1]),
        "SpendAuth key differs from proved randomized key"
    );

    let bsk = (spend_trapdoor - &output_trapdoor).into_bsk();
    let mut sum = CommitmentSum::zero();
    sum += &spend_cv;
    sum -= &output_cv;
    let bvk = sum.into_bvk(balance);
    let bvk_bytes: [u8; 32] = bvk.into();
    let mut native_bsk = [0; 32];
    native_scalar(&spend_witness.rcv)?
        .add(&native_scalar(&output_rcv)?.neg())
        .to_bytes_le(&mut native_bsk);
    let native_bvk =
        reddsa::jubjub_public_from_secret(&native_bsk, &reddsa::jubjub_binding_generator());
    let binding = reddsa::jubjub_binding_sign(&native_bsk, &MESSAGE, &BINDING_ENTROPY);
    ct_zeroize(&mut native_bsk);
    let binding = binding.map_err(|_| anyhow!("native Sapling Binding signing"))?;
    ensure!(
        <[u8; 32]>::from(VerificationKey::<Binding>::from(&bsk)) == bvk_bytes
            && native_bvk.map_err(|_| anyhow!("native Sapling binding key"))? == bvk_bytes
            && native_binding_key(&spend_cv, &output_cv, balance)? == bvk_bytes,
        "Binding key differs from proved commitments and balance"
    );
    println!("Matched proof-bound Sapling SpendAuth and balance-derived Binding keys");

    let official_auth = reference_sign(&rsk, &AUTH_ENTROPY)?;
    let official_binding = reference_sign(&bsk, &BINDING_ENTROPY)?;
    ensure!(
        auth == official_auth && binding == official_binding,
        "Sapling signature bytes differ"
    );
    ensure!(
        rk.verify(&MESSAGE, &Signature::from(auth)).is_ok()
            && bvk.verify(&MESSAGE, &Signature::from(binding)).is_ok()
            && reddsa::jubjub_auth_verify(&rk_bytes, &MESSAGE, &official_auth)
            && reddsa::jubjub_binding_verify(&bvk_bytes, &MESSAGE, &official_binding),
        "cross-verification of Sapling signatures failed",
    );
    println!("Matched exact 64-byte Sapling SpendAuth and Binding signatures");

    let spend = SpendProof {
        wire: spend_wire,
        key: spend_vk,
        cv: spend_cv,
        anchor: spend_public[4],
        nullifier: raw_nf,
        rk,
    };
    let output = OutputProof {
        wire: output_wire,
        key: output_vk,
        cv: output_cv,
        cmu,
        epk,
    };
    ensure!(
        checked_pair(&spend, &output, auth)?.final_check(
            balance,
            &MESSAGE,
            Signature::from(binding)
        ),
        "official context rejected Sapling Binding signature"
    );
    println!(
        "Verified one Sapling Spend and one Output proof and both signatures at value balance -1"
    );

    let mut different = MESSAGE;
    different[0] ^= 1;
    ensure!(
        !check_spend(
            &mut SaplingVerificationContext::new(),
            &spend,
            &different,
            auth
        )?,
        "official context accepted changed SpendAuth message"
    );
    ensure!(
        !checked_pair(&spend, &output, auth)?.final_check(
            balance,
            &different,
            Signature::from(binding)
        ),
        "official context accepted changed Binding message"
    );
    ensure!(
        !checked_pair(&spend, &output, auth)?.final_check(0i64, &MESSAGE, Signature::from(binding)),
        "official context accepted wrong value balance"
    );
    println!("Rejected changed Sapling authorization messages and incorrect value balance");
    Ok(())
}
