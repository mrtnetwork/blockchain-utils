use anyhow::{ensure, Context, Result};
use bellman::gadgets::multipack::{bytes_to_bits_le, compute_multipacking};
use bls12_381::Scalar as ReferenceScalar;
use bu_curves::curve::{jubjub::JubJubPoint, traits::CurvePoint};
use bu_zcash::sapling::SpendWitness;
use group::{ff::Field, Curve, GroupEncoding};
use incrementalmerkletree::{Hashable, Level};
use sapling_crypto::{
    circuit::{Spend, SpendParameters},
    prover::SpendProver,
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
    zip32::ExtendedSpendingKey,
    MerklePath, Node, Note, PaymentAddress, Rseed,
};

pub(crate) const DEPTH: usize = 32;
const POSITION: u64 = 5;
const VALUE: u64 = 42_195_217;

pub(crate) const INPUT_LABELS: [&str; 8] = [
    "ONE", "rk.u", "rk.v", "cv.u", "cv.v", "anchor", "nf0", "nf1",
];

pub(crate) struct Fixture {
    pub reference: Spend,
    pub product: SpendWitness,
    pub public: [ReferenceScalar; 8],
}

fn scalar_jubjub(fill: u8, high: u8) -> jubjub::Fr {
    let mut bytes = [fill; 32];
    bytes[31] = high;
    Option::from(jubjub::Fr::from_bytes(&bytes)).expect("canonical synthetic Jubjub scalar")
}

fn field(bytes: [u8; 32]) -> Result<ReferenceScalar> {
    Option::<ReferenceScalar>::from(ReferenceScalar::from_bytes(&bytes))
        .context("noncanonical Sapling base field")
}

fn ensure_point_roundtrip(label: &str, compressed: [u8; 32]) -> Result<()> {
    let point = JubJubPoint::from_bytes(&compressed)
        .map_err(|error| anyhow::anyhow!("product {label} decode: {error:?}"))?;
    let mut reencoded = [0; 32];
    point
        .to_bytes_compressed(&mut reencoded)
        .map_err(|error| anyhow::anyhow!("product {label} encode: {error:?}"))?;
    ensure!(
        reencoded == compressed && point.ct_is_identity() == 0,
        "invalid shared {label}"
    );
    Ok(())
}

fn real_prefix_path(note: &Note, address: PaymentAddress) -> Result<(MerklePath, Node)> {
    let leaves: [Node; 8] = std::array::from_fn(|index| {
        if index as u64 == POSITION {
            Node::from_cmu(&note.cmu())
        } else {
            let index = index as u64;
            let filler = Note::from_parts(
                address,
                NoteValue::from_raw(10 + index),
                Rseed::BeforeZip212(jubjub::Fr::from(100 + index)),
            );
            Node::from_cmu(&filler.cmu())
        }
    });
    let parents: [Node; 4] = std::array::from_fn(|pair| {
        Node::combine(Level::from(0), &leaves[2 * pair], &leaves[2 * pair + 1])
    });
    let left = Node::combine(Level::from(1), &parents[0], &parents[1]);
    let right = Node::combine(Level::from(1), &parents[2], &parents[3]);
    let prefix_root = Node::combine(Level::from(2), &left, &right);

    let mut siblings = vec![leaves[4], parents[3], left];
    siblings.extend((3..DEPTH as u8).map(|level| Node::empty_root(Level::from(level))));
    let path = MerklePath::from_parts(siblings, POSITION.into())
        .map_err(|()| anyhow::anyhow!("invalid synthetic depth-32 path"))?;
    let root = path.root(Node::from_cmu(&note.cmu()));
    let root_from_full_prefix = (3..DEPTH as u8).fold(prefix_root, |node, level| {
        let level = Level::from(level);
        Node::combine(level, &node, &Node::empty_root(level))
    });
    ensure!(
        root == root_from_full_prefix,
        "position-5 path does not reach the eight-leaf prefix root"
    );
    Ok((path, root))
}

pub(crate) fn build() -> Result<Fixture> {
    let key_seed: [u8; 32] = std::array::from_fn(|index| index as u8);
    let key = ExtendedSpendingKey::master(&key_seed).context("synthetic ZIP32 key")?;
    let viewing = key.to_diversifiable_full_viewing_key();
    let (_, address) = viewing.default_address();
    let pgk = key.expsk().proof_generation_key();
    let vk = pgk.to_viewing_key();
    ensure!(
        viewing.fvk().vk == vk,
        "default address uses a different viewing key"
    );
    ensure!(
        vk.to_payment_address(*address.diversifier()) == Some(address),
        "default address does not bind the proof generation key"
    );

    let g_d = address
        .diversifier()
        .g_d()
        .context("ZIP32 diversifier")?
        .to_bytes();
    let pk_d = address.pk_d().inner().to_bytes();
    let ak = pgk.ak().to_bytes();
    for (name, compressed) in [("ak", ak), ("g_d", g_d), ("pk_d", pk_d)] {
        ensure_point_roundtrip(name, compressed)?;
    }

    let value = NoteValue::from_raw(VALUE);
    let rcv = scalar_jubjub(0x42, 0x06).to_bytes();
    let value_trapdoor = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(rcv))
        .context("canonical value commitment trapdoor")?;
    let rcm = scalar_jubjub(0x35, 0x02);
    let ar = scalar_jubjub(0x8a, 0x08);
    let note = Note::from_parts(address, value, Rseed::BeforeZip212(rcm));
    let (path, root) = real_prefix_path(&note, address)?;
    let anchor = root.to_bytes();
    ensure!(
        u64::from(path.position()) == POSITION,
        "path position changed"
    );

    let auth_path: [([u8; 32], bool); DEPTH] =
        std::array::from_fn(|i| (path.path_elems()[i].to_bytes(), (POSITION >> i) & 1 != 0));
    let product = SpendWitness {
        value: VALUE,
        rcv,
        ak,
        nsk: pgk.nsk().to_bytes(),
        g_d,
        pk_d,
        rcm: note.rcm().to_bytes(),
        ar: ar.to_bytes(),
        auth_path,
        anchor,
    };

    let rk = Option::<jubjub::AffinePoint>::from(jubjub::AffinePoint::from_bytes(vk.rk(ar).into()))
        .context("official randomized key coordinates")?;
    let cv = ValueCommitment::derive(value, value_trapdoor.clone());
    let cv = cv.as_inner().to_affine();
    let nf = note.nf(vk.nk(), POSITION);
    let nf_limbs = compute_multipacking::<ReferenceScalar>(&bytes_to_bits_le(&nf.0));
    let mut low = nf.0;
    low[31] &= 0x3f;
    let high = ReferenceScalar::from(u64::from(nf.0[31] >> 6));
    ensure!(
        nf_limbs == [field(low)?, high],
        "unexpected official nullifier packing"
    );
    let public = [
        ReferenceScalar::ONE,
        rk.get_u(),
        rk.get_v(),
        cv.get_u(),
        cv.get_v(),
        field(anchor)?,
        nf_limbs[0],
        nf_limbs[1],
    ];

    let reference = SpendParameters::prepare_circuit(
        pgk,
        *address.diversifier(),
        Rseed::BeforeZip212(rcm),
        value,
        ar,
        value_trapdoor,
        field(anchor)?,
        path,
    )
    .context("reference Spend witness construction")?;
    let opening = reference
        .value_commitment_opening
        .as_ref()
        .context("reference value commitment opening")?;
    let proof_generation = reference
        .proof_generation_key
        .as_ref()
        .context("reference proof generation key")?;
    ensure!(
        reference.payment_address == Some(address)
            && reference
                .commitment_randomness
                .map(|scalar| scalar.to_bytes())
                == Some(product.rcm)
            && reference.ar.map(|scalar| scalar.to_bytes()) == Some(product.ar)
            && reference.anchor.map(|scalar| scalar.to_bytes()) == Some(product.anchor)
            && opening.value.inner() == product.value
            && opening.randomness.to_bytes() == product.rcv
            && proof_generation.ak().to_bytes() == product.ak
            && proof_generation.nsk().to_bytes() == product.nsk,
        "reference and product witness fields differ"
    );
    ensure!(
        reference.auth_path.len() == DEPTH
            && reference
                .auth_path
                .iter()
                .map(|entry| entry.map(|(sibling, is_right)| (sibling.to_bytes(), is_right)))
                .eq(product.auth_path.iter().copied().map(Some)),
        "reference and product path vectors differ"
    );

    Ok(Fixture {
        reference,
        product,
        public,
    })
}
