//! Aleo account key derivation — OFFICIAL snarkVM 4.12.0 semantics
//! (verified against the fetched crate sources; see the per-step
//! citations in `tests/aleo/keys.rs`).
//!
//! ```text
//! sk_sig   = HashToScalar_PSD2(EncodeToF("AleoAccountSignatureSecretKey0") || seed)
//! r_sig    = HashToScalar_PSD2(EncodeToF("AleoAccountSignatureRandomizer0.0") || seed)
//! pk_sig   = g_scalar_multiply(sk_sig)   pr_sig = g_scalar_multiply(r_sig)
//! sk_prf   = HashToScalar_PSD4(pk_sig.x || pr_sig.x)
//! view_key = sk_sig + r_sig + sk_prf
//! address  = g_scalar_multiply(view_key)
//! ```
//!
//! - `seed` is a BLS12-377 `Fr` field element (32-byte serialization);
//!   `PrivateKey::try_from(seed)` in snarkVM is this entry point.
//!   Anchor: seed `1` derives the official address
//!   `aleo1tmr2hjn0dplqxfw2j0z7eh6tn58ftmwh654gk64nx92qp02a8ygq55av4w`.
//! - `EncodeToF(s)` is the string bytes as a little-endian integer
//!   reduced mod `Fr`'s prime (computed here by `Fr` accumulation,
//!   which performs the reduction step by step).
//! - `HashToScalar_PSDn` runs on the MainnetV0 *network* Poseidon
//!   instances, whose sponge domains are `"AleoPoseidon2"` /
//!   `"AleoPoseidon4"` (not this crate's generic `Poseidon2` /
//!   `Poseidon4::hash` domains `"Poseidon2"` / `"Poseidon4"`), and
//!   converts the hash output to a scalar by *lossy truncation*
//!   (`Scalar::from_field_lossy`: keep the low
//!   `size_in_data_bits` = 250 bits), NOT reduction mod the
//!   EdwardsBLS12 subgroup order `n`.
//! - `g_scalar_multiply(s)` sums `GENERATOR_G[i]` over the set bits
//!   of `s`, where `GENERATOR_G[0]` is
//!   `Blake2Xs::hash_to_curve("AleoAccountEncryptionAndSignatureScheme0")`
//!   and each next base is the previous doubled. Since
//!   `GENERATOR_G[i] = 2^i * GENERATOR_G[0]`, the sum equals
//!   `GENERATOR_G[0] * s` under ordinary scalar multiplication;
//!   this module uses that identity (via the existing CT
//!   `CurvePoint::mul`) instead of materializing 251 bases.
//!   `pk_sig.x`/`pr_sig.x` are affine x-coordinates (field elements).
//!
//! ## Constant-time posture
//!
//! Poseidon absorption is straight-line `Fr` arithmetic over a
//! fixed-length input slice; the lossy `Fr`-to-scalar conversion is
//! a fixed mask-and-decode (no data-dependent branch: the result is
//! `< 2^250 < n` by construction); scalar addition uses the
//! existing branchless Edwards scalar field; point scalar
//! multiplication uses the existing CT `CurvePoint::mul` schedule
//! (the `GENERATOR_G[0] * s` identity above). The hash-to-curve
//! base generation operates only on the public domain string, so
//! its try-and-increment and Tonelli–Shanks branches depend only
//! on public values. Affine conversion for the x-coordinates is a
//! Fermat inversion (public exponent, fixed schedule). No
//! `*_vartime` path is added anywhere. Byte decoding of the seed
//! is the standard public-validity decode (branchless range check
//! inside `Fr::from_bytes_be`, error return on non-canonical input).
//!
//! Secret types intentionally derive neither `Debug` nor `Clone`.

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar};
use bu_curves::curve::traits::CurvePoint;
use bu_core::error::{Error, Result};
use bu_core::hash::{Blake2s, Blake2sTreeParams};
use crate::hash::AleoPoseidon;

use super::address::AleoAddress;

/// Domain string for `sk_sig` (protocol fact, key-derivation docs).
const DOMAIN_SK_SIG: &str = "AleoAccountSignatureSecretKey0";
/// Domain string for `r_sig` (protocol fact, key-derivation docs).
const DOMAIN_R_SIG: &str = "AleoAccountSignatureRandomizer0.0";

/// `EncodeToF`: string bytes as a little-endian integer, reduced
/// mod the `Fr` prime. The string is a public constant, so plain
/// (public-value) field arithmetic is appropriate here.
fn encode_to_f(domain: &str) -> Fr {
    let mut value = Fr::zero();
    let mut place = Fr::one();
    let base = Fr::from_u64(256);
    for &byte in domain.as_bytes() {
        value = value.add(&Fr::from_u64(u64::from(byte)).mul(&place));
        place = place.mul(&base);
    }
    value
}

/// snarkVM `Scalar::from_field_lossy`: truncate the `Fr` LE bit
/// string to the scalar field's `size_in_data_bits` (250 = the
/// 251-bit subgroup modulus minus one) and read it as a scalar.
/// This is truncation, NOT reduction mod `n`; the result is
/// `< 2^250 < n`, so the canonical scalar decode always succeeds
/// (the error arm is unreachable by construction and mapped rather
/// than unwrapped so the secret path stays panic-free).
pub(super) fn scalar_from_fr_lossy(value: &Fr) -> Result<EdwardsBls12Scalar> {
    let mut le = [0u8; 32];
    value.to_bytes_le(&mut le);
    // Keep bits 0..250: byte 31 holds bits 248..255; keep 248,249.
    le[31] &= 0x03;
    let mut be = [0u8; 32];
    for i in 0..32 {
        be[i] = le[31 - i];
    }
    EdwardsBls12Scalar::from_bytes_be(&be).map_err(|_| Error::InvalidScalar)
}

/// Hash fields in the official Aleo network domain and truncate to the low 250 bits.
/// Rates 2, 4, and 8 are supported.
pub fn network_hash_to_scalar<const RATE: usize>(inputs: &[Fr]) -> Result<EdwardsBls12Scalar> {
    let field = AleoPoseidon::<RATE>::network_hash(inputs).map_err(|_| Error::Unsupported)?;
    scalar_from_fr_lossy(&field)
}

// ---------------------------------------------------------------------------
// GENERATOR_G base (`Blake2Xs::hash_to_curve`) for `g_scalar_multiply`.
// Public-input only (the domain string is a constant), mirroring the
// Dart `hash_to_curve.dart` derivation and snarkVM 4.12.0
// `console/algorithms/src/blake2xs/{mod,hash_to_curve}.rs`:
//   digest_k = Blake2Xs("AleoHtC0", "{domain} in {k}", 32 bytes),
//   point    = from_random_bytes(digest_k) * cofactor(4),
// first non-identity for k = 0..128.
// ---------------------------------------------------------------------------

/// snarkVM `Blake2Xs::evaluate` for a 32-byte output: BLAKE2s root
/// (`hash_length 32`, `node_offset = 32 << 32`, persona applied),
/// then one BLAKE2s output block (fanout 0, max_depth 0,
/// max_leaf_length 32, `node_offset = (32 << 32) | 0`,
/// inner_hash_length 32, persona applied) over the root digest.
/// Mirrors `bu_core`'s `Blake2Xs` parameter blocks plus the persona
/// that its curated XOF type does not expose.
fn blake2xs_evaluate_32(input: &[u8], persona: &[u8; 8]) -> Result<[u8; 32]> {
    let persona = Some(*persona);
    let mut root_hasher = Blake2s::new_with_tree(
        32,
        None,
        Some(&Blake2sTreeParams {
            fanout: 1,
            max_depth: 1,
            leaf_size: 0,
            node_offset: 32u64 << 32,
            node_depth: 0,
            inner_digest_length: 0,
            last_node: false,
            salt: None,
            personal: persona,
        }),
    )
    .map_err(|_| Error::InvalidPoint)?;
    root_hasher.update(input);
    let mut root_digest = [0u8; 32];
    root_hasher
        .finalize_into(&mut root_digest)
        .map_err(|_| Error::InvalidPoint)?;
    let mut block_hasher = Blake2s::new_with_tree(
        32,
        None,
        Some(&Blake2sTreeParams {
            fanout: 0,
            max_depth: 0,
            leaf_size: 32,
            node_offset: 32u64 << 32,
            node_depth: 0,
            inner_digest_length: 32,
            last_node: false,
            salt: None,
            personal: persona,
        }),
    )
    .map_err(|_| Error::InvalidPoint)?;
    block_hasher.update(&root_digest);
    let mut out = [0u8; 32];
    block_hasher
        .finalize_into(&mut out)
        .map_err(|_| Error::InvalidPoint)?;
    Ok(out)
}

// Tonelli–Shanks constants for `Fr` (public inputs only here),
// mirroring `bu_curves::curve::edwards_bls12` (`r - 1 = Q * 2^47`,
// smallest quadratic non-residue 11).
const TS_S: u32 = 47;
const TS_EXP_HALF: [u64; 4] = [
    0x8508c00000000000,
    0xacd53b7f68000000,
    0x305a268f2e1bd800,
    0x955b2af4d1652ab,
];
const TS_EXP_Q: [u64; 4] = [
    0xedfda00000021423,
    0x9a3cb86f6002b354,
    0xcabd34594aacc168,
    0x0000000000002556,
];
const TS_EXP_Q1H: [u64; 4] = [
    0x76fed00000010a12,
    0x4d1e5c37b00159aa,
    0x655e9a2ca55660b4,
    0x00000000000012ab,
];
const TS_C0_BE: [u8; 32] = [
    0x0f, 0x4f, 0x58, 0xd6, 0xb3, 0x38, 0xdb, 0x36, 0x48, 0x0b, 0x0d, 0xa0, 0x8d, 0x4f, 0xf3, 0x9b,
    0xe5, 0xc1, 0xf1, 0xb8, 0x40, 0x59, 0xd4, 0xcd, 0x72, 0x68, 0x69, 0xaa, 0xa6, 0x23, 0x87, 0x5c,
];

/// Square root in `Fr` via Tonelli–Shanks (public-input helper for
/// hash-to-curve; `None` for non-residues).
fn sqrt_fr(x: &Fr) -> Option<Fr> {
    let one = Fr::one();
    if x.is_zero() {
        return Some(Fr::zero());
    }
    if x.pow_le(&TS_EXP_HALF).ct_eq(&one) == 0 {
        return None;
    }
    let mut r = x.pow_le(&TS_EXP_Q1H);
    let mut t = x.pow_le(&TS_EXP_Q);
    let mut c = Fr::from_bytes_be(&TS_C0_BE).ok()?;
    let mut m = TS_S;
    while t.ct_eq(&one) == 0 {
        let mut t2i = t.square();
        let mut i: u32 = 1;
        while t2i.ct_eq(&one) == 0 {
            t2i = t2i.square();
            i += 1;
            if i >= m {
                return None;
            }
        }
        let mut b = c;
        for _ in 0..(m - i - 1) {
            b = b.square();
        }
        r = r.mul(&b);
        c = b.square();
        t = t.mul(&c);
        m = i;
    }
    if r.square().ct_eq(x) == 1 {
        Some(r)
    } else {
        None
    }
}

/// Canonical numeric comparison of two `Fr` elements (by their
/// big-endian encodings). Public hash outputs only.
fn fr_canonical_cmp(a: &Fr, b: &Fr) -> core::cmp::Ordering {
    let mut ab = [0u8; 32];
    let mut bb = [0u8; 32];
    a.to_bytes_be(&mut ab);
    b.to_bytes_be(&mut bb);
    ab.cmp(&bb)
}

/// snarkVM twisted-Edwards `from_random_bytes` for EdwardsBLS12:
/// the digest is the LE `x` coordinate with the EdwardsFlags sign
/// bit in bit 255 of the last byte (excess bits 253..254 masked
/// away); `x >= r`, a zero denominator, or a non-residue `y^2`
/// yield `None`; `x == 0` yields the identity; otherwise
/// `y^2 = (-x^2 - 1) / (d x^2 - 1)` (`a = -1`, `d = 3021`) and the
/// root is chosen lexicographically smallest unless the flag is
/// set, in which case the largest root is chosen.
fn point_from_random_bytes(digest: &[u8; 32]) -> Option<EdwardsBls12Point> {
    let greatest = digest[31] & 0x80 != 0;
    let mut masked = *digest;
    masked[31] &= 0x1f;
    let x = Fr::from_bytes_le(&masked).ok()?;
    if x.is_zero() {
        return Some(EdwardsBls12Point::identity());
    }
    let x2 = x.square();
    let numerator = Fr::zero().sub(&x2).sub(&Fr::one());
    let denominator = Fr::from_u64(3021).mul(&x2).sub(&Fr::one());
    let y2 = numerator.mul(&denominator.invert().ok()?);
    let y = sqrt_fr(&y2)?;
    let neg_y = y.neg();
    let y_is_less = fr_canonical_cmp(&y, &neg_y) == core::cmp::Ordering::Less;
    let chosen_y = if y_is_less ^ greatest { y } else { neg_y };
    Some(EdwardsBls12Point::from_affine_coords(x, chosen_y))
}

/// `Blake2Xs::hash_to_curve` for EdwardsBLS12: try
/// `"{domain} in {k}"` for `k = 0..128`, clear the cofactor (x4),
/// return the first non-identity point. Errors only in the
/// (cryptographically unreachable) exhausted-counter case.
fn hash_to_curve_edwards(domain: &str) -> Result<EdwardsBls12Point> {
    for k in 0..128u32 {
        // Message buffer: longest domain here is 41 bytes plus
        // " in 127" (7) fits comfortably in 64.
        let mut msg = [0u8; 64];
        let d = domain.as_bytes();
        msg[..d.len()].copy_from_slice(d);
        let mut len = d.len();
        for &b in b" in ".iter() {
            msg[len] = b;
            len += 1;
        }
        // Decimal counter, most-significant digit first.
        let mut digits = [0u8; 3];
        let mut nd = 0usize;
        let mut v = k;
        loop {
            digits[nd] = b'0' + (v % 10) as u8;
            nd += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for i in (0..nd).rev() {
            msg[len] = digits[i];
            len += 1;
        }
        let digest = blake2xs_evaluate_32(&msg[..len], b"AleoHtC0")?;
        if let Some(point) = point_from_random_bytes(&digest) {
            let cleared = point.double().double();
            if cleared.ct_is_identity() == 0 {
                return Ok(cleared);
            }
        }
    }
    Err(Error::InvalidPoint)
}

/// MainnetV0 `GENERATOR_G[0]`: hash-to-curve of
/// `"AleoAccountEncryptionAndSignatureScheme0"`.
fn generator_g_base() -> Result<EdwardsBls12Point> {
    hash_to_curve_edwards("AleoAccountEncryptionAndSignatureScheme0")
}

/// MainnetV0 `g_scalar_multiply`: sum of `GENERATOR_G[i]` over the
/// set bits of `scalar`. `GENERATOR_G[i] = 2^i * GENERATOR_G[0]`,
/// so the sum is `GENERATOR_G[0] * scalar` (the identity snarkVM
/// itself asserts in `test_g_scalar_multiply`); computed here via
/// the CT `CurvePoint::mul` on the base point instead of a
/// materialized 251-entry table.
pub(super) fn g_scalar_multiply(scalar: &EdwardsBls12Scalar) -> Result<EdwardsBls12Point> {
    Ok(generator_g_base()?.mul(scalar))
}

/// Aleo private key: the seed together with the two scalars derived
/// from it. The full secret-path tuple `(seed, sk_sig, r_sig)`.
pub struct AleoPrivateKey {
    seed: Fr,
    sk_sig: EdwardsBls12Scalar,
    r_sig: EdwardsBls12Scalar,
}

impl AleoPrivateKey {
    /// Derive all private-key components from a seed field element.
    pub fn from_seed(seed: Fr) -> Result<Self> {
        let sk_sig = network_hash_to_scalar::<2>(&[encode_to_f(DOMAIN_SK_SIG), seed])?;
        let r_sig = network_hash_to_scalar::<2>(&[encode_to_f(DOMAIN_R_SIG), seed])?;
        Ok(Self {
            seed,
            sk_sig,
            r_sig,
        })
    }

    /// Derive from a 32-byte little-endian seed serialization
    /// (canonical `Fr` element; rejects values `>= R`).
    pub fn from_seed_le(bytes: &[u8; 32]) -> Result<Self> {
        let mut be = [0u8; 32];
        for i in 0..32 {
            be[i] = bytes[31 - i];
        }
        let seed = Fr::from_bytes_be(&be).map_err(|_| Error::InvalidPrivateKey)?;
        Self::from_seed(seed)
    }

    /// The seed field element (secret).
    pub fn seed(&self) -> Fr {
        self.seed
    }

    /// Write the seed as 32-byte little-endian.
    pub fn seed_to_bytes_le(&self, out: &mut [u8; 32]) {
        let mut be = [0u8; 32];
        self.seed.to_bytes_be(&mut be);
        for i in 0..32 {
            out[i] = be[31 - i];
        }
    }

    /// Signature secret scalar (secret).
    pub fn sk_sig(&self) -> EdwardsBls12Scalar {
        self.sk_sig
    }

    /// Signature randomizer scalar (secret).
    pub fn r_sig(&self) -> EdwardsBls12Scalar {
        self.r_sig
    }

    /// Derive the compute key `(pk_sig, pr_sig, sk_prf)`.
    pub fn compute_key(&self) -> Result<AleoComputeKey> {
        derive_compute_key(&self.sk_sig, &self.r_sig)
    }

    /// Derive the view key scalar `sk_sig + r_sig + sk_prf`
    /// (recomputes the compute key internally).
    pub fn view_key(&self) -> Result<AleoViewKey> {
        let compute = self.compute_key()?;
        let scalar = self
            .sk_sig
            .add(&self.r_sig)
            .add(&compute.sk_prf);
        Ok(AleoViewKey { scalar })
    }

    /// Derive the account address `g_scalar_multiply(view_key)`.
    pub fn address(&self) -> Result<AleoAddress> {
        self.view_key()?.address()
    }
}

/// Aleo compute key: public signature points plus the PRF seed
/// scalar. Shareable with third-party provers for delegated
/// proving; it cannot sign or decrypt (key-derivation docs).
/// `sk_prf` remains secret-shaped data, so no `Debug`/`Clone`.
pub struct AleoComputeKey {
    pk_sig: EdwardsBls12Point,
    pr_sig: EdwardsBls12Point,
    sk_prf: EdwardsBls12Scalar,
}

impl AleoComputeKey {
    /// Decode the 64-byte pair of canonical x-only signature points.
    pub fn from_bytes_le(bytes: &[u8; 64]) -> Result<Self> {
        let pk_sig = EdwardsBls12Point::from_bytes(&bytes[..32])?;
        let pr_sig = EdwardsBls12Point::from_bytes(&bytes[32..])?;
        Self::from_points(pk_sig, pr_sig)
    }

    fn from_points(pk_sig: EdwardsBls12Point, pr_sig: EdwardsBls12Point) -> Result<Self> {
        let (pk_x, _) = pk_sig.affine_xy()?;
        let (pr_x, _) = pr_sig.affine_xy()?;
        let sk_prf = network_hash_to_scalar::<4>(&[pk_x, pr_x])?;
        Ok(Self { pk_sig, pr_sig, sk_prf })
    }

    /// Derive the account address from the public compute-key components.
    pub fn address(&self) -> Result<AleoAddress> {
        let point = self.pk_sig.add(&self.pr_sig).add(&g_scalar_multiply(&self.sk_prf)?);
        Ok(AleoAddress::from_point(point))
    }

    /// `pk_sig = g_scalar_multiply(sk_sig)` (public).
    pub fn pk_sig(&self) -> EdwardsBls12Point {
        self.pk_sig
    }

    /// `pr_sig = g_scalar_multiply(r_sig)` (public).
    pub fn pr_sig(&self) -> EdwardsBls12Point {
        self.pr_sig
    }

    /// `sk_prf = HashToScalar_PSD4(pk_sig.x || pr_sig.x)` (secret).
    pub fn sk_prf(&self) -> EdwardsBls12Scalar {
        self.sk_prf
    }
}

fn derive_compute_key(
    sk_sig: &EdwardsBls12Scalar,
    r_sig: &EdwardsBls12Scalar,
) -> Result<AleoComputeKey> {
    let pk_sig = g_scalar_multiply(sk_sig)?;
    let pr_sig = g_scalar_multiply(r_sig)?;
    AleoComputeKey::from_points(pk_sig, pr_sig)
}

/// Aleo view key scalar (secret; decrypt capability for the
/// account's records). No `Debug`/`Clone`.
pub struct AleoViewKey {
    scalar: EdwardsBls12Scalar,
}

impl AleoViewKey {
    /// Parse a canonical 32-byte big-endian subgroup scalar
    /// encoding (rejects values `>= n`).
    pub fn from_bytes_be(bytes: &[u8; 32]) -> Result<Self> {
        let scalar =
            EdwardsBls12Scalar::from_bytes_be(bytes).map_err(|_| Error::InvalidScalar)?;
        Ok(Self { scalar })
    }

    /// The view key scalar (secret).
    pub fn scalar(&self) -> EdwardsBls12Scalar {
        self.scalar
    }

    /// Write the canonical 32-byte big-endian encoding.
    pub fn to_bytes_be(&self, out: &mut [u8; 32]) {
        self.scalar.to_bytes_be(out);
    }

    /// The account address `g_scalar_multiply(view_key)`.
    pub fn address(&self) -> Result<AleoAddress> {
        Ok(AleoAddress::from_point(g_scalar_multiply(&self.scalar)?))
    }
}

/// Packed byte length of [`AleoDerivedKeys`]: eight 32-byte fields.
pub const ALEO_DERIVED_PACKED_LEN: usize = 256;

/// All account key material derived from a seed, as fixed-size byte
/// arrays (scalars big-endian, points/seed/address compressed
/// little-endian per field name). Secret material, so — like the
/// other secret types in this module — no `Debug`/`Clone`.
///
/// Downstream signing with `sk_sig_be` inherits the H1/unverified
/// framing caveat of the `crate::aleo_schnorr` module docs.
pub struct AleoDerivedKeys {
    pub seed_le: [u8; 32],
    pub sk_sig_be: [u8; 32],
    pub r_sig_be: [u8; 32],
    pub pk_sig_le: [u8; 32],
    pub pr_sig_le: [u8; 32],
    pub sk_prf_be: [u8; 32],
    pub view_key_be: [u8; 32],
    pub address_le: [u8; 32],
}

/// Derive the full account key tuple from a 32-byte little-endian
/// seed ([`AleoPrivateKey::from_seed_le`], then its compute key,
/// view key `sk_sig + r_sig + sk_prf`, and address
/// `g_scalar_multiply(view_key)`).
/// An invalid seed fails with [`Error::InvalidPrivateKey`].
pub fn derive_account_keys(seed_le: &[u8; 32]) -> Result<AleoDerivedKeys> {
    let private_key = AleoPrivateKey::from_seed_le(seed_le)?;
    let compute = private_key.compute_key()?;
    let sk_sig = private_key.sk_sig();
    let r_sig = private_key.r_sig();
    let sk_prf = compute.sk_prf();
    let view_key = sk_sig.add(&r_sig).add(&sk_prf);
    let mut seed_le_out = [0u8; 32];
    private_key.seed_to_bytes_le(&mut seed_le_out);
    let mut sk_sig_be = [0u8; 32];
    sk_sig.to_bytes_be(&mut sk_sig_be);
    let mut r_sig_be = [0u8; 32];
    r_sig.to_bytes_be(&mut r_sig_be);
    let mut pk_sig_le = [0u8; 32];
    compute
        .pk_sig()
        .to_bytes_compressed(pk_sig_le.as_mut_slice())?;
    let mut pr_sig_le = [0u8; 32];
    compute
        .pr_sig()
        .to_bytes_compressed(pr_sig_le.as_mut_slice())?;
    let mut sk_prf_be = [0u8; 32];
    sk_prf.to_bytes_be(&mut sk_prf_be);
    let mut view_key_be = [0u8; 32];
    view_key.to_bytes_be(&mut view_key_be);
    let address = AleoAddress::from_point(g_scalar_multiply(&view_key)?);
    let mut address_le = [0u8; 32];
    address.to_bytes(&mut address_le)?;
    Ok(AleoDerivedKeys {
        seed_le: seed_le_out,
        sk_sig_be,
        r_sig_be,
        pk_sig_le,
        pr_sig_le,
        sk_prf_be,
        view_key_be,
        address_le,
    })
}

impl AleoDerivedKeys {
    /// Copy the fields into `out` in packed order (`seed_le`,
    /// `sk_sig_be`, `r_sig_be`, `pk_sig_le`, `pr_sig_le`, `sk_prf_be`,
    /// `view_key_be`, `address_le`) at 32-byte offsets 0..224.
    pub fn to_packed_bytes(&self, out: &mut [u8; 256]) -> Result<()> {
        out[0..32].copy_from_slice(&self.seed_le);
        out[32..64].copy_from_slice(&self.sk_sig_be);
        out[64..96].copy_from_slice(&self.r_sig_be);
        out[96..128].copy_from_slice(&self.pk_sig_le);
        out[128..160].copy_from_slice(&self.pr_sig_le);
        out[160..192].copy_from_slice(&self.sk_prf_be);
        out[192..224].copy_from_slice(&self.view_key_be);
        out[224..256].copy_from_slice(&self.address_le);
        Ok(())
    }
}
