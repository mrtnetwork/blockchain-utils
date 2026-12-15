// Verification excerpts from crates/bu-kimchi/src/mina_schnorr.rs.

use alloc::vec::Vec;

use bu_curves::curve::pallas::{Fe, PallasPoint, Scalar};
use bu_curves::curve::traits::CurvePoint;
use bu_signatures::signature::error::{SignatureError, SignatureResult};

use crate::mina_poseidon::{
    legacy_hash_with_prefix_state, Sponge, LEGACY_MAINNET_PREFIX_STATE,
    LEGACY_NONMAINNET_PREFIX_STATE,
};

/// Modern (Kimchi) `MinaSignatureMainnet` prefix state (Montgomery
/// limbs, from Dart `prefixHashes`).
const MODERN_MAINNET_PREFIX_STATE: [[u64; 4]; 3] = [
    [0x21724054b42a0831, 0x5b513f6207bde6fd, 0xacfd77a75d47762d, 0x3fc0f6a0bda9aa47],
    [0x900a2c93192f0ba8, 0x1a5ec612552cac7c, 0xcaeafe75a0039992, 0x23bd9c19cb371fbb],
    [0xd63eb662a9ac8360, 0xb619add750215c46, 0x265e11ce826f0108, 0x1687c5b3675ca4cd],
];

/// Modern (Kimchi) `CodaSignature*******` prefix state (Montgomery
/// limbs, from Dart `prefixHashes`).
const MODERN_NONMAINNET_PREFIX_STATE: [[u64; 4]; 3] = [
    [0x862dc24732f4ee53, 0x4f3b988f5f1caf42, 0x5f8f93118e0bc195, 0x155168d92b901b82],
    [0x5bb23bf6c5630f1b, 0x3c16480b82bfcfbb, 0x48749e5ebe7b3f3a, 0x264eab68bbf2cd17],
    [0xbfef76b52d8585d3, 0x16498941bc5b8a44, 0xa213de667826a487, 0x1bf8a3abbb7040a4],
];

/// A Mina Schnorr signature `{r: Fe, s: Scalar}`; wire form is
/// `r` LE || `s` LE (64 bytes), per the Dart reference.
#[derive(Clone, Copy, Debug)]
pub struct Signature {
    pub r: Fe,
    pub s: Scalar,
}

impl Signature {
    /// Parse exactly 64 bytes (`r` LE || `s` LE).
    pub fn from_bytes(bytes: &[u8]) -> SignatureResult<Self> {
        if bytes.len() != 64 {
            return Err(SignatureError::InvalidLength);
        }
        let mut r_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&bytes[..32]);
        let r = Fe::from_le_array(&r_bytes).map_err(|_| SignatureError::InvalidEncoding)?;
        let mut s_bytes = [0u8; 32];
        s_bytes.copy_from_slice(&bytes[32..]);
        let s = Scalar::from_bytes_le(&s_bytes).map_err(|_| SignatureError::InvalidEncoding)?;
        Ok(Self { r, s })
    }
}

/// Verifying key: a validated non-identity Pallas point.
#[derive(Clone, Copy, Debug)]
pub struct VerifyingKey(pub PallasPoint);

/// Hash input accepted by sign/verify: full base-field elements plus
/// `(value, bits)` packed entries (bits in `1..=255`).
#[derive(Clone, Copy, Debug)]
pub struct HashInput<'a> {
    pub fields: &'a [Fe],
    pub packed: &'a [(Fe, u8)],
}

/// Mina network selector used by the signature domain separator.
///
/// Mirrors Dart `MinaNetwork`: `devnet` and `testnet` share the wire
/// prefix and the network-id byte `0x00`; mainnet uses `0x01`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Mainnet,
    Devnet,
    Testnet,
}

impl Network {
    /// Map a wire network id (`0` = devnet/testnet family, `1` =
    /// mainnet) to a network; `0` canonicalizes to [`Network::Devnet`]
    /// (devnet and testnet are identical on the wire).
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Network::Devnet),
            1 => Some(Network::Mainnet),
            _ => None,
        }
    }
}

/// The official Mina signing generator: affine
/// `(1, 12418654782883325593414442427049395787963493412651469444558597405572177144507)`
/// from o1js `pallasGeneratorProjective` (Montgomery limbs from the
/// Dart reference), *not* `PallasPoint::generator()`.
pub const fn mina_generator() -> PallasPoint {
    PallasPoint::from_affine_mont_limbs(
        [
            0x34786d38fffffffd,
            0x992c350be41914ad,
            0xffffffffffffffff,
            0x3fffffffffffffff,
        ],
        [
            0x2f474795455d409d,
            0xb443b9b74b8255d9,
            0x270c412f2c9a5d66,
            0x08e00f71ba43dd6b,
        ],
    )
}

/// Reconstruct a validated non-identity verifying key from compressed
/// bytes. Length other than 32 is
/// [`SignatureError::InvalidLength`]; a decode failure or the identity
/// is [`SignatureError::InvalidPublicKey`].
pub fn verifying_key_from_bytes(bytes: &[u8]) -> SignatureResult<VerifyingKey> {
    if bytes.len() != 32 {
        return Err(SignatureError::InvalidLength);
    }
    let point = PallasPoint::from_compressed(bytes).map_err(|_| SignatureError::InvalidPublicKey)?;
    if point.is_identity() {
        return Err(SignatureError::InvalidPublicKey);
    }
    Ok(VerifyingKey(point))
}

/// Decode concatenated 32-byte LE base-field elements. A length that
/// is not a multiple of 32 is [`SignatureError::InvalidLength`]; a
/// non-canonical element is [`SignatureError::InvalidEncoding`].
pub fn fields_from_le_bytes(bytes: &[u8]) -> SignatureResult<Vec<Fe>> {
    if bytes.len() % 32 != 0 {
        return Err(SignatureError::InvalidLength);
    }
    let mut out = Vec::with_capacity(bytes.len() / 32);
    for chunk in bytes.chunks_exact(32) {
        let mut element = [0u8; 32];
        element.copy_from_slice(chunk);
        out.push(Fe::from_le_array(&element).map_err(|_| SignatureError::InvalidEncoding)?);
    }
    Ok(out)
}

/// Decode concatenated 33-byte packed entries (`value` LE32 || `bits`).
/// A length that is not a multiple of 33, or a zero bit length, is
/// [`SignatureError::InvalidLength`]; a non-canonical value is
/// [`SignatureError::InvalidEncoding`].
pub fn packed_from_bytes(bytes: &[u8]) -> SignatureResult<Vec<(Fe, u8)>> {
    if bytes.len() % 33 != 0 {
        return Err(SignatureError::InvalidLength);
    }
    let mut out = Vec::with_capacity(bytes.len() / 33);
    for chunk in bytes.chunks_exact(33) {
        let bits = chunk[32];
        if bits == 0 {
            return Err(SignatureError::InvalidLength);
        }
        let mut element = [0u8; 32];
        element.copy_from_slice(&chunk[..32]);
        let value = Fe::from_le_array(&element).map_err(|_| SignatureError::InvalidEncoding)?;
        out.push((value, bits));
    }
    Ok(out)
}

fn validate_packed(packed: &[(Fe, u8)]) -> SignatureResult<()> {
    for &(_, bits) in packed {
        if bits == 0 {
            return Err(SignatureError::InvalidLength);
        }
    }
    Ok(())
}

fn pow2(exponent: u8) -> Fe {
    let mut result = Fe::one();
    for _ in 0..exponent {
        result = result.double();
    }
    result
}

/// o1js `Chunked.pack_to_fields`, mirrored literally (including the
/// flush when the accumulated size reaches 255 bits).
pub(crate) fn pack_to_fields(fields: &[Fe], packed: &[(Fe, u8)]) -> Vec<Fe> {
    if packed.is_empty() {
        return fields.to_vec();
    }
    let mut result = fields.to_vec();
    let mut current = Fe::zero();
    let mut current_size: u32 = 0;
    for &(chunk, size) in packed {
        current_size += u32::from(size);
        if current_size < 255 {
            current = current.mul(&pow2(size)).add(&chunk);
        } else {
            result.push(current);
            current_size = u32::from(size);
            current = chunk;
        }
    }
    result.push(current);
    result
}

fn packed_bits(packed: &[(Fe, u8)]) -> Vec<u8> {
    let mut bits = Vec::new();
    for &(value, size) in packed {
        let le = value.to_le_bytes();
        for i in 0..usize::from(size) {
            bits.push((le[i >> 3] >> (i & 7)) & 1);
        }
    }
    bits
}

fn field_from_bits(bits: &[u8]) -> Fe {
    let mut bytes = [0u8; 32];
    for (i, &bit) in bits.iter().enumerate() {
        if bit != 0 {
            bytes[i >> 3] |= 1 << (i & 7);
        }
    }
    Fe::from_le_array(&bytes).unwrap_or_else(|_| Fe::zero())
}

/// o1js `packToFieldsLegacy`: keep fields, pack packed bits in
/// 254-bit chunks.
pub(crate) fn pack_legacy(fields: &[Fe], packed: &[(Fe, u8)]) -> Vec<Fe> {
    let bits = packed_bits(packed);
    let mut result = fields.to_vec();
    let mut offset = 0usize;
    while offset < bits.len() {
        let end = core::cmp::min(offset + 254, bits.len());
        result.push(field_from_bits(&bits[offset..end]));
        offset += 254;
    }
    result
}

fn prefix_state(network: Network, legacy: bool) -> [Fe; 3] {
    let limbs = match (network, legacy) {
        (Network::Mainnet, false) => MODERN_MAINNET_PREFIX_STATE,
        (_, false) => MODERN_NONMAINNET_PREFIX_STATE,
        (Network::Mainnet, true) => LEGACY_MAINNET_PREFIX_STATE,
        (_, true) => LEGACY_NONMAINNET_PREFIX_STATE,
    };
    [
        Fe::from_raw_mont(limbs[0]),
        Fe::from_raw_mont(limbs[1]),
        Fe::from_raw_mont(limbs[2]),
    ]
}

/// Challenge `e = hashWithPrefix(prefix(network), packed(message,
/// pk.x, pk.y, r))`, converted from `Fe` to `Scalar` by LE bytes. A
/// hash that is not a canonical scalar (`>= q`) is
/// [`SignatureError::InvalidEncoding`].
pub fn compute_challenge(
    message: &HashInput<'_>,
    public_x: &Fe,
    public_y: &Fe,
    r: &Fe,
    network: Network,
    legacy: bool,
) -> SignatureResult<Scalar> {
    validate_packed(message.packed)?;
    let mut fields = message.fields.to_vec();
    fields.push(*public_x);
    fields.push(*public_y);
    fields.push(*r);
    let hash = if legacy {
        let packed_fields = pack_legacy(&fields, message.packed);
        legacy_hash_with_prefix_state(prefix_state(network, true), &packed_fields)
    } else {
        let packed_fields = pack_to_fields(&fields, message.packed);
        let params = crate::mina_poseidon::Fp::new();
        let mut sponge = Sponge::from_state(&params, prefix_state(network, false));
        sponge.absorb_slice(&packed_fields);
        sponge.squeeze()
    };
    let le = hash.to_le_bytes();
    Scalar::from_bytes_le(&le).map_err(|_| SignatureError::InvalidEncoding)
}

/// Verify `R = s*G_mina - e*P`; rejects an identity verifying key,
/// an identity recovered point, an odd recovered `R.y`, and
/// `R.x != sig.r`.
pub fn verify(
    verifying_key: &VerifyingKey,
    message: &HashInput<'_>,
    signature: &Signature,
    network: Network,
    legacy: bool,
) -> SignatureResult<()> {
    if verifying_key.0.is_identity() {
        return Err(SignatureError::InvalidPublicKey);
    }
    let (public_x, public_y) = verifying_key
        .0
        .to_affine_coords()
        .map_err(|_| SignatureError::InvalidPublicKey)?;
    let e = compute_challenge(
        message,
        &public_x,
        &public_y,
        &signature.r,
        network,
        legacy,
    )?;
    let recovered = mina_generator()
        .mul(&signature.s)
        .add(&verifying_key.0.mul(&e).neg());
    if recovered.is_identity() {
        return Err(SignatureError::VerificationFailed);
    }
    let (r_x, r_y) = recovered
        .to_affine_coords()
        .map_err(|_| SignatureError::VerificationFailed)?;
    if r_y.is_odd() == 1 {
        return Err(SignatureError::VerificationFailed);
    }
    if r_x != signature.r {
        return Err(SignatureError::VerificationFailed);
    }
    Ok(())
}
