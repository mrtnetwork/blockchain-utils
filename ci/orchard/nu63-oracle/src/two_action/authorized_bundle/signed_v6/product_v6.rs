//! Source-exact V6 digest and authorization entry points, selected from the product.
//! This signed-only module uses the inherited product Pallas, BLAKE2b and Halo2 projection.

use bu_core::{error::{Error, Result}, hash::blake2b::Blake2b};
use bu_curves::curve::pallas::{Fe as PallasBase, PallasPoint};

mod v6_orchard;
pub use v6_orchard::V6OrchardVerifier;

const MAX_TRANSACTION_BYTES: usize = 2_000_000;
const MAX_COMPACT_SIZE: u64 = 0x0200_0000;
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
const HEADER_BYTES: usize = 20;
const NU6_3_BRANCH_ID: u32 = 0x37a5_165b;

const ORCHARD_ACTION_BYTES: usize = 5 * 32 + 580 + 80;
const ORCHARD_SIGNATURE_BYTES: usize = 64;
// Flags, signed balance, anchor, shortest proof length prefix and binding signature.
const MIN_ORCHARD_TRAILER_BYTES: usize = 1 + 8 + 32 + 1 + ORCHARD_SIGNATURE_BYTES;
const ORCHARD_V6_PROOF_BASE_BYTES: usize = 2720;
const ORCHARD_V6_PROOF_BYTES_PER_ACTION: usize = 2272;

/// The NU6.3 V6 transaction and authorization digests in native hash byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V6TransactionDigests {
    pub txid: [u8; 32],
    pub auth_digest: [u8; 32],
}

/// Derive the ZIP 244 digests for a complete NU6.3 V6 transaction with an
/// optional Orchard bundle. The transparent, Sapling and Ironwood sections
/// must be empty. Other versions and branches, and nonempty transparent,
/// Sapling, or Ironwood sections, return [`Error::Unsupported`].
///
/// The wire length is limited to 2,000,000 bytes and CompactSize values must be
/// canonical and at most 0x0200_0000. Nonempty Orchard bundles must have
/// canonical Action encodings, flags limited to the low two bits, a canonical
/// anchor, a signed balance of at most 2,100,000,000,000,000 zatoshis in
/// magnitude, and exactly 2,720 plus 2,272 proof bytes per Action. The
/// authorization digest includes the Orchard anchor, proof and signatures.
/// Proofs and signatures are hashed as serialized. Transaction consensus and
/// authorization require separate validation.
pub fn v6_transaction_digests(transaction: &[u8]) -> Result<V6TransactionDigests> {
    let (txid, orchard) = parse_v6_digests(transaction)?;
    let orchard_auth = orchard.map_or([&[][..]; 3], |bundle| {
        [bundle.proof, bundle.signatures, bundle.effects.anchor]
    });
    Ok(V6TransactionDigests {
        txid,
        auth_digest: digest(
            &branch_personalization(b"ZTxAuthHash_", NU6_3_BRANCH_ID),
            &[
                &digest(b"ZTxAuthTransHash", &[]),
                &digest(b"ZTxAuthSapliH_v6", &[]),
                &digest(b"ZTxAuthOrchaH_v6", &orchard_auth),
                &digest(b"ZTxAuthIrnwdH_v6", &[]),
            ],
        ),
    })
}

/// Derive the NU6.3 V6 shielded signature digest in native hash byte order.
///
/// The digest equals the transaction ID for the empty transparent section
/// supported here. Wire limits and structural checks are the same as in
/// [`v6_transaction_digests`].
pub fn v6_shielded_signature_digest(transaction: &[u8]) -> Result<[u8; 32]> {
    parse_v6_digests(transaction).map(|(txid, _)| txid)
}

fn parse_v6_digests(transaction: &[u8]) -> Result<([u8; 32], Option<OrchardV6Bundle<'_>>)> {
    if transaction.len() > MAX_TRANSACTION_BYTES {
        return Err(Error::InvalidLength);
    }

    let mut remaining = transaction;
    let header = take(&mut remaining, HEADER_BYTES)?;
    if header[..4] != 0x8000_0006u32.to_le_bytes() {
        return Err(Error::Unsupported);
    }
    if header[4..8] != 0xd884_b698u32.to_le_bytes() {
        return Err(Error::InvalidEncoding);
    }
    if header[8..12] != NU6_3_BRANCH_ID.to_le_bytes() {
        return Err(Error::Unsupported);
    }

    // Transparent input/output counts, then Sapling spend/output counts.
    for _ in 0..4 {
        if compact_size(&mut remaining)? != 0 {
            return Err(Error::Unsupported);
        }
    }
    let (orchard_digest, orchard) = orchard_v6_digests(&mut remaining)?;
    if compact_size(&mut remaining)? != 0 {
        return Err(Error::Unsupported);
    }
    if !remaining.is_empty() {
        return Err(Error::InvalidLength);
    }

    let txid = digest(
        &branch_personalization(b"ZcashTxHash_", NU6_3_BRANCH_ID),
        &[
            &digest(b"ZTxIdHeadersHash", &[header]),
            &digest(b"ZTxIdTranspaHash", &[]),
            &digest(b"ZTxIdSaplingHash", &[]),
            &orchard_digest,
            &digest(b"ZTxIdIronwd_H_v6", &[]),
        ],
    );
    Ok((txid, orchard))
}

struct OrchardV6Bundle<'a> {
    effects: OrchardEffects<'a>,
    proof: &'a [u8],
    signatures: &'a [u8],
}

fn orchard_v6_digests<'a>(
    remaining: &mut &'a [u8],
) -> Result<([u8; 32], Option<OrchardV6Bundle<'a>>)> {
    let actions = compact_size(remaining)?;
    if actions == 0 {
        return Ok((digest(b"ZTxIdOrchardH_v6", &[]), None));
    }

    let effects = OrchardEffects::read(remaining, actions)?;
    let proof_bytes = compact_size(remaining)?;
    // Orchard V3 uses the canonical Halo2 bundle proof size. The action
    // count has already been bounded by the available transaction bytes.
    if proof_bytes != ORCHARD_V6_PROOF_BASE_BYTES + ORCHARD_V6_PROOF_BYTES_PER_ACTION * actions {
        return Err(Error::InvalidLength);
    }
    let proof = take(remaining, proof_bytes)?;
    let signatures = take(remaining, (actions + 1) * ORCHARD_SIGNATURE_BYTES)?;

    let [compact, memos, noncompact] = orchard_action_digests(effects.bodies)?;
    Ok((
        digest(
            b"ZTxIdOrchardH_v6",
            &[
                &compact,
                &memos,
                &noncompact,
                effects.flags,
                effects.balance,
            ],
        ),
        Some(OrchardV6Bundle {
            effects,
            proof,
            signatures,
        }),
    ))
}

struct OrchardEffects<'a> {
    bodies: &'a [u8],
    flags: &'a [u8; 1],
    balance: &'a [u8; 8],
    anchor: &'a [u8; 32],
}

impl<'a> OrchardEffects<'a> {
    fn read(remaining: &mut &'a [u8], actions: usize) -> Result<Self> {
        let action_bytes = remaining
            .len()
            .checked_sub(MIN_ORCHARD_TRAILER_BYTES)
            .ok_or(Error::InvalidLength)?;
        if actions > action_bytes / (ORCHARD_ACTION_BYTES + ORCHARD_SIGNATURE_BYTES) {
            return Err(Error::InvalidLength);
        }
        let bodies = take(remaining, actions * ORCHARD_ACTION_BYTES)?;
        let flags = take_array::<1>(remaining)?;
        let balance = take_array(remaining)?;
        if flags[0] & !0b11 != 0 || i64::from_le_bytes(*balance).unsigned_abs() > MAX_MONEY {
            return Err(Error::InvalidEncoding);
        }
        let anchor = take_array(remaining)?;
        PallasBase::from_le_array(anchor).map_err(|_| Error::InvalidEncoding)?;
        Ok(Self {
            bodies,
            flags,
            balance,
            anchor,
        })
    }
}

fn orchard_action_digests(bodies: &[u8]) -> Result<[[u8; 32]; 3]> {
    let mut compact = hasher(b"ZTxIdOrcActCHash");
    let mut memos = hasher(b"ZTxIdOrcActMHash");
    let mut noncompact = hasher(b"ZTxIdOrcActNHash");
    for mut action in bodies.chunks_exact(ORCHARD_ACTION_BYTES) {
        let cv = take(&mut action, 32)?;
        PallasPoint::from_compressed(cv).map_err(|_| Error::InvalidEncoding)?;
        let nf = take_array(&mut action)?;
        PallasBase::from_le_array(nf).map_err(|_| Error::InvalidEncoding)?;
        let rk = take(&mut action, 32)?;
        let key = PallasPoint::from_compressed(rk).map_err(|_| Error::InvalidEncoding)?;
        let cmx = take_array(&mut action)?;
        PallasBase::from_le_array(cmx).map_err(|_| Error::InvalidEncoding)?;
        let epk = take(&mut action, 32)?;
        let ephemeral_key =
            PallasPoint::from_compressed(epk).map_err(|_| Error::InvalidEncoding)?;
        if key.is_identity() || ephemeral_key.is_identity() {
            return Err(Error::InvalidEncoding);
        }
        let enc_ciphertext = take(&mut action, 580)?;
        let out_ciphertext = take(&mut action, 80)?;

        compact.update(nf);
        compact.update(cmx);
        compact.update(epk);
        compact.update(&enc_ciphertext[..52]);
        memos.update(&enc_ciphertext[52..564]);
        noncompact.update(cv);
        noncompact.update(rk);
        noncompact.update(&enc_ciphertext[564..]);
        noncompact.update(out_ciphertext);
    }

    Ok([finish(compact), finish(memos), finish(noncompact)])
}

fn take<'a>(remaining: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (bytes, rest) = remaining
        .split_at_checked(len)
        .ok_or(Error::InvalidLength)?;
    *remaining = rest;
    Ok(bytes)
}

fn take_array<'a, const N: usize>(remaining: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    take(remaining, N)?
        .try_into()
        .map_err(|_| Error::InvalidLength)
}

fn compact_size(remaining: &mut &[u8]) -> Result<usize> {
    let (value, minimum) = match take_array::<1>(remaining)?[0] {
        smaller @ 0..=0xfc => (u64::from(smaller), 0),
        0xfd => (u64::from(u16::from_le_bytes(*take_array(remaining)?)), 0xfd),
        0xfe => (
            u64::from(u32::from_le_bytes(*take_array(remaining)?)),
            0x1_0000,
        ),
        0xff => (u64::from_le_bytes(*take_array(remaining)?), 0x1_0000_0000),
    };
    if value < minimum || value > MAX_COMPACT_SIZE {
        return Err(Error::InvalidEncoding);
    }
    usize::try_from(value).map_err(|_| Error::InvalidLength)
}

fn branch_personalization(prefix: &[u8; 12], branch: u32) -> [u8; 16] {
    let mut personal = [0; 16];
    personal[..12].copy_from_slice(prefix);
    personal[12..].copy_from_slice(&branch.to_le_bytes());
    personal
}

fn hasher(personal: &[u8; 16]) -> Blake2b {
    Blake2b::new(32, None, None, Some(personal))
}

fn finish(state: Blake2b) -> [u8; 32] {
    let mut hash = [0; 32];
    state.finalize_into(&mut hash);
    hash
}

fn digest(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = hasher(personal);
    for part in parts {
        state.update(part);
    }
    finish(state)
}
