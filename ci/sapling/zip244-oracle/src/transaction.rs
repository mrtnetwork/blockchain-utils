//! ZIP 244 digests for NU5 V5 wire transactions.

use bu_core::error::{Error, Result};
use bu_core::hash::blake2b::Blake2b;
use bu_curves::curve::{
    bls::Scalar as BlsScalar,
    jubjub::JubJubPoint,
    pallas::{Fe as PallasBase, PallasPoint},
    traits::CurvePoint,
};

const MAX_TRANSACTION_BYTES: usize = 2_000_000;
const MAX_COMPACT_SIZE: u64 = 0x0200_0000;
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
const V5_HEADER_BYTES: usize = 20;
const OUTPOINT_BYTES: usize = 36;
const MIN_INPUT_BYTES: usize = OUTPOINT_BYTES + 1 + 4;
const MIN_OUTPUT_BYTES: usize = 8 + 1;
const SAPLING_SPEND_BYTES: usize = 32 + 32 + 32;
const SAPLING_OUTPUT_BYTES: usize = 32 + 32 + 32 + 580 + 80;
const SAPLING_ANCHOR_BYTES: usize = 32;
const SAPLING_PROOF_BYTES: usize = 192;
const SAPLING_SPEND_AUTH_BYTES: usize = 64;
const SAPLING_BINDING_BYTES: usize = 64;
// Signed balance, binding signature and at least the Orchard action count.
const MIN_SAPLING_TRAILER_BYTES: usize = 8 + SAPLING_BINDING_BYTES + 1;
const ORCHARD_ACTION_BYTES: usize = 5 * 32 + 580 + 80;
const ORCHARD_SIGNATURE_BYTES: usize = 64;
// Flags, signed balance, anchor, shortest proof length prefix and binding signature.
const MIN_ORCHARD_TRAILER_BYTES: usize = 1 + 8 + 32 + 1 + ORCHARD_SIGNATURE_BYTES;

#[derive(Clone, Copy)]
#[repr(u32)]
enum V5Branch {
    Nu5 = 0xc2d6_d0b4,
}

impl V5Branch {
    fn parse(encoded: &[u8]) -> Result<Self> {
        if encoded == (Self::Nu5 as u32).to_le_bytes() {
            Ok(Self::Nu5)
        } else {
            Err(Error::Unsupported)
        }
    }

    fn personalization(self, prefix: &[u8; 12]) -> [u8; 16] {
        let mut personal = [0; 16];
        personal[..12].copy_from_slice(prefix);
        personal[12..].copy_from_slice(&(self as u32).to_le_bytes());
        personal
    }
}

/// The two ZIP 244 digests in native hash byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V5TransactionDigests {
    pub txid: [u8; 32],
    pub auth_digest: [u8; 32],
}

/// Derive the ZIP 244 digests from a complete NU5 V5 transaction with optional
/// transparent, Sapling and Orchard bundles.
///
/// The wire length is limited to 2,000,000 bytes, CompactSize values must be canonical
/// and at most 0x0200_0000, and each transparent output amount must be between zero and
/// 2,100,000,000,000,000 zatoshis. Signed Sapling and Orchard balances are bounded by
/// the same maximum magnitude. Scripts, proofs and signatures are hashed as serialized.
/// This API checks wire structure and computes digests without validating transaction
/// consensus rules, proofs or signatures.
/// Other versions and consensus branches return [`Error::Unsupported`].
pub fn v5_transaction_digests(transaction: &[u8]) -> Result<V5TransactionDigests> {
    let parsed = parse_v5_digests(transaction, None)?;
    Ok(V5TransactionDigests {
        txid: parsed.effect_digest,
        auth_digest: digest(
            &parsed.branch.personalization(b"ZTxAuthHash_"),
            &[
                &finish(parsed.script_sigs),
                &digest(b"ZTxAuthSapliHash", &parsed.sapling_auth),
                &digest(b"ZTxAuthOrchaHash", &parsed.orchard_auth),
            ],
        ),
    })
}

/// A previous transparent output supplied in the same order as the transaction inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V5PreviousOutput<'a> {
    /// The raw 32-byte transaction ID followed by the little-endian output index.
    pub outpoint: [u8; OUTPOINT_BYTES],
    /// The value of the previous output, from zero through 2,100,000,000,000,000 zatoshis.
    pub amount_zatoshis: u64,
    /// The raw scriptPubKey, without a CompactSize prefix.
    pub script_pubkey: &'a [u8],
}

/// Derive the NU5 V5 ZIP 244 shielded signature digest in native hash byte order.
///
/// For a transaction with ordinary transparent inputs, supply one authenticated
/// previous output per input in wire order. The outpoints must match exactly.
/// A coinbase transaction or a transaction with no transparent inputs requires
/// an empty slice. Previous-output script lengths must be at most 0x0200_0000.
///
/// This digest uses fixed SIGHASH_ALL and commits to the transaction effects
/// and the supplied previous outputs. The caller is responsible for obtaining
/// those outputs from a trusted source. Wire limits and structural checks are
/// the same as in [`v5_transaction_digests`].
pub fn v5_shielded_signature_digest(
    transaction: &[u8],
    previous_outputs: &[V5PreviousOutput<'_>],
) -> Result<[u8; 32]> {
    let signing = V5SigningRequest {
        previous_outputs: V5TransparentPrevouts::AllOrdered(previous_outputs),
        transparent_target: None,
    };
    Ok(parse_v5_digests(transaction, Some(signing))?.effect_digest)
}

/// The six explicit NU5 V5 ZIP 244 transparent signature hash types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum V5TransparentSighashType {
    All = 0x01,
    None = 0x02,
    Single = 0x03,
    AllAnyoneCanPay = 0x81,
    NoneAnyoneCanPay = 0x82,
    SingleAnyoneCanPay = 0x83,
}

/// Authenticated previous outputs for one transparent signature digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V5TransparentPrevouts<'a> {
    /// One previous output per transparent input, in transaction wire order.
    AllOrdered(&'a [V5PreviousOutput<'a>]),
    /// The previous output for the input being signed. Requires ANYONECANPAY.
    Selected(&'a V5PreviousOutput<'a>),
}

/// Derive the NU5 V5 ZIP 244 signature digest for one ordinary transparent input.
///
/// The zero-based index selects a transparent input. Coinbase transactions have
/// no signable transparent input. The supplied previous outputs must come from
/// a trusted source, and each supplied outpoint must match its wire input. The
/// selected record supplies both the amount and the raw scriptPubKey.
///
/// A SINGLE hash type requires a transparent output at the same index and
/// returns [`Error::InvalidEncoding`] if that output is absent.
/// The digest is in native hash byte order. Wire limits and structural checks
/// are the same as in [`v5_transaction_digests`].
pub fn v5_transparent_signature_digest(
    transaction: &[u8],
    input_index: usize,
    hash_type: V5TransparentSighashType,
    previous_outputs: V5TransparentPrevouts<'_>,
) -> Result<[u8; 32]> {
    let signing = V5SigningRequest {
        previous_outputs,
        transparent_target: Some((input_index, hash_type)),
    };
    Ok(parse_v5_digests(transaction, Some(signing))?.effect_digest)
}

struct V5SigningRequest<'a> {
    previous_outputs: V5TransparentPrevouts<'a>,
    transparent_target: Option<(usize, V5TransparentSighashType)>,
}

struct V5SigningInputs<'a> {
    previous_outputs: V5TransparentPrevouts<'a>,
    amounts: Blake2b,
    script_pubkeys: Blake2b,
    current_input: Blake2b,
}

struct ParsedV5Digests<'a> {
    branch: V5Branch,
    effect_digest: [u8; 32],
    script_sigs: Blake2b,
    sapling_auth: [&'a [u8]; 4],
    orchard_auth: [&'a [u8]; 2],
}

fn parse_v5_digests<'a>(
    transaction: &'a [u8],
    signing: Option<V5SigningRequest<'_>>,
) -> Result<ParsedV5Digests<'a>> {
    if transaction.len() > MAX_TRANSACTION_BYTES {
        return Err(Error::InvalidLength);
    }

    let mut remaining = transaction;
    let header = take(&mut remaining, V5_HEADER_BYTES)?;
    if header[..4] != 0x8000_0005u32.to_le_bytes() {
        return Err(Error::Unsupported);
    }
    if header[4..8] != 0x26a7_270au32.to_le_bytes() {
        return Err(Error::InvalidEncoding);
    }
    let branch = V5Branch::parse(&header[8..12])?;

    let inputs = compact_size(&mut remaining)?;
    if inputs > remaining.len() / MIN_INPUT_BYTES {
        return Err(Error::InvalidLength);
    }
    let transparent_target = signing
        .as_ref()
        .and_then(|request| request.transparent_target);
    let hash_type =
        transparent_target.map_or(V5TransparentSighashType::All, |(_, mode)| mode) as u8;
    let anyone_can_pay = hash_type & 0x80 != 0;
    let output_mode = hash_type & 0x1f;
    let single_output_index = transparent_target
        .filter(|_| output_mode == V5TransparentSighashType::Single as u8)
        .map(|(index, _)| index);

    let mut signing_inputs = if let Some(request) = &signing {
        let coinbase = inputs == 1
            && remaining[..32] == [0; 32]
            && remaining[32..OUTPOINT_BYTES] == u32::MAX.to_le_bytes();
        if let Some((index, _)) = transparent_target {
            if coinbase {
                return Err(Error::InvalidEncoding);
            }
            if index >= inputs {
                return Err(Error::InvalidLength);
            }
        }

        let required = if coinbase { 0 } else { inputs };
        match request.previous_outputs {
            V5TransparentPrevouts::AllOrdered(records) if records.len() != required => {
                return Err(Error::InvalidLength);
            }
            V5TransparentPrevouts::Selected(_) if !anyone_can_pay => {
                return Err(Error::InvalidEncoding);
            }
            _ => {}
        }
        (required != 0).then(|| V5SigningInputs {
            previous_outputs: request.previous_outputs,
            amounts: hasher(b"ZTxTrAmountsHash"),
            script_pubkeys: hasher(b"ZTxTrScriptsHash"),
            current_input: hasher(b"Zcash___TxInHash"),
        })
    } else {
        None
    };

    let mut prevouts = hasher(b"ZTxIdPrevoutHash");
    let mut sequences = hasher(b"ZTxIdSequencHash");
    let mut script_sigs = hasher(b"ZTxAuthTransHash");
    for index in 0..inputs {
        let outpoint = take_array::<OUTPOINT_BYTES>(&mut remaining)?;
        let script_sig = take_script(&mut remaining)?;
        if signing.is_none() {
            script_sigs.update(script_sig);
        }
        let sequence = take(&mut remaining, 4)?;
        if !anyone_can_pay {
            prevouts.update(outpoint);
            sequences.update(sequence);
        }

        if let Some(inputs) = &mut signing_inputs {
            let selected = transparent_target.is_some_and(|(target, _)| target == index);
            let previous = match inputs.previous_outputs {
                V5TransparentPrevouts::AllOrdered(records) => &records[index],
                V5TransparentPrevouts::Selected(record) if selected => record,
                V5TransparentPrevouts::Selected(_) => continue,
            };
            if previous.outpoint != *outpoint || previous.amount_zatoshis > MAX_MONEY {
                return Err(Error::InvalidEncoding);
            }
            let script_length = script_pubkey_length(previous.script_pubkey)?;
            let amount = previous.amount_zatoshis.to_le_bytes();
            if !anyone_can_pay {
                inputs.amounts.update(&amount);
                hash_script_pubkey(
                    &mut inputs.script_pubkeys,
                    previous.script_pubkey,
                    script_length,
                );
            }
            if selected {
                inputs.current_input.update(outpoint);
                inputs.current_input.update(&amount);
                hash_script_pubkey(
                    &mut inputs.current_input,
                    previous.script_pubkey,
                    script_length,
                );
                inputs.current_input.update(sequence);
            }
        }
    }

    let outputs = compact_size(&mut remaining)?;
    if outputs > remaining.len() / MIN_OUTPUT_BYTES {
        return Err(Error::InvalidLength);
    }
    let mut output_hash = hasher(b"ZTxIdOutputsHash");
    for index in 0..outputs {
        let amount = take_array(&mut remaining)?;
        if u64::from_le_bytes(*amount) > MAX_MONEY {
            return Err(Error::InvalidEncoding);
        }
        let script = take_script(&mut remaining)?;
        if output_mode == V5TransparentSighashType::All as u8 || single_output_index == Some(index)
        {
            output_hash.update(amount);
            output_hash.update(script);
        }
    }

    let (sapling, sapling_auth) = sapling_digests(&mut remaining)?;
    let (orchard, orchard_auth) = orchard_digests(&mut remaining)?;
    if !remaining.is_empty() {
        return Err(Error::InvalidLength);
    }
    if single_output_index.is_some_and(|index| index >= outputs) {
        return Err(Error::InvalidEncoding);
    }

    let mut transparent = hasher(b"ZTxIdTranspaHash");
    if let Some(inputs) = signing_inputs {
        transparent.update(&[hash_type]);
        transparent.update(&finish(prevouts));
        transparent.update(&finish(inputs.amounts));
        transparent.update(&finish(inputs.script_pubkeys));
        transparent.update(&finish(sequences));
        transparent.update(&finish(output_hash));
        transparent.update(&finish(inputs.current_input));
    } else if inputs != 0 || outputs != 0 {
        transparent.update(&finish(prevouts));
        transparent.update(&finish(sequences));
        transparent.update(&finish(output_hash));
    }
    Ok(ParsedV5Digests {
        branch,
        effect_digest: digest(
            &branch.personalization(b"ZcashTxHash_"),
            &[
                &digest(b"ZTxIdHeadersHash", &[header]),
                &finish(transparent),
                &sapling,
                &orchard,
            ],
        ),
        script_sigs,
        sapling_auth,
        orchard_auth,
    })
}

fn sapling_digests<'a>(remaining: &mut &'a [u8]) -> Result<([u8; 32], [&'a [u8]; 4])> {
    let spends = compact_size(remaining)?;
    if spends != 0 {
        // Reserve space for the output count, shared anchor and mandatory tail.
        let spend_bytes = remaining
            .len()
            .checked_sub(1 + SAPLING_ANCHOR_BYTES + MIN_SAPLING_TRAILER_BYTES)
            .ok_or(Error::InvalidLength)?;
        if spends
            > spend_bytes / (SAPLING_SPEND_BYTES + SAPLING_PROOF_BYTES + SAPLING_SPEND_AUTH_BYTES)
        {
            return Err(Error::InvalidLength);
        }
    }
    let spend_bodies = take(remaining, spends * SAPLING_SPEND_BYTES)?;
    let outputs = compact_size(remaining)?;
    if spends == 0 && outputs == 0 {
        return Ok((digest(b"ZTxIdSaplingHash", &[]), [&[]; 4]));
    }
    let spend_proof_bytes = spends * SAPLING_PROOF_BYTES;
    let spend_auth_bytes = spends * SAPLING_SPEND_AUTH_BYTES;
    let anchor_bytes = if spends == 0 { 0 } else { SAPLING_ANCHOR_BYTES };
    let output_bytes = remaining
        .len()
        .checked_sub(
            MIN_SAPLING_TRAILER_BYTES + anchor_bytes + spend_proof_bytes + spend_auth_bytes,
        )
        .ok_or(Error::InvalidLength)?;
    if outputs > output_bytes / (SAPLING_OUTPUT_BYTES + SAPLING_PROOF_BYTES) {
        return Err(Error::InvalidLength);
    }

    let output_digest = sapling_output_digest(remaining, outputs)?;
    let balance = take_array(remaining)?;
    if i64::from_le_bytes(*balance).unsigned_abs() > MAX_MONEY {
        return Err(Error::InvalidEncoding);
    }
    let spend_digest = if spends == 0 {
        digest(b"ZTxIdSSpendsHash", &[])
    } else {
        let anchor = take_array(remaining)?;
        BlsScalar::from_bytes_le(anchor).map_err(|_| Error::InvalidEncoding)?;
        sapling_spend_digest(spend_bodies, anchor)?
    };
    let spend_proofs = take(remaining, spend_proof_bytes)?;
    let spend_auth = take(remaining, spend_auth_bytes)?;
    let output_proofs = take(remaining, outputs * SAPLING_PROOF_BYTES)?;
    let binding = take(remaining, SAPLING_BINDING_BYTES)?;
    Ok((
        digest(
            b"ZTxIdSaplingHash",
            &[&spend_digest, &output_digest, balance],
        ),
        [spend_proofs, spend_auth, output_proofs, binding],
    ))
}

fn check_value_commitment(cv: &[u8; 32]) -> Result<()> {
    let value_commitment = JubJubPoint::from_bytes(cv).map_err(|_| Error::InvalidEncoding)?;
    if value_commitment.double().double().double().ct_is_identity() == 1 {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}

fn sapling_spend_digest(spends: &[u8], anchor: &[u8; SAPLING_ANCHOR_BYTES]) -> Result<[u8; 32]> {
    let mut compact = hasher(b"ZTxIdSSpendCHash");
    let mut noncompact = hasher(b"ZTxIdSSpendNHash");
    for mut spend in spends.chunks_exact(SAPLING_SPEND_BYTES) {
        let cv = take_array(&mut spend)?;
        check_value_commitment(cv)?;
        let nullifier = take(&mut spend, 32)?;
        let rk = take_array::<32>(&mut spend)?;
        let key = JubJubPoint::from_bytes(rk).map_err(|_| Error::InvalidEncoding)?;
        // Require canonical encoding, including the sign bit when the first coordinate is zero.
        let mut canonical = [0; 32];
        key.to_bytes_compressed(&mut canonical)
            .map_err(|_| Error::InvalidEncoding)?;
        if *rk != canonical {
            return Err(Error::InvalidEncoding);
        }

        compact.update(nullifier);
        noncompact.update(cv);
        noncompact.update(anchor);
        noncompact.update(rk);
    }
    Ok(digest(
        b"ZTxIdSSpendsHash",
        &[&finish(compact), &finish(noncompact)],
    ))
}

fn sapling_output_digest(remaining: &mut &[u8], outputs: usize) -> Result<[u8; 32]> {
    if outputs == 0 {
        return Ok(digest(b"ZTxIdSOutputHash", &[]));
    }
    let mut compact = hasher(b"ZTxIdSOutC__Hash");
    let mut memos = hasher(b"ZTxIdSOutM__Hash");
    let mut noncompact = hasher(b"ZTxIdSOutN__Hash");
    for _ in 0..outputs {
        let cv = take_array(remaining)?;
        check_value_commitment(cv)?;
        let cmu = take_array(remaining)?;
        BlsScalar::from_bytes_le(cmu).map_err(|_| Error::InvalidEncoding)?;
        let ephemeral_key = take(remaining, 32)?;
        let enc_ciphertext = take(remaining, 580)?;
        let out_ciphertext = take(remaining, 80)?;

        compact.update(cmu);
        compact.update(ephemeral_key);
        compact.update(&enc_ciphertext[..52]);
        memos.update(&enc_ciphertext[52..564]);
        noncompact.update(cv);
        noncompact.update(&enc_ciphertext[564..]);
        noncompact.update(out_ciphertext);
    }
    Ok(digest(
        b"ZTxIdSOutputHash",
        &[&finish(compact), &finish(memos), &finish(noncompact)],
    ))
}

fn orchard_digests<'a>(remaining: &mut &'a [u8]) -> Result<([u8; 32], [&'a [u8]; 2])> {
    let actions = compact_size(remaining)?;
    if actions == 0 {
        return Ok((digest(b"ZTxIdOrchardHash", &[]), [&[]; 2]));
    }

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

    // Historical NU5 proof length is given by its canonical CompactSize prefix.
    let proof_bytes = compact_size(remaining)?;
    let signature_bytes = (actions + 1) * ORCHARD_SIGNATURE_BYTES;
    if remaining.len().checked_sub(signature_bytes) != Some(proof_bytes) {
        return Err(Error::InvalidLength);
    }
    let proof = take(remaining, proof_bytes)?;
    let signatures = take(remaining, signature_bytes)?;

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

    // The authorization tail is the action signatures in order, then the binding signature.
    Ok((
        digest(
            b"ZTxIdOrchardHash",
            &[
                &finish(compact),
                &finish(memos),
                &finish(noncompact),
                flags,
                balance,
                anchor,
            ],
        ),
        [proof, signatures],
    ))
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

fn take_script<'a>(remaining: &mut &'a [u8]) -> Result<&'a [u8]> {
    let encoded = *remaining;
    let len = compact_size(remaining)?;
    take(remaining, len)?;
    Ok(&encoded[..encoded.len() - remaining.len()])
}

fn script_pubkey_length(script: &[u8]) -> Result<u32> {
    let len = u32::try_from(script.len()).map_err(|_| Error::InvalidEncoding)?;
    if u64::from(len) > MAX_COMPACT_SIZE {
        return Err(Error::InvalidEncoding);
    }
    Ok(len)
}

fn hash_script_pubkey(state: &mut Blake2b, script: &[u8], len: u32) {
    match len {
        0..=0xfc => state.update(&[len as u8]),
        0xfd..=0xffff => {
            state.update(&[0xfd]);
            state.update(&(len as u16).to_le_bytes());
        }
        _ => {
            state.update(&[0xfe]);
            state.update(&len.to_le_bytes());
        }
    }
    state.update(script);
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
