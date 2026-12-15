//! Shared decoder for the versioned NU5 signature digest request.

use alloc::vec::Vec;
use bu_core::error::{Error, Result};
use bu_zcash::transaction::{
    v5_shielded_signature_digest, v5_transparent_signature_digest, V5PreviousOutput,
    V5TransparentPrevouts, V5TransparentSighashType,
};

const SHIELDED: u8 = 0;
const TRANSPARENT_ORDERED: u8 = 1;
const TRANSPARENT_SELECTED: u8 = 2;
const DESCRIPTOR_BYTES: usize = 36 + 8 + 8 + 4;

// The NU5 wire limit is 2,000,000 bytes and a transparent input uses at
// least 36 outpoint bytes, one script length byte, and four sequence bytes.
const MAX_PREVOUT_COUNT: usize = 2_000_000 / 41;

pub(super) fn signature_digest(transaction: &[u8], mut request: &[u8]) -> Result<[u8; 32]> {
    let [version] = take(&mut request)?;
    if version != 1 {
        return Err(Error::Unsupported);
    }
    let [kind] = take(&mut request)?;
    let target = match kind {
        SHIELDED => None,
        TRANSPARENT_ORDERED | TRANSPARENT_SELECTED => {
            let [hash_type] = take(&mut request)?;
            let hash_type = match hash_type {
                0x01 => V5TransparentSighashType::All,
                0x02 => V5TransparentSighashType::None,
                0x03 => V5TransparentSighashType::Single,
                0x81 => V5TransparentSighashType::AllAnyoneCanPay,
                0x82 => V5TransparentSighashType::NoneAnyoneCanPay,
                0x83 => V5TransparentSighashType::SingleAnyoneCanPay,
                _ => return Err(Error::InvalidEncoding),
            };
            let index = usize::try_from(u32::from_le_bytes(take(&mut request)?))
                .map_err(|_| Error::InvalidLength)?;
            Some((index, hash_type))
        }
        _ => return Err(Error::InvalidEncoding),
    };
    let count = if kind == TRANSPARENT_SELECTED {
        1
    } else {
        usize::from(u16::from_le_bytes(take(&mut request)?))
    };
    if count > MAX_PREVOUT_COUNT {
        return Err(Error::InvalidLength);
    }
    let pool_len = to_usize(u64::from_le_bytes(take(&mut request)?))?;
    let table_len = count
        .checked_mul(DESCRIPTOR_BYTES)
        .ok_or(Error::InvalidLength)?;
    let (table, pool) = request
        .split_at_checked(table_len)
        .ok_or(Error::InvalidLength)?;
    if pool.len() != pool_len {
        return Err(Error::InvalidLength);
    }

    if let (TRANSPARENT_SELECTED, Some((index, hash_type))) = (kind, target) {
        let previous = prevout(table, pool)?;
        return v5_transparent_signature_digest(
            transaction,
            index,
            hash_type,
            V5TransparentPrevouts::Selected(&previous),
        );
    }

    let descriptors = table.chunks_exact(DESCRIPTOR_BYTES);
    // Validate all ranges before reserving space for the borrowed records.
    for descriptor in descriptors.clone() {
        prevout(descriptor, pool)?;
    }
    let mut previous = Vec::new();
    previous
        .try_reserve_exact(count)
        .map_err(|_| Error::Failure("allocation failed"))?;
    for descriptor in descriptors {
        previous.push(prevout(descriptor, pool)?);
    }

    match target {
        None => v5_shielded_signature_digest(transaction, &previous),
        Some((index, hash_type)) => v5_transparent_signature_digest(
            transaction,
            index,
            hash_type,
            V5TransparentPrevouts::AllOrdered(&previous),
        ),
    }
}

fn prevout<'a>(mut descriptor: &[u8], pool: &'a [u8]) -> Result<V5PreviousOutput<'a>> {
    let outpoint = take(&mut descriptor)?;
    let amount_zatoshis = u64::from_le_bytes(take(&mut descriptor)?);
    let offset = to_usize(u64::from_le_bytes(take(&mut descriptor)?))?;
    let length = usize::try_from(u32::from_le_bytes(take(&mut descriptor)?))
        .map_err(|_| Error::InvalidLength)?;
    let end = offset.checked_add(length).ok_or(Error::InvalidLength)?;
    let script_pubkey = pool.get(offset..end).ok_or(Error::InvalidLength)?;
    Ok(V5PreviousOutput {
        outpoint,
        amount_zatoshis,
        script_pubkey,
    })
}

fn to_usize(value: u64) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::InvalidLength)
}

fn take<const N: usize>(remaining: &mut &[u8]) -> Result<[u8; N]> {
    let (field, tail) = remaining.split_first_chunk().ok_or(Error::InvalidLength)?;
    *remaining = tail;
    Ok(*field)
}
