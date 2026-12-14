//! Aleo address codec: Bech32m (BIP-350) with HRP `aleo`.
//!
//! The payload is the 32-byte little-endian `x` coordinate of an
//! [`EdwardsBls12Point`] — the pinned x-only compressed encoding (no
//! sign bit; `y` is recovered by the prime-subgroup rule in
//! `bu_curves::curve::edwards_bls12`).
//!
//! Wire form: `aleo1` followed by 52 data characters (32 payload
//! bytes = 256 bits, zero-padded to 260 bits in 5-bit groups) and a
//! 6-character Bech32m checksum — 63 characters in total, lowercase.
//! Decoding rejects: wrong length, mixed case, wrong HRP, characters
//! outside the Bech32 charset, bad checksum, non-zero excess padding
//! bits, and payloads that are not valid prime-subgroup points
//! (the Edwards decode also rejects `x >= p`). All-upper-case input
//! is accepted per BIP-350 and normalized; encoding is always
//! lowercase. Decode is a public-input path (branches depend only on
//! the public string), so no constant-time posture applies here.

use core::fmt;
use core::str::FromStr;

use bu_curves::curve::edwards_bls12::EdwardsBls12Point;
use bu_curves::curve::traits::CurvePoint;
use bu_core::ct::ct_eq;
use bu_core::error::{Error, Result};

/// Human-readable part of an Aleo address.
pub const ALEO_ADDRESS_HRP: &str = "aleo";
/// Total characters in a canonical (lowercase) Aleo address.
pub const ALEO_ADDRESS_LEN: usize = 63;

/// Payload length: the 32-byte compressed EdwardsBLS12 encoding.
const PAYLOAD_BYTES: usize = 32;
/// Bech32 data characters for 32 bytes at 5 bits each (with padding).
const DATA_CHARS: usize = 52;
/// Bech32 checksum length in characters.
const CHECKSUM_CHARS: usize = 6;
/// Bech32m checksum constant (BIP-350).
const BECH32M_CONST: u32 = 0x2bc830a3;
/// Bech32 character set (BIP-173), index = 5-bit value.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// An Aleo address: a prime-subgroup EdwardsBLS12 point.
#[derive(Clone, Copy, Debug)]
pub struct AleoAddress {
    point: EdwardsBls12Point,
}

impl AleoAddress {
    /// Wrap an EdwardsBLS12 point as an address. The point is taken
    /// as-is (callers deriving it via scalar multiplication always
    /// hold a subgroup point; untrusted bytes must go through
    /// [`Self::from_bytes`] / string parsing, which validate).
    pub fn from_point(point: EdwardsBls12Point) -> Self {
        Self { point }
    }

    /// The address point.
    pub fn point(&self) -> EdwardsBls12Point {
        self.point
    }

    /// Decode from the 32-byte compressed (x-only) payload,
    /// validating prime-subgroup membership.
    pub fn from_bytes(bytes: &[u8; PAYLOAD_BYTES]) -> Result<Self> {
        let point = EdwardsBls12Point::from_bytes(bytes)?;
        Ok(Self { point })
    }

    /// Write the 32-byte compressed (x-only) payload.
    pub fn to_bytes(&self, out: &mut [u8; PAYLOAD_BYTES]) -> Result<()> {
        self.point.to_bytes_compressed(out.as_mut_slice())?;
        Ok(())
    }

    /// Constant-time equality on the compressed payload (public
    /// values, but keeps the crate's secret-safe comparison habit).
    pub fn ct_eq(&self, other: &Self) -> u8 {
        let mut a = [0u8; PAYLOAD_BYTES];
        let mut b = [0u8; PAYLOAD_BYTES];
        // `to_bytes` length is fixed; both encodes are total here.
        let _ = self.to_bytes(&mut a);
        let _ = other.to_bytes(&mut b);
        ct_eq(&a, &b)
    }

    /// Encode as `aleo1...` ASCII into `out` (exactly
    /// [`ALEO_ADDRESS_LEN`] bytes, lowercase).
    pub fn to_bech32m(&self, out: &mut [u8]) -> Result<()> {
        if out.len() != ALEO_ADDRESS_LEN {
            return Err(Error::InvalidLength);
        }
        let mut payload = [0u8; PAYLOAD_BYTES];
        self.to_bytes(&mut payload)?;
        let data = data_encode(&payload);
        let checksum = create_checksum(&data);
        out[..5].copy_from_slice(b"aleo1");
        for (i, value) in data.iter().enumerate() {
            out[5 + i] = CHARSET[*value as usize];
        }
        for (i, value) in checksum.iter().enumerate() {
            out[5 + DATA_CHARS + i] = CHARSET[*value as usize];
        }
        Ok(())
    }
}

impl fmt::Display for AleoAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; ALEO_ADDRESS_LEN];
        // Length is exact by construction; encoding cannot fail.
        self.to_bech32m(&mut buf)
            .map_err(|_| fmt::Error)?;
        for &byte in buf.iter() {
            write!(f, "{}", byte as char)?;
        }
        Ok(())
    }
}

impl FromStr for AleoAddress {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != ALEO_ADDRESS_LEN {
            return Err(Error::InvalidLength);
        }
        // BIP-350 case rule: all-lower or all-upper, never mixed.
        let mut has_lower = false;
        let mut has_upper = false;
        for &byte in bytes.iter() {
            if byte.is_ascii_lowercase() {
                has_lower = true;
            } else if byte.is_ascii_uppercase() {
                has_upper = true;
            }
        }
        if has_lower && has_upper {
            return Err(Error::InvalidCharacter);
        }
        // Normalize to lowercase into a fixed buffer (no allocation).
        let mut lower = [0u8; ALEO_ADDRESS_LEN];
        for (dst, &src) in lower.iter_mut().zip(bytes.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        // HRP + separator.
        if &lower[..5] != b"aleo1" {
            return Err(Error::InvalidEncoding);
        }
        // Map data/checksum characters to 5-bit values.
        let mut values = [0u8; DATA_CHARS + CHECKSUM_CHARS];
        for (i, &byte) in values.iter_mut().zip(lower[5..].iter()) {
            let mut found = false;
            for (value, &candidate) in CHARSET.iter().enumerate() {
                if candidate == byte {
                    *i = value as u8;
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(Error::InvalidCharacter);
            }
        }
        // Bech32m checksum over expand(hrp) || values.
        let mut polymod_input = [0u8; 9 + DATA_CHARS + CHECKSUM_CHARS];
        for (i, &hrp_byte) in ALEO_ADDRESS_HRP.as_bytes().iter().enumerate() {
            polymod_input[i] = hrp_byte >> 5;
            polymod_input[5 + i] = hrp_byte & 31;
        }
        polymod_input[4] = 0;
        polymod_input[9..].copy_from_slice(&values);
        if polymod(&polymod_input) != BECH32M_CONST {
            return Err(Error::InvalidChecksum);
        }
        // Strict 5-to-8 conversion: 52 chars = 260 bits for 256
        // payload bits; the 4 excess bits must be present and zero
        // (BIP-350 pad=false rule: leftover < 5 bits, all zero).
        let payload = data_decode(&values[..DATA_CHARS])?;
        Self::from_bytes(&payload)
    }
}

/// Bech32 polymod over 5-bit values (BIP-173/350).
fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &value in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ u32::from(value);
        for (i, &gen) in GEN.iter().enumerate() {
            if ((top >> i) & 1) == 1 {
                chk ^= gen;
            }
        }
    }
    chk
}

/// Six checksum values for `data` (Bech32m constant).
fn create_checksum(data: &[u8; DATA_CHARS]) -> [u8; CHECKSUM_CHARS] {
    let mut values = [0u8; 9 + DATA_CHARS + CHECKSUM_CHARS];
    for (i, &hrp_byte) in ALEO_ADDRESS_HRP.as_bytes().iter().enumerate() {
        values[i] = hrp_byte >> 5;
        values[5 + i] = hrp_byte & 31;
    }
    values[4] = 0;
    values[9..9 + DATA_CHARS].copy_from_slice(data);
    let polymod = polymod(&values) ^ BECH32M_CONST;
    let mut checksum = [0u8; CHECKSUM_CHARS];
    for (i, item) in checksum.iter_mut().enumerate() {
        *item = ((polymod >> (5 * (CHECKSUM_CHARS - 1 - i))) & 31) as u8;
    }
    checksum
}

/// 8-bit bytes to 5-bit values, zero-padding the final group.
fn data_encode(payload: &[u8; PAYLOAD_BYTES]) -> [u8; DATA_CHARS] {
    let mut out = [0u8; DATA_CHARS];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for &byte in payload.iter() {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out[idx] = ((acc >> bits) & 31) as u8;
            idx += 1;
        }
    }
    if bits > 0 {
        out[idx] = ((acc << (5 - bits)) & 31) as u8;
    }
    debug_assert_eq!(idx + usize::from(bits > 0), DATA_CHARS);
    out
}

/// Strict 5-to-8 conversion (pad=false): rejects excess padding
/// (leftover >= 5 bits, impossible at this fixed length) and
/// non-zero excess bits.
fn data_decode(data: &[u8]) -> Result<[u8; PAYLOAD_BYTES]> {
    if data.len() != DATA_CHARS {
        return Err(Error::InvalidLength);
    }
    let mut out = [0u8; PAYLOAD_BYTES];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for &value in data {
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out[idx] = ((acc >> bits) & 0xff) as u8;
            idx += 1;
        }
    }
    if bits >= 5 {
        return Err(Error::InvalidEncoding);
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err(Error::InvalidEncoding);
    }
    if idx != PAYLOAD_BYTES {
        return Err(Error::InvalidLength);
    }
    Ok(out)
}
