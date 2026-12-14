








use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::builder::ExecError;


const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const BECH32M_CONST: u32 = 0x2bc830a3;

const GENERATORS: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * hrp.len() + 1);
    out.extend(hrp.iter().map(|c| c >> 5));
    out.push(0);
    out.extend(hrp.iter().map(|c| c & 31));
    out
}

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ u32::from(v);
        for (i, &g) in GENERATORS.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}




fn convertbits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Result<Vec<u8>, ExecError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to_bits) - 1;
    let max_acc: u32 = (1 << (from_bits + to_bits - 1)) - 1;
    let mut out = Vec::with_capacity(data.len() * from_bits as usize / to_bits as usize + 1);
    for &value in data {
        if (u32::from(value) >> from_bits) != 0 {
            return Err(ExecError::Parse);
        }
        acc = ((acc << from_bits) | u32::from(value)) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(ExecError::Parse);
    }
    Ok(out)
}

fn create_checksum(hrp: &[u8], data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = polymod(&values) ^ BECH32M_CONST;
    let mut checksum = [0u8; 6];
    for (i, c) in checksum.iter_mut().enumerate() {
        *c = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    checksum
}




pub fn encode(hrp: &str, data: &[u8]) -> Result<String, ExecError> {
    if hrp.is_empty() || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(ExecError::Parse);
    }
    let hrp_lower = hrp.to_ascii_lowercase();
    let mut data5 = convertbits(data, 8, 5, true)?;
    data5.extend_from_slice(&create_checksum(hrp_lower.as_bytes(), &data5));
    let mut out = String::with_capacity(hrp_lower.len() + 1 + data5.len());
    out.push_str(&hrp_lower);
    out.push('1');
    for value in data5 {
        out.push(CHARSET[value as usize] as char);
    }
    Ok(out)
}






pub fn decode(s: &str) -> Result<(String, Vec<u8>), ExecError> {
    let cleaned: String = s.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return Err(ExecError::Parse);
    }
    let has_lower = cleaned.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = cleaned.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(ExecError::Parse);
    }
    let lower = cleaned.to_ascii_lowercase();
    let pos = lower.rfind('1').ok_or(ExecError::Parse)?;
    if pos == 0 || pos + 1 + 6 > lower.len() {
        return Err(ExecError::Parse);
    }
    let hrp = &lower[..pos];
    if !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(ExecError::Parse);
    }
    let mut data5 = Vec::with_capacity(lower.len() - pos - 1);
    for &b in &lower.as_bytes()[pos + 1..] {
        match CHARSET.iter().position(|&c| c == b) {
            Some(v) => data5.push(v as u8),
            None => return Err(ExecError::Parse),
        }
    }
    let mut values = hrp_expand(hrp.as_bytes());
    values.extend_from_slice(&data5);
    if polymod(&values) != BECH32M_CONST {
        return Err(ExecError::Parse);
    }
    let data = convertbits(&data5[..data5.len() - 6], 5, 8, false)?;
    Ok((hrp.to_string(), data))
}
