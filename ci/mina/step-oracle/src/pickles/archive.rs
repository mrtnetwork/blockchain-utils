//! Existing wire JSON readers restricted to the three pinned Step fixtures.

use alloc::{string::String, vec::Vec};
use bu_curves::curve::vesta::VestaPoint;

use crate::kimchi::constants::{FieldOps, Fp, Fq};
use crate::kimchi::step::{ProverProofWire, StepEvals};
use crate::pickles::vk::StepVkWire;

#[derive(Clone, Debug)]
pub enum M4cError {
    StepVk(&'static str),
    StepProof(&'static str),
    Field(&'static str),
}

pub const M4C_STEP_PROOF_JSON: &str = include_str!("../../../tests/kats/mina/m4c_hash_step_proof.json");
pub const M4C_STEP_VK_JSON: &str = include_str!("../../../tests/kats/mina/m4c_hash_step_vk.json");
pub const M4C_STEP_PUBLIC_JSON: &str = include_str!("../../../tests/kats/mina/m4c_hash_step_public.json");

fn field_err(msg: &'static str) -> M4cError {
    M4cError::Field(msg)
}

fn hex_decode(text: &str) -> Result<Vec<u8>, M4cError> {
    let text = text.trim();
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() % 2 != 0 {
        return Err(field_err("odd hex length"));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or(field_err("bad hex"))?;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or(field_err("bad hex"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn fp_from_hex(text: &str) -> Result<Fp, M4cError> {
    let bytes = hex_decode(text)?;
    let mut padded = [0u8; 32];
    let n = bytes.len().min(32);
    padded[..n].copy_from_slice(&bytes[..n]);
    <Fp as FieldOps>::from_bytes_le(&padded).map_err(|_| field_err("non-canonical field"))
}

fn is_larger(y: Fq) -> bool {
    let ny = y.neg();
    let yb = y.to_le_bytes();
    let nb = ny.to_le_bytes();
    for i in (0..32).rev() {
        if yb[i] != nb[i] {
            return yb[i] > nb[i];
        }
    }
    false
}

/// Decompress a 33-byte point chunk (LE `x` + sign byte); the sign
/// byte `0x80` selects the larger (`y > -y`) square root.
fn decompress(chunk: &str) -> Result<VestaPoint, M4cError> {
    let bytes = hex_decode(chunk)?;
    if bytes.len() != 33 {
        return Err(field_err("bad point chunk"));
    }
    let mut x_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&bytes[..32]);
    let x = <Fq as FieldOps>::from_bytes_le(&x_bytes).map_err(|_| field_err("non-canonical x"))?;
    let rhs = x.mul(&x).mul(&x).add(&Fq::from_u64(5));
    let mut y = rhs.sqrt().map_err(|_| field_err("point not on curve"))?;
    let want_larger = bytes[32] & 0x80 != 0;
    if is_larger(y) != want_larger {
        y = y.neg();
    }
    VestaPoint::from_affine_le(&x_bytes, &y.to_le_bytes()).map_err(|_| field_err("point decode"))
}

fn affine_of(chunk: &str) -> Result<[Fq; 2], M4cError> {
    let p = decompress(chunk)?;
    let (x, y) = p.to_affine_coords().map_err(|_| field_err("point coords"))?;
    Ok([x, y])
}

/// Collect up to `count` quoted hex strings (length >= 64) found at
/// or after the first occurrence of `key`.
fn json_strings_after(text: &str, key: &str, count: usize) -> Vec<String> {
    let start = if key.is_empty() {
        0
    } else {
        text.find(key).unwrap_or(text.len())
    };
    let rest = &text[start..];
    let mut out = Vec::new();
    let mut chars = rest.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            let mut closed = false;
            for (_, c2) in chars.by_ref() {
                if c2 == '"' {
                    closed = true;
                    break;
                }
                s.push(c2);
            }
            if closed && s.len() >= 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                out.push(s);
                if out.len() >= count {
                    break;
                }
            }
        }
    }
    out
}

fn json_int_after(text: &str, key: &str) -> Option<i64> {
    let start = text.find(key)? + key.len();
    let rest = &text[start..];
    let num: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit() && *c != '-')
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    num.parse().ok()
}

fn json_string_after(text: &str, key: &str) -> Option<String> {
    let start = text.find(key)? + key.len();
    let rest = &text[start..];
    let first = rest.find('"')?;
    let second = rest[first + 1..].find('"')?;
    Some(rest[first + 1..first + 1 + second].to_string())
}

/// The recovered M4c step verification key.
pub fn m4c_step_vk() -> Result<StepVkWire, M4cError> {
    let text = M4C_STEP_VK_JSON;
    let domain_hex = json_string_after(text, "\"domain\"").ok_or(M4cError::StepVk("domain"))?;
    let domain_bytes = hex_decode(&domain_hex)?;
    if domain_bytes.len() < 4 {
        return Err(M4cError::StepVk("domain"));
    }
    let domain_size = u32::from_le_bytes(domain_bytes[0..4].try_into().unwrap());
    let max_poly_size = json_int_after(text, "\"max_poly_size\"")
        .ok_or(M4cError::StepVk("max_poly_size"))? as u32;
    let zk_rows =
        json_int_after(text, "\"zk_rows\"").ok_or(M4cError::StepVk("zk_rows"))? as u8;
    let public = json_int_after(text, "\"public\"").ok_or(M4cError::StepVk("public"))? as u8;
    let prev_challenges = json_int_after(text, "\"prev_challenges\"")
        .ok_or(M4cError::StepVk("prev_challenges"))? as u8;
    let sigma_hexes = json_strings_after(text, "\"sigma_comm\"", 7);
    if sigma_hexes.len() != 7 {
        return Err(M4cError::StepVk("sigma_comm"));
    }
    let mut sigma = [[Fq::zero(); 2]; 7];
    for (i, h) in sigma_hexes.iter().enumerate() {
        sigma[i] = affine_of(h).map_err(|_| M4cError::StepVk("sigma point"))?;
    }
    let coeff_hexes = json_strings_after(text, "\"coefficients_comm\"", 15);
    if coeff_hexes.len() != 15 {
        return Err(M4cError::StepVk("coefficients_comm"));
    }
    let mut coefficients = [[Fq::zero(); 2]; 15];
    for (i, h) in coeff_hexes.iter().enumerate() {
        coefficients[i] = affine_of(h).map_err(|_| M4cError::StepVk("coefficient point"))?;
    }
    let selector_keys = [
        "\"generic_comm\"",
        "\"psm_comm\"",
        "\"complete_add_comm\"",
        "\"mul_comm\"",
        "\"emul_comm\"",
        "\"endomul_scalar_comm\"",
    ];
    let mut selectors = [[Fq::zero(); 2]; 6];
    for (i, key) in selector_keys.iter().enumerate() {
        let hexes = json_strings_after(text, key, 1);
        if hexes.len() != 1 {
            return Err(M4cError::StepVk("selector comm"));
        }
        selectors[i] = affine_of(&hexes[0]).map_err(|_| M4cError::StepVk("selector point"))?;
    }
    let shift_hexes = json_strings_after(text, "\"shift\"", 7);
    if shift_hexes.len() != 7 {
        return Err(M4cError::StepVk("shift"));
    }
    let mut shifts = [Fp::zero(); 7];
    for (i, h) in shift_hexes.iter().enumerate() {
        shifts[i] = fp_from_hex(h).map_err(|_| M4cError::StepVk("shift value"))?;
    }
    Ok(StepVkWire {
        selectors,
        coefficients,
        sigma,
        shifts,
        domain_size,
        max_poly_size,
        zk_rows,
        public,
        prev_challenges,
    })
}

fn parse_m4c_step_proof(text: &str) -> Result<ProverProofWire, M4cError> {
    let point_of = |chunk: &str| -> Result<VestaPoint, M4cError> {
        decompress(chunk).map_err(|_| M4cError::StepProof("point decode"))
    };
    let w_hexes = json_strings_after(text, "\"w_comm\"", 15);
    if w_hexes.len() != 15 {
        return Err(M4cError::StepProof("w_comm"));
    }
    let w_comm: Vec<VestaPoint> = w_hexes.iter().map(|h| point_of(h)).collect::<Result<_, _>>()?;
    let z_hexes = json_strings_after(text, "\"z_comm\"", 1);
    let z_comm = point_of(z_hexes.first().ok_or(M4cError::StepProof("z_comm"))?)?;
    let t_hexes = json_strings_after(text, "\"t_comm\"", 7);
    if t_hexes.len() != 7 {
        return Err(M4cError::StepProof("t_comm"));
    }
    let t_comm: Vec<VestaPoint> = t_hexes.iter().map(|h| point_of(h)).collect::<Result<_, _>>()?;
    let lr_hexes = json_strings_after(text, "\"lr\"", 32);
    if lr_hexes.len() != 32 {
        return Err(M4cError::StepProof("lr"));
    }
    let mut lr = Vec::with_capacity(16);
    for i in 0..16 {
        lr.push((point_of(&lr_hexes[2 * i])?, point_of(&lr_hexes[2 * i + 1])?));
    }
    let delta = point_of(&json_string_after(text, "\"delta\"").ok_or(M4cError::StepProof("delta"))?)?;
    let sg = point_of(&json_string_after(text, "\"sg\"").ok_or(M4cError::StepProof("sg"))?)?;
    let z1 = fp_from_hex(&json_string_after(text, "\"z1\"").ok_or(M4cError::StepProof("z1"))?)
        .map_err(|_| M4cError::StepProof("z1"))?;
    let z2 = fp_from_hex(&json_string_after(text, "\"z2\"").ok_or(M4cError::StepProof("z2"))?)
        .map_err(|_| M4cError::StepProof("z2"))?;
    let ft_eval1 = fp_from_hex(
        &json_string_after(text, "\"ft_eval1\"").ok_or(M4cError::StepProof("ft_eval1"))?,
    )
    .map_err(|_| M4cError::StepProof("ft_eval1"))?;
    // The recovered wire proof carries zeroed evaluations; callers
    // that need the JSON evaluations parse them separately.
    let zero = (Fp::zero(), Fp::zero());
    let evals = StepEvals {
        public: zero,
        w: [zero; 15],
        z: zero,
        s: [zero; 6],
        coefficients: [zero; 15],
        selectors: [zero; 6],
    };
    let prev_challenges = {
        let mut count = 0usize;
        if let Some(pos) = text.find("\"prev_challenges\"") {
            let rest = &text[pos..];
            if let Some(open) = rest.find('[') {
                let inner = &rest[open + 1..];
                let end = inner.find(']').unwrap_or(inner.len());
                let mut chars = inner[..end].chars().peekable();
                while let Some(c) = chars.next() {
                    if c == '"' {
                        count += 1;
                        for c2 in chars.by_ref() {
                            if c2 == '"' {
                                break;
                            }
                        }
                    }
                }
            }
        }
        count
    };
    Ok(ProverProofWire {
        w_comm,
        z_comm,
        t_comm,
        lr,
        delta,
        z1,
        z2,
        sg,
        evals,
        ft_eval1,
        prev_challenges,
    })
}

/// The recovered M4c step proof.
pub fn m4c_step_proof() -> Result<ProverProofWire, M4cError> {
    parse_m4c_step_proof(M4C_STEP_PROOF_JSON)
}

/// The recovered M4c step public input (`hash_step`).
pub fn m4c_step_public() -> Result<Fp, M4cError> {
    let text = M4C_STEP_PUBLIC_JSON;
    let hexes = json_strings_after(text, "", 1);
    let h = hexes.first().ok_or(M4cError::StepProof("step public"))?;
    // The fixture stores the element big-endian.
    let bytes = hex_decode(h)?;
    let mut le = [0u8; 32];
    for (i, b) in bytes.iter().rev().enumerate() {
        if i < 32 {
            le[i] = *b;
        }
    }
    <Fp as FieldOps>::from_bytes_le(&le).map_err(|_| field_err("step public"))
}
