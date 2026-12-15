//! Existing native Sapling prove export and packed witness readers.

use alloc::vec::Vec;
use bu_zcash::sapling::{
    build_output_witness, build_spend_witness, prove_output_with_params, prove_spend_with_params,
    SaplingOutputBytes, SaplingSpendBytes, GROTH_PROOF_SIZE, MAX_AUTH_PATH,
    MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS, OUTPUT_WITNESS_PACKED_LEN,
    SPEND_WITNESS_PACKED_LEN,
};

use super::{
    BuSaplingParams, BU_SAPLING_ERR_KIND, BU_SAPLING_ERR_LENGTH, BU_SAPLING_ERR_NULL,
    BU_SAPLING_ERR_PARSE, BU_SAPLING_OK, KIND_OUTPUT_U32, KIND_SPEND_U32,
};

pub const BU_SAPLING_ERR_PROVE: i32 = 4;

/// Packed spend witness size.
pub const BU_SAPLING_SPEND_INPUT_LEN: usize = SPEND_WITNESS_PACKED_LEN;
/// Packed output witness size.
pub const BU_SAPLING_OUTPUT_INPUT_LEN: usize = OUTPUT_WITNESS_PACKED_LEN;

fn take32(buf: &[u8], o: &mut usize) -> Option<[u8; 32]> {
    if *o + 32 > buf.len() {
        return None;
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&buf[*o..*o + 32]);
    *o += 32;
    Some(a)
}

fn parse_spend_witness(buf: &[u8]) -> Option<SaplingSpendBytes> {
    if buf.len() < BU_SAPLING_SPEND_INPUT_LEN {
        return None;
    }
    let mut o = 0usize;
    let mut v8 = [0u8; 8];
    v8.copy_from_slice(&buf[o..o + 8]);
    let value = u64::from_le_bytes(v8);
    o += 8;
    let randomness = take32(buf, &mut o)?;
    let ak = take32(buf, &mut o)?;
    let nsk = take32(buf, &mut o)?;
    let payment_address_diversify_hash = take32(buf, &mut o)?;
    let commitment_randomness = take32(buf, &mut o)?;
    let ar = take32(buf, &mut o)?;
    let mut auth_path = [[0u8; 32]; MAX_AUTH_PATH];
    for slot in auth_path.iter_mut().take(MAX_AUTH_PATH) {
        *slot = take32(buf, &mut o)?;
    }
    if o + MAX_AUTH_PATH > buf.len() {
        return None;
    }
    let mut auth_path_pos = [false; MAX_AUTH_PATH];
    for slot in auth_path_pos.iter_mut().take(MAX_AUTH_PATH) {
        match buf[o] {
            0 => *slot = false,
            1 => *slot = true,
            _ => return None,
        }
        o += 1;
    }
    let anchor = take32(buf, &mut o)?;
    Some(SaplingSpendBytes {
        value,
        randomness,
        ak,
        nsk,
        payment_address_diversify_hash,
        commitment_randomness,
        ar,
        auth_path,
        auth_path_pos,
        anchor,
    })
}

fn parse_output_witness(buf: &[u8]) -> Option<SaplingOutputBytes> {
    if buf.len() < BU_SAPLING_OUTPUT_INPUT_LEN {
        return None;
    }
    let mut o = 0usize;
    let mut v8 = [0u8; 8];
    v8.copy_from_slice(&buf[o..o + 8]);
    let value = u64::from_le_bytes(v8);
    o += 8;
    let randomness = take32(buf, &mut o)?;
    let recipient_address_diversify_hash = take32(buf, &mut o)?;
    let recipient_address_pk_d = take32(buf, &mut o)?;
    let commitment_randomness = take32(buf, &mut o)?;
    let esk = take32(buf, &mut o)?;
    Some(SaplingOutputBytes {
        value,
        randomness,
        recipient_address_diversify_hash,
        recipient_address_pk_d,
        commitment_randomness,
        esk,
    })
}

unsafe fn preflight_proof_outputs(
    out_proof: *mut u8,
    out_proof_len: *mut usize,
    out_inputs: *mut u8,
    out_inputs_len: *mut usize,
    required_inputs: usize,
) -> i32 {
    if out_proof_len.is_null() || out_inputs_len.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    unsafe {
        if out_proof.is_null()
            || out_inputs.is_null()
            || *out_proof_len < GROTH_PROOF_SIZE
            || *out_inputs_len < required_inputs
        {
            *out_proof_len = GROTH_PROOF_SIZE;
            *out_inputs_len = required_inputs;
            return BU_SAPLING_ERR_LENGTH;
        }
    }
    BU_SAPLING_OK
}

/// Prove under a loaded params handle.
///
/// - `kind`: 0 = Spend (witness `BU_SAPLING_SPEND_INPUT_LEN` bytes),
///   1 = Output (witness `BU_SAPLING_OUTPUT_INPUT_LEN` bytes)
/// - Writes 192-byte proof to `out_proof` and positional public inputs
///   (224 bytes for Spend, 160 for Output) to `out_inputs`.
/// - Given a matching handle and a parseable witness, a null or short data
///   buffer returns `BU_SAPLING_ERR_LENGTH` with both required sizes. The data
///   buffers and RNG state are untouched. A null length pointer returns
///   `BU_SAPLING_ERR_NULL` without writing either buffer or length.
///   Prover-side validation runs after both data buffers pass the size check.
///
/// # Safety
/// A non-null `handle` must be a live Sapling parameter handle. A non-null
/// `witness` must address `witness_len` initialized readable bytes in one
/// allocation, with length at most `isize::MAX`. Each non-null length pointer
/// must be aligned, readable and writable, with its initial value giving the
/// capacity of the corresponding non-null data buffer. Non-null data buffers
/// must be writable for their specified capacities. Output buffers and length
/// slots must be disjoint from one another and the handle and witness storage.
#[no_mangle]
pub unsafe extern "C" fn bu_sapling_prove(
    handle: *const BuSaplingParams,
    kind: u32,
    witness: *const u8,
    witness_len: usize,
    out_proof: *mut u8,
    out_proof_len: *mut usize,
    out_inputs: *mut u8,
    out_inputs_len: *mut usize,
) -> i32 {
    if handle.is_null() || witness.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    let params = &(*handle).inner;
    let buf = core::slice::from_raw_parts(witness, witness_len);
    let out = match kind {
        KIND_SPEND_U32 => {
            if !(*handle).is_spend {
                return BU_SAPLING_ERR_KIND;
            }
            let w = match parse_spend_witness(buf) {
                Some(w) => w,
                None => return BU_SAPLING_ERR_PARSE,
            };
            let full = match build_spend_witness(&w) {
                Ok(w) => w,
                Err(_) => return BU_SAPLING_ERR_PARSE,
            };
            let rc = preflight_proof_outputs(
                out_proof,
                out_proof_len,
                out_inputs,
                out_inputs_len,
                MAX_SPEND_VERIFY_INPUTS * 32,
            );
            if rc != BU_SAPLING_OK {
                return rc;
            }
            prove_spend_with_params(params, &full).map(|(out, _)| out)
        }
        KIND_OUTPUT_U32 => {
            if (*handle).is_spend {
                return BU_SAPLING_ERR_KIND;
            }
            let w = match parse_output_witness(buf) {
                Some(w) => w,
                None => return BU_SAPLING_ERR_PARSE,
            };
            let full = build_output_witness(&w);
            let rc = preflight_proof_outputs(
                out_proof,
                out_proof_len,
                out_inputs,
                out_inputs_len,
                MAX_OUTPUT_VERIFY_INPUTS * 32,
            );
            if rc != BU_SAPLING_OK {
                return rc;
            }
            prove_output_with_params(params, &full).map(|(out, _)| out)
        }
        _ => return BU_SAPLING_ERR_KIND,
    };
    let Ok(out) = out else {
        return BU_SAPLING_ERR_PROVE;
    };
    let mut flat = Vec::with_capacity(out.public_inputs.len() * 32);
    for scalar in &out.public_inputs {
        let mut field = [0u8; 32];
        scalar.to_bytes_le(&mut field);
        flat.extend_from_slice(&field);
    }
    // The two prover routes enforce their positional public input counts.
    core::ptr::copy_nonoverlapping(out.proof.as_ptr(), out_proof, GROTH_PROOF_SIZE);
    core::ptr::copy_nonoverlapping(flat.as_ptr(), out_inputs, flat.len());
    *out_proof_len = GROTH_PROOF_SIZE;
    *out_inputs_len = flat.len();
    BU_SAPLING_OK
}
