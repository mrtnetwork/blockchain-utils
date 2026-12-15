//! Orchard proving-key and owned-result C exports used by the NU6.3 oracle.

use std::boxed::Box;

use bu_halo2::orchard_halo2::bridge::{self, CIRCUIT_BLOB_LEN, INSTANCE_BLOB_LEN, SEED_LEN};
use bu_halo2::orchard_halo2::error::OrchardError;
use bu_halo2::orchard_halo2::orchard::circuit::OrchardProtocolVersion;
use bu_halo2::orchard_halo2::orchard::prover::DefaultOrchardProver;

/// Success.
pub const BU_ORCHARD_OK: i32 = OrchardError::Ok as i32;
/// Null pointer argument.
pub const BU_ORCHARD_ERR_NULL: i32 = OrchardError::Null as i32;
/// Wrong blob/field/row shape.
pub const BU_ORCHARD_ERR_LENGTH: i32 = OrchardError::InvalidLength as i32;
/// Undecodable value (field/point/version/flag rule).
pub const BU_ORCHARD_ERR_PARSE: i32 = OrchardError::InvalidEncoding as i32;
/// Internal fault.
pub const BU_ORCHARD_ERR_INTERNAL: i32 = OrchardError::Internal as i32;

/// Packed size of one circuit blob (field-level witness, 1716 bytes).
pub const BU_ORCHARD_INPUT_LEN: usize = CIRCUIT_BLOB_LEN;
/// Instance bytes per action (10 x 32 LE limbs).
pub const BU_ORCHARD_INSTANCE_LEN: usize = INSTANCE_BLOB_LEN;
/// Blinding seed bytes per prove call.
pub const BU_ORCHARD_SEED_LEN: usize = SEED_LEN;

fn err(e: OrchardError) -> i32 {
    e.code()
}

fn parse_flag(flag: u32) -> Option<bool> {
    match flag {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Opaque proving key handle (params + keys + version).
pub struct BuOrchardPk {
    prover: DefaultOrchardProver,
    version: OrchardProtocolVersion,
}

/// Owned Orchard proof bytes. Release with `bu_orchard_proof_result_free`.
pub struct BuOrchardProofResult(Vec<u8>);

/// Build proving key for a version discriminant (0/1/2, see module docs).
/// Caller must `bu_orchard_pk_free`. Other values → `BU_ORCHARD_ERR_PARSE`.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_orchard_pk_new_for_version(
    out_pk: *mut *mut BuOrchardPk,
    version: u32,
) -> i32 {
    if out_pk.is_null() {
        return BU_ORCHARD_ERR_NULL;
    }
    let v = match bridge::parse_version(version) {
        Ok(v) => v,
        Err(e) => return err(e),
    };
    match bridge::build_prover(v) {
        Ok(prover) => {
            let boxed = Box::new(BuOrchardPk { prover, version: v });
            *out_pk = Box::into_raw(boxed);
            BU_ORCHARD_OK
        }
        Err(_) => BU_ORCHARD_ERR_INTERNAL,
    }
}

#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_orchard_pk_free(pk: *mut BuOrchardPk) {
    if !pk.is_null() {
        drop(Box::from_raw(pk));
    }
}

/// Prove N Actions once and return the owned proof on success. `inputs`, `instances`,
/// `version`, and `disable_cross_address` follow the Orchard prove ABI. Supply
/// exactly 32 fresh blinding-seed bytes. A failure leaves `out_result` untouched.
/// The result remains live after the proving key is freed.
///
/// # Safety
/// A non-null `pk` must be a live Orchard key from this library. Non-null input buffers
/// must be readable for their declared lengths. A non-null `out_result` must point to
/// aligned, writable storage disjoint from the key and input buffers. The caller owns
/// the returned handle and must free it exactly once with `bu_orchard_proof_result_free`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn bu_orchard_create_proof_result(
    pk: *const BuOrchardPk,
    inputs: *const u8,
    inputs_len: usize,
    instances: *const u8,
    instances_len: usize,
    version: u32,
    disable_cross_address: u32,
    seed: *const u8,
    seed_len: usize,
    out_result: *mut *mut BuOrchardProofResult,
) -> i32 {
    if pk.is_null() || out_result.is_null() {
        return BU_ORCHARD_ERR_NULL;
    }
    match prove_actions(
        pk,
        inputs,
        inputs_len,
        instances,
        instances_len,
        version,
        disable_cross_address,
        seed,
        seed_len,
    ) {
        Ok(proof) => {
            out_result.write(Box::into_raw(Box::new(BuOrchardProofResult(proof))));
            BU_ORCHARD_OK
        }
        Err(error) => err(error),
    }
}

// The caller has checked the output slot and key pointer. The key and supplied
// input storage must stay live and readable through the call.
#[allow(clippy::too_many_arguments)]
unsafe fn prove_actions(
    pk: *const BuOrchardPk,
    inputs: *const u8,
    inputs_len: usize,
    instances: *const u8,
    instances_len: usize,
    version: u32,
    disable_cross_address: u32,
    seed: *const u8,
    seed_len: usize,
) -> Result<Vec<u8>, OrchardError> {
    if inputs_len == 0 || inputs.is_null() {
        return Err(OrchardError::InvalidLength);
    }
    if !inputs_len.is_multiple_of(BU_ORCHARD_INPUT_LEN) {
        return Err(OrchardError::InvalidLength);
    }
    if seed.is_null() {
        return Err(OrchardError::Null);
    }
    if seed_len != SEED_LEN {
        return Err(OrchardError::InvalidLength);
    }
    let v = bridge::parse_version(version)?;
    if v != (*pk).version {
        return Err(OrchardError::InvalidEncoding);
    }
    let flag = parse_flag(disable_cross_address).ok_or(OrchardError::InvalidEncoding)?;
    // Strict: the flag applies only to NU6.3.
    if flag && version != 2 {
        return Err(OrchardError::InvalidEncoding);
    }
    let n = inputs_len / BU_ORCHARD_INPUT_LEN;
    if instances.is_null() && n > 0 {
        return Err(OrchardError::Null);
    }
    if n.checked_mul(BU_ORCHARD_INSTANCE_LEN) != Some(instances_len)
        || inputs_len > isize::MAX as usize
        || instances_len > isize::MAX as usize
    {
        return Err(OrchardError::InvalidLength);
    }
    let circuits = core::slice::from_raw_parts(inputs, inputs_len);
    let inst_bytes = core::slice::from_raw_parts(instances, instances_len);
    let mut seed_arr = [0u8; SEED_LEN];
    seed_arr.copy_from_slice(core::slice::from_raw_parts(seed, SEED_LEN));
    let parsed_inst = bridge::parse_instances(inst_bytes, v, flag)?;
    bridge::create_proof(&(*pk).prover, circuits, &seed_arr, v, parsed_inst)
}

unsafe fn copy_proof(proof: &[u8], out_proof: *mut u8, out_proof_len: *mut usize) -> i32 {
    let need = proof.len();
    if out_proof.is_null() || *out_proof_len < need {
        *out_proof_len = need;
        return BU_ORCHARD_ERR_LENGTH;
    }
    core::ptr::copy_nonoverlapping(proof.as_ptr(), out_proof, need);
    *out_proof_len = need;
    BU_ORCHARD_OK
}

/// Return the actual length of an owned proof in bytes.
///
/// # Safety
/// A non-null `result` must be live. A non-null `out_len` must be aligned, writable, and
/// disjoint from the result.
#[no_mangle]
pub unsafe extern "C" fn bu_orchard_proof_result_len(
    result: *const BuOrchardProofResult,
    out_len: *mut usize,
) -> i32 {
    if result.is_null() || out_len.is_null() {
        return BU_ORCHARD_ERR_NULL;
    }
    out_len.write((&*result).0.len());
    BU_ORCHARD_OK
}

/// Copy an owned proof. `out_len` is the output capacity and receives the actual
/// proof length. A null or short output returns `BU_ORCHARD_ERR_LENGTH` and writes
/// only the required length. The result remains live for later reads.
///
/// # Safety
/// A non-null `result` must be live. A non-null `out_len` must be aligned, readable,
/// and writable. A non-null `out` must be writable for the declared capacity. The
/// output buffer, length slot, and result must be disjoint.
#[no_mangle]
pub unsafe extern "C" fn bu_orchard_proof_result_copy(
    result: *const BuOrchardProofResult,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    if result.is_null() || out_len.is_null() {
        return BU_ORCHARD_ERR_NULL;
    }
    copy_proof(&(*result).0, out, out_len)
}

/// Release an owned proof. A null handle is accepted.
///
/// # Safety
/// A non-null handle must be live, uniquely owned, and returned by this library.
/// All calls using this handle must have completed before it is freed.
#[no_mangle]
pub unsafe extern "C" fn bu_orchard_proof_result_free(result: *mut BuOrchardProofResult) {
    if !result.is_null() {
        drop(Box::from_raw(result));
    }
}

#[cfg(feature = "two-action-transports")]
pub const BU_ORCHARD_ERR_VERIFY: i32 = OrchardError::VerifyFailed as i32;

#[cfg(feature = "two-action-transports")]
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn bu_orchard_verify_proof(
    pk: *const BuOrchardPk,
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
    version: u32,
    disable_cross_address: u32,
) -> i32 {
    if pk.is_null() || proof.is_null() {
        return BU_ORCHARD_ERR_NULL;
    }
    if proof_len == 0 {
        return BU_ORCHARD_ERR_LENGTH;
    }
    let v = match bridge::parse_version(version) {
        Ok(v) => v,
        Err(e) => return err(e),
    };
    if v != (*pk).version {
        return BU_ORCHARD_ERR_PARSE;
    }
    let flag = match parse_flag(disable_cross_address) {
        Some(b) => b,
        None => return BU_ORCHARD_ERR_PARSE,
    };
    // Strict: the flag applies only to NU6.3.
    if flag && version != 2 {
        return BU_ORCHARD_ERR_PARSE;
    }
    let proof_sl = core::slice::from_raw_parts(proof, proof_len);
    if !instances_len.is_multiple_of(BU_ORCHARD_INSTANCE_LEN) {
        return BU_ORCHARD_ERR_LENGTH;
    }
    let n = instances_len / BU_ORCHARD_INSTANCE_LEN;
    if n > 0 && instances.is_null() {
        return BU_ORCHARD_ERR_NULL;
    }
    let inst_bytes = if n == 0 {
        &[][..]
    } else {
        core::slice::from_raw_parts(instances, instances_len)
    };
    let parsed_inst = match bridge::parse_instances(inst_bytes, v, flag) {
        Ok(x) => x,
        Err(e) => return err(e),
    };
    // Bridge verify is per-action; run each action's column set.
    // All actions share one proof blob (batch); instances align by action.
    let _ = n;
    match bridge::verify_proof(&(*pk).prover, proof_sl, &parsed_inst) {
        Ok(true) => BU_ORCHARD_OK,
        Ok(false) => BU_ORCHARD_ERR_VERIFY,
        Err(e) => err(e),
    }
}
