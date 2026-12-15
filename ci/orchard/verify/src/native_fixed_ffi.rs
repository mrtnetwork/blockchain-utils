//! Native Orchard key-handle and verification exports.

use std::boxed::Box;

use bu_halo2::orchard_halo2::bridge::{self, INSTANCE_BLOB_LEN};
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
/// Proof rejected by the verifier.
pub const BU_ORCHARD_ERR_VERIFY: i32 = OrchardError::VerifyFailed as i32;
/// Internal fault.
pub const BU_ORCHARD_ERR_INTERNAL: i32 = OrchardError::Internal as i32;

/// Instance bytes per action (10 x 32 LE limbs).
pub const BU_ORCHARD_INSTANCE_LEN: usize = INSTANCE_BLOB_LEN;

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

/// Verify proof against a 10-wide instance matrix (`n * 10 * 32` LE limbs).
/// Row 9 is validated against `version` + `disable_cross_address`
/// (strict rule); the pk handle's circuit version must match `version`.
/// Returns `BU_ORCHARD_OK` on accept, `BU_ORCHARD_ERR_VERIFY` on reject.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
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

#[cfg(feature = "historical-transports")]
use bu_halo2::orchard_halo2::bridge::{CIRCUIT_BLOB_LEN, SEED_LEN};
#[cfg(feature = "historical-transports")]
pub const BU_ORCHARD_INPUT_LEN: usize = CIRCUIT_BLOB_LEN;
#[cfg(feature = "historical-transports")]
pub const BU_ORCHARD_ERR_PROVE: i32 = OrchardError::ProveFailed as i32;

#[cfg(feature = "historical-transports")]
/// Prove N Actions.
///
/// - `inputs`: `n * BU_ORCHARD_INPUT_LEN` packed circuit blobs
/// - `instances`: `n * BU_ORCHARD_INSTANCE_LEN` instance limbs (10-wide)
/// - `version` / `disable_cross_address`: must match the pk handle's version;
///   flag applies only to version 2 (strict, else `BU_ORCHARD_ERR_PARSE`)
/// - `seed`: 32 fresh blinding-seed bytes (caller CSPRNG; fixed seeds only for tests)
/// - `out_proof` / `out_proof_len`: caller buffer; on entry `*out_proof_len` = capacity;
///   on success set to written length. A null or short buffer is handled after proving.
///   The call returns `BU_ORCHARD_ERR_LENGTH` and stores the required size in `*out_proof_len`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
/// # Safety
/// A non-null `pk` must be a live Orchard key from this library. Non-null input buffers
/// must be readable for their documented lengths. A non-null `out_proof_len` must be
/// aligned, initialized, and writable. A non-null `out_proof` must be writable for the
/// declared capacity. The output buffer and length slot must be disjoint from each
/// other and from the key and input buffers.
pub unsafe extern "C" fn bu_orchard_create_proof(
    pk: *const BuOrchardPk,
    inputs: *const u8,
    inputs_len: usize,
    instances: *const u8,
    instances_len: usize,
    version: u32,
    disable_cross_address: u32,
    seed: *const u8,
    out_proof: *mut u8,
    out_proof_len: *mut usize,
) -> i32 {
    if pk.is_null() || out_proof_len.is_null() {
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
        SEED_LEN,
    ) {
        Ok(proof) => copy_proof(&proof, out_proof, out_proof_len),
        Err(error) => err(error),
    }
}

// The caller has checked the output slot and key pointer. The key and supplied
// input storage must stay live and readable through the call.
#[cfg(feature = "historical-transports")]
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

#[cfg(feature = "historical-transports")]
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
