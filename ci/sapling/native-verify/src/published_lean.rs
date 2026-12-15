//! Native verification-only exports and their ceremony checks.

use std::ptr::{null, null_mut, NonNull};

use anyhow::{ensure, Context, Result};
use bu_groth16::groth16::Groth16Error;

use crate::sapling_verifying_key::{kind_from_wire, PublishedSaplingVerifyingKey};
use crate::{
    status, Scalar, BU_SAPLING_ERR_KIND, BU_SAPLING_ERR_LENGTH, BU_SAPLING_ERR_NULL,
    BU_SAPLING_ERR_PARSE, BU_SAPLING_ERR_VERIFY, BU_SAPLING_OK, CHANGED_FIELD, FIELD_BYTES,
    FR_MODULUS_LE, GROTH_PROOF_SIZE, OUTPUT_CIRCUIT, SPEND_CIRCUIT,
};

/// Opaque verification-only handle for one published Sapling circuit.
pub struct BuSaplingVerifyingKey {
    inner: PublishedSaplingVerifyingKey,
}

/// Authenticate the complete published file for `kind` (0 Spend, 1 Output)
/// and retain its verifying key. `out_handle` is written only on success.
/// Release it with [`bu_sapling_verifying_key_free`].
///
/// # Safety
/// A non-null `params` with `params_len <= isize::MAX` must address that many
/// initialized, immutable bytes in one allocation during the call. A non-null
/// `out_handle` must be aligned and writable and must be disjoint from `params`.
#[no_mangle]
pub unsafe extern "C" fn bu_sapling_set_published_verifying_key(
    kind: u32,
    params: *const u8,
    params_len: usize,
    out_handle: *mut *mut BuSaplingVerifyingKey,
) -> i32 {
    if params.is_null() || out_handle.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    let Some(kind) = kind_from_wire(kind) else {
        return BU_SAPLING_ERR_KIND;
    };
    if params_len > isize::MAX as usize {
        return BU_SAPLING_ERR_PARSE;
    }
    let bytes = unsafe { core::slice::from_raw_parts(params, params_len) };
    let Ok(inner) = PublishedSaplingVerifyingKey::load(bytes, kind) else {
        return BU_SAPLING_ERR_PARSE;
    };
    let handle = Box::into_raw(Box::new(BuSaplingVerifyingKey { inner }));
    unsafe { *out_handle = handle };
    BU_SAPLING_OK
}

/// Verify a 192-byte proof with the circuit bound to `handle`. Pass the
/// same positional 32-byte LE inputs as [`bu_sapling_verify`].
///
/// # Safety
/// A non-null `handle` must be a live [`BuSaplingVerifyingKey`] from the
/// matching setter. A non-null proof or input pointer must address the
/// declared number of initialized readable bytes in one allocation. All
/// borrowed storage must remain valid and unmodified during the call.
#[no_mangle]
pub unsafe extern "C" fn bu_sapling_verify_with_key(
    handle: *const BuSaplingVerifyingKey,
    proof: *const u8,
    proof_len: usize,
    inputs: *const u8,
    inputs_len: usize,
) -> i32 {
    if handle.is_null() || proof.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    if proof_len != GROTH_PROOF_SIZE {
        return BU_SAPLING_ERR_LENGTH;
    }
    let key = unsafe { &(*handle).inner };
    if inputs_len != key.inputs_len() {
        return BU_SAPLING_ERR_LENGTH;
    }
    if inputs.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    let proof = unsafe { &*proof.cast::<[u8; GROTH_PROOF_SIZE]>() };
    let inputs = unsafe { core::slice::from_raw_parts(inputs, inputs_len) };
    match key.verify(proof, inputs) {
        Ok(true) => BU_SAPLING_OK,
        Ok(false) => BU_SAPLING_ERR_VERIFY,
        Err(Groth16Error::InvalidLength) => BU_SAPLING_ERR_LENGTH,
        Err(_) => BU_SAPLING_ERR_PARSE,
    }
}

/// Release a verification-only handle. A null handle is a no-op.
///
/// # Safety
/// A non-null `handle` must be live, from the matching setter, and unused by
/// any concurrent call. Each successful allocation must be freed once.
#[no_mangle]
pub unsafe extern "C" fn bu_sapling_verifying_key_free(handle: *mut BuSaplingVerifyingKey) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

struct Handle(NonNull<BuSaplingVerifyingKey>);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { bu_sapling_verifying_key_free(self.0.as_ptr()) }
    }
}

impl Handle {
    fn verify(&self, proof: &[u8], inputs: &[u8]) -> i32 {
        unsafe {
            bu_sapling_verify_with_key(
                self.0.as_ptr(),
                proof.as_ptr(),
                proof.len(),
                inputs.as_ptr(),
                inputs.len(),
            )
        }
    }
}

pub fn verify<const N: usize>(
    parameters: &[u8],
    official: &[u8; GROTH_PROOF_SIZE],
    product: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; N],
) -> Result<()> {
    let circuit = match N {
        5 => OUTPUT_CIRCUIT,
        7 => SPEND_CIRCUIT,
        _ => anyhow::bail!("unexpected Sapling circuit width"),
    };
    let mut out = null_mut();
    status(
        unsafe {
            bu_sapling_set_published_verifying_key(
                circuit.kind,
                parameters.as_ptr(),
                parameters.len(),
                &mut out,
            )
        },
        BU_SAPLING_OK,
        "load published Sapling verifying key",
    )?;
    let handle = Handle(NonNull::new(out).context("missing verifying key handle")?);
    let sentinel = out;
    let short = [0u8];
    for (kind, source, len, expected) in [
        (256, null(), short.len(), BU_SAPLING_ERR_NULL),
        (256, short.as_ptr(), short.len(), BU_SAPLING_ERR_KIND),
        (
            circuit.kind,
            short.as_ptr(),
            short.len(),
            BU_SAPLING_ERR_PARSE,
        ),
        (
            circuit.other_kind,
            parameters.as_ptr(),
            parameters.len(),
            BU_SAPLING_ERR_PARSE,
        ),
    ] {
        status(
            unsafe { bu_sapling_set_published_verifying_key(kind, source, len, &mut out) },
            expected,
            "guard published verifying key setter",
        )?;
        ensure!(
            out == sentinel,
            "failed setter changed live output sentinel"
        );
    }
    status(
        unsafe {
            bu_sapling_set_published_verifying_key(256, short.as_ptr(), short.len(), null_mut())
        },
        BU_SAPLING_ERR_NULL,
        "guard null result slot before kind",
    )?;

    let inputs = public.as_flattened();
    let mut changed = *public;
    Scalar::from_bytes_le(&public[CHANGED_FIELD])
        .map_err(|_| anyhow::anyhow!("noncanonical original public field"))?
        .add(&Scalar::one())
        .to_bytes_le(&mut changed[CHANGED_FIELD]);
    let mut noncanonical = *public;
    noncanonical[CHANGED_FIELD] = FR_MODULUS_LE;
    ensure!(official != product, "expected two distinct proof wires");
    for proof in [official, product] {
        status(
            handle.verify(proof, inputs),
            BU_SAPLING_OK,
            "verify genuine proof",
        )?;
        status(
            handle.verify(proof, changed.as_flattened()),
            BU_SAPLING_ERR_VERIFY,
            "reject changed canonical inputs",
        )?;
        status(
            handle.verify(proof, noncanonical.as_flattened()),
            BU_SAPLING_ERR_PARSE,
            "reject noncanonical public input",
        )?;
    }
    let other_width = [0; crate::SPEND_BYTES];
    status(
        handle.verify(official, &other_width[..circuit.other_width]),
        BU_SAPLING_ERR_LENGTH,
        "reject the other circuit width",
    )?;
    let mut malformed = *official;
    malformed[0] &= 0x1f;
    status(
        handle.verify(&malformed, inputs),
        BU_SAPLING_ERR_VERIFY,
        "reject malformed proof",
    )?;
    status(
        handle.verify(&official[1..], inputs),
        BU_SAPLING_ERR_LENGTH,
        "reject short proof",
    )?;
    status(
        unsafe {
            bu_sapling_verify_with_key(
                handle.0.as_ptr(),
                official.as_ptr(),
                official.len(),
                null(),
                inputs.len(),
            )
        },
        BU_SAPLING_ERR_NULL,
        "reject null inputs at the bound width",
    )?;
    drop(handle);
    println!(
        "Verified Sapling {} published verifying key and both proofs through native C ABI",
        circuit.name,
    );
    Ok(())
}
