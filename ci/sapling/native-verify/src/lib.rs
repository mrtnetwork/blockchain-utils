//! Verification of the two genuine ceremony proof wires through the native ABI.

#![cfg(all(
    feature = "ffi",
    any(feature = "zcash-sapling", feature = "groth16-prover")
))]

extern crate alloc;

use std::ptr::{null, null_mut, NonNull};

use anyhow::{ensure, Context, Result};
use bu_curves::curve::bls::Scalar;
use bu_zcash::sapling::{
    GROTH_PROOF_SIZE, KIND_OUTPUT, KIND_SPEND, MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS,
};

#[cfg(feature = "published-setter")]
use sapling::bu_sapling_set_published_params;
use sapling::{
    bu_sapling_has_output_params, bu_sapling_has_spend_params, bu_sapling_params_free,
    bu_sapling_set_output_params, bu_sapling_set_spend_params, bu_sapling_verify, BuSaplingParams,
    BU_SAPLING_ERR_KIND, BU_SAPLING_ERR_LENGTH, BU_SAPLING_ERR_NULL, BU_SAPLING_ERR_PARSE,
    BU_SAPLING_ERR_VERIFY, BU_SAPLING_OK,
};

mod sapling;

const FIELD_BYTES: usize = 32;
const SPEND: u32 = KIND_SPEND as u32;
const OUTPUT: u32 = KIND_OUTPUT as u32;
const SPEND_BYTES: usize = MAX_SPEND_VERIFY_INPUTS * FIELD_BYTES;
const OUTPUT_BYTES: usize = MAX_OUTPUT_VERIFY_INPUTS * FIELD_BYTES;
// The BLS12-381 scalar modulus is outside the canonical field encoding.
const FR_MODULUS_LE: [u8; FIELD_BYTES] = [
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
    0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
];
const CHANGED_FIELD: usize = 4;

type LegacySetter = unsafe extern "C" fn(*const u8, usize, *mut *mut BuSaplingParams) -> i32;
type Presence = unsafe extern "C" fn(*const BuSaplingParams, *mut u32) -> i32;

enum Setter {
    Legacy(LegacySetter),
    #[cfg(feature = "published-setter")]
    Published(u32),
}

impl Setter {
    unsafe fn load(&self, bytes: *const u8, len: usize, out: *mut *mut BuSaplingParams) -> i32 {
        match self {
            Self::Legacy(set) => unsafe { set(bytes, len, out) },
            #[cfg(feature = "published-setter")]
            Self::Published(kind) => unsafe {
                bu_sapling_set_published_params(*kind, bytes, len, out)
            },
        }
    }

    fn description(&self) -> &'static str {
        match self {
            Self::Legacy(_) => "ceremony proof bytes",
            #[cfg(feature = "published-setter")]
            Self::Published(_) => "published parameters and both proofs",
        }
    }
}

struct Handle(NonNull<BuSaplingParams>);

impl Handle {
    fn load(authenticated_parameters: &[u8], set: &Setter) -> Result<Self> {
        let bytes = authenticated_parameters;
        let mut raw = null_mut();
        // The audited setter rejects null before reading any input.
        status(
            unsafe { set.load(null(), bytes.len(), &mut raw) },
            BU_SAPLING_ERR_NULL,
            "null parameter bytes",
        )?;
        ensure!(
            raw.is_null(),
            "null parameter bytes changed the result handle"
        );
        status(
            unsafe { set.load(bytes.as_ptr(), bytes.len(), null_mut()) },
            BU_SAPLING_ERR_NULL,
            "null result handle",
        )?;
        #[cfg(feature = "published-setter")]
        if matches!(set, Setter::Published(_)) {
            let truncated = [0u8];
            status(
                unsafe {
                    Setter::Published(256).load(truncated.as_ptr(), truncated.len(), &mut raw)
                },
                BU_SAPLING_ERR_KIND,
                "unknown published parameter kind",
            )?;
            ensure!(raw.is_null(), "unknown kind changed the result handle");
            status(
                unsafe { set.load(truncated.as_ptr(), truncated.len(), &mut raw) },
                BU_SAPLING_ERR_PARSE,
                "truncated published parameter bytes",
            )?;
            ensure!(raw.is_null(), "truncated bytes changed the result handle");
        }
        // The oracle authenticated these bytes before entering the companion.
        status(
            unsafe { set.load(bytes.as_ptr(), bytes.len(), &mut raw) },
            BU_SAPLING_OK,
            "load authenticated parameters",
        )?;
        Ok(Self(
            NonNull::new(raw).context("setter returned a null handle")?,
        ))
    }

    fn check_presence(&self, probe: Presence, expected: u32) -> Result<()> {
        const SENTINEL: u32 = u32::MAX;
        let mut live = SENTINEL;
        // The probes reject null before reading the handle or writing the flag.
        status(
            unsafe { probe(null(), &mut live) },
            BU_SAPLING_ERR_NULL,
            "probe null handle",
        )?;
        ensure!(live == SENTINEL, "null handle probe changed the flag");
        status(
            unsafe { probe(self.0.as_ptr(), null_mut()) },
            BU_SAPLING_ERR_NULL,
            "probe null output",
        )?;
        status(
            unsafe { probe(self.0.as_ptr(), &mut live) },
            BU_SAPLING_OK,
            "probe live handle",
        )?;
        ensure!(
            live == expected,
            "probe returned {live}, expected {expected}"
        );
        Ok(())
    }

    fn verify(&self, kind: u32, proof: &[u8], inputs: &[u8]) -> i32 {
        // All non-null pointers are live for the call and backed by the supplied widths.
        unsafe {
            bu_sapling_verify(
                self.0.as_ptr(),
                kind,
                proof.as_ptr(),
                proof.len(),
                inputs.as_ptr(),
                inputs.len(),
            )
        }
    }

    fn check_null_verification(&self, kind: u32, proof: &[u8], inputs: &[u8]) -> Result<()> {
        // Each call supplies exactly one null pointer covered by an early guard.
        unsafe {
            status(
                bu_sapling_verify(
                    null(),
                    kind,
                    proof.as_ptr(),
                    proof.len(),
                    inputs.as_ptr(),
                    inputs.len(),
                ),
                BU_SAPLING_ERR_NULL,
                "verify null handle",
            )?;
            status(
                bu_sapling_verify(
                    self.0.as_ptr(),
                    kind,
                    null(),
                    proof.len(),
                    inputs.as_ptr(),
                    inputs.len(),
                ),
                BU_SAPLING_ERR_NULL,
                "verify null proof",
            )?;
            status(
                bu_sapling_verify(
                    self.0.as_ptr(),
                    kind,
                    proof.as_ptr(),
                    proof.len(),
                    null(),
                    inputs.len(),
                ),
                BU_SAPLING_ERR_NULL,
                "verify null inputs at matching kind and widths",
            )
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // This owns one result of a successful setter and never transfers its pointer.
        unsafe { bu_sapling_params_free(self.0.as_ptr()) }
    }
}

fn status(actual: i32, expected: i32, operation: &str) -> Result<()> {
    ensure!(
        actual == expected,
        "{operation} returned {actual}, expected {expected}"
    );
    Ok(())
}

fn check_proof<const N: usize>(
    handle: &Handle,
    kind: u32,
    other_kind: u32,
    other_width: usize,
    proof: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; N],
) -> Result<()> {
    let input = public.as_flattened();
    status(
        handle.verify(kind, proof, input),
        BU_SAPLING_OK,
        "verify genuine proof",
    )?;

    let mut altered = *public;
    let field = Scalar::from_bytes_le(&public[CHANGED_FIELD])
        .map_err(|_| anyhow::anyhow!("noncanonical original public field"))?;
    field
        .add(&Scalar::one())
        .to_bytes_le(&mut altered[CHANGED_FIELD]);
    status(
        handle.verify(kind, proof, altered.as_flattened()),
        BU_SAPLING_ERR_VERIFY,
        "verify altered canonical statement",
    )?;

    let mut noncanonical = *public;
    noncanonical[CHANGED_FIELD] = FR_MODULUS_LE;
    status(
        handle.verify(kind, proof, noncanonical.as_flattened()),
        BU_SAPLING_ERR_PARSE,
        "verify noncanonical input limb",
    )?;

    let other_input = [0; SPEND_BYTES];
    status(
        handle.verify(other_kind, proof, &other_input[..other_width]),
        BU_SAPLING_ERR_KIND,
        "verify other kind at that kind's width",
    )?;
    status(
        handle.verify(2, proof, input),
        BU_SAPLING_ERR_KIND,
        "verify unknown kind",
    )?;
    status(
        handle.verify(kind, proof, &other_input[..other_width]),
        BU_SAPLING_ERR_LENGTH,
        "verify matching kind at the other input width",
    )?;

    let mut longer_proof = [0; GROTH_PROOF_SIZE + 1];
    longer_proof[..proof.len()].copy_from_slice(proof);
    status(
        handle.verify(kind, &proof[..proof.len() - 1], input),
        BU_SAPLING_ERR_LENGTH,
        "verify short proof",
    )?;
    status(
        handle.verify(kind, &longer_proof, input),
        BU_SAPLING_ERR_LENGTH,
        "verify long proof",
    )?;
    let mut longer_input = [0; SPEND_BYTES + 1];
    longer_input[..input.len()].copy_from_slice(input);
    status(
        handle.verify(kind, proof, &input[..input.len() - 1]),
        BU_SAPLING_ERR_LENGTH,
        "verify short public input",
    )?;
    status(
        handle.verify(kind, proof, &longer_input[..input.len() + 1]),
        BU_SAPLING_ERR_LENGTH,
        "verify long public input",
    )?;
    handle.check_null_verification(kind, proof, input)
}

struct Circuit {
    name: &'static str,
    kind: u32,
    other_kind: u32,
    other_width: usize,
}

const SPEND_CIRCUIT: Circuit = Circuit {
    name: "Spend",
    kind: SPEND,
    other_kind: OUTPUT,
    other_width: OUTPUT_BYTES,
};

const OUTPUT_CIRCUIT: Circuit = Circuit {
    name: "Output",
    kind: OUTPUT,
    other_kind: SPEND,
    other_width: SPEND_BYTES,
};

fn check<const N: usize>(
    circuit: &Circuit,
    setter: Setter,
    authenticated_parameters: &[u8],
    official: &[u8; GROTH_PROOF_SIZE],
    product: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; N],
) -> Result<()> {
    let handle = Handle::load(authenticated_parameters, &setter)
        .with_context(|| format!("Sapling {} native setter", circuit.name))?;
    handle
        .check_presence(
            bu_sapling_has_spend_params,
            u32::from(circuit.kind == SPEND),
        )
        .context("Spend presence probe")?;
    handle
        .check_presence(
            bu_sapling_has_output_params,
            u32::from(circuit.kind == OUTPUT),
        )
        .context("Output presence probe")?;
    for (producer, proof) in [("official", official), ("product", product)] {
        check_proof(
            &handle,
            circuit.kind,
            circuit.other_kind,
            circuit.other_width,
            proof,
            public,
        )
        .with_context(|| {
            format!(
                "Sapling {} native verification of {producer} proof",
                circuit.name
            )
        })?;
    }
    drop(handle);
    println!(
        "Verified Sapling {} {} through native C ABI",
        circuit.name,
        setter.description(),
    );
    Ok(())
}

/// Check Output proof bytes using the oracle's already authenticated parameter buffer.
pub fn verify_output(
    authenticated_parameters: &[u8],
    official: &[u8; GROTH_PROOF_SIZE],
    product: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS],
) -> Result<()> {
    check(
        &OUTPUT_CIRCUIT,
        Setter::Legacy(bu_sapling_set_output_params),
        authenticated_parameters,
        official,
        product,
        public,
    )
}

/// Check Spend proof bytes using the oracle's already authenticated parameter buffer.
pub fn verify_spend(
    authenticated_parameters: &[u8],
    official: &[u8; GROTH_PROOF_SIZE],
    product: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; MAX_SPEND_VERIFY_INPUTS],
) -> Result<()> {
    check(
        &SPEND_CIRCUIT,
        Setter::Legacy(bu_sapling_set_spend_params),
        authenticated_parameters,
        official,
        product,
        public,
    )
}

#[cfg(feature = "published-setter")]
pub fn verify_published_output(
    authenticated_parameters: &[u8],
    official: &[u8; GROTH_PROOF_SIZE],
    product: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS],
) -> Result<()> {
    check(
        &OUTPUT_CIRCUIT,
        Setter::Published(OUTPUT),
        authenticated_parameters,
        official,
        product,
        public,
    )
}

#[cfg(feature = "published-setter")]
pub fn verify_published_spend(
    authenticated_parameters: &[u8],
    official: &[u8; GROTH_PROOF_SIZE],
    product: &[u8; GROTH_PROOF_SIZE],
    public: &[[u8; FIELD_BYTES]; MAX_SPEND_VERIFY_INPUTS],
) -> Result<()> {
    check(
        &SPEND_CIRCUIT,
        Setter::Published(SPEND),
        authenticated_parameters,
        official,
        product,
        public,
    )
}

#[cfg(feature = "output-prove")]
mod output;
#[cfg(any(feature = "output-prove", feature = "spend-prove"))]
mod rng;
#[cfg(feature = "output-prove")]
pub use output::prove_output;
#[cfg(all(feature = "output-prove", feature = "published-setter"))]
pub use output::prove_output_repeated;

#[cfg(feature = "spend-prove")]
mod spend;
#[cfg(feature = "spend-prove")]
pub use spend::prove_spend;
#[cfg(all(feature = "spend-prove", feature = "published-setter"))]
pub use spend::prove_spend_repeated;

#[cfg(feature = "published-lean")]
#[path = "../../lean_verifying_key.rs"]
mod sapling_verifying_key;
#[cfg(feature = "published-lean")]
pub mod published_lean;
