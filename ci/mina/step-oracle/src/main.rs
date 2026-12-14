#![forbid(unsafe_code)]

extern crate alloc;

mod kimchi;
mod mina_poseidon;
mod pickles;

use bu_core::hash::sha256;
use pickles::archive::{M4C_STEP_PROOF_JSON, M4C_STEP_PUBLIC_JSON, M4C_STEP_VK_JSON};

fn main() {
    for (label, json, width, digest) in [
        (
            "Step proof",
            M4C_STEP_PROOF_JSON,
            16_866,
            "2ac57acc72ee437fbf2cb037b1936e1e616fb79b2efdf13f29dd08ee2aae2b67",
        ),
        (
            "Step verification key",
            M4C_STEP_VK_JSON,
            4_618,
            "82cc420e826b87d5b22175641171d30580b14edd1d73ab535f3372a7a4bf9dd1",
        ),
        (
            "Step public input",
            M4C_STEP_PUBLIC_JSON,
            72,
            "97656a80d6d969bfa98f80239c137b41019294363306145cffd44d090f119830",
        ),
    ] {
        assert_eq!(json.len(), width, "{label} width");
        let actual = sha256(json.as_bytes()).expect("fixture SHA-256");
        let mut bytes = [0u8; 32];
        for (i, value) in bytes.iter_mut().enumerate() {
            *value = u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).expect("pinned SHA-256");
        }
        assert!(actual == bytes, "{label} digest mismatch");
    }
    println!("Authenticated archived Mina M4c Step proof, key and public input");
    pickles::archive_verifier::m4c_reference_step_proof_verifies_under_the_reference_transcript();
}
