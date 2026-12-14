//! Matched archived M4c Step verification with the native reference transcript.

use alloc::{string::String, vec::Vec};
use std::sync::OnceLock;

use crate::kimchi::constants::{FieldOps, Fp};
use crate::kimchi::step::{ProverProofWire, StepEvals};
use crate::kimchi::vesta::VestaSrs;
use crate::pickles::archive::{
    m4c_step_proof, m4c_step_public, m4c_step_vk, M4C_STEP_PROOF_JSON,
};
use crate::pickles::command_witness::{
    step_proof_from_wire, step_verifier_trace, step_vk_from_wire, CommandProvingError,
};

fn step_srs() -> &'static VestaSrs {
    static SRS: OnceLock<VestaSrs> = OnceLock::new();
    SRS.get_or_init(|| VestaSrs::create_reference(1 << 16).expect("step SRS"))
}

fn m4c_evals_from_json(json: &str) -> StepEvals {
    let pos = json.find("\"evals\"").expect("evals");
    let text = &json[pos..];
    let zero = (Fp::zero(), Fp::zero());
    fn hex_values_after(text: &str, key: &str, count: usize) -> Vec<[u8; 32]> {
        let needle = alloc::format!("\"{key}\"");
        let start = text.find(&needle).unwrap_or_else(|| panic!("missing {key}"));
        let mut out = Vec::with_capacity(count);
        let mut at = start + needle.len();
        while out.len() < count {
            let open = text[at..].find('"').unwrap_or_else(|| panic!("hex open")) + at;
            let close = text[open + 1..]
                .find('"')
                .unwrap_or_else(|| panic!("hex close"))
                + open
                + 1;
            let candidate = &text[open + 1..close];
            if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut bytes = [0u8; 32];
                for (i, chunk) in candidate.as_bytes().chunks(2).enumerate() {
                    bytes[i] = u8::from_str_radix(
                        core::str::from_utf8(chunk).expect("hex"),
                        16,
                    )
                    .expect("hex");
                }
                out.push(bytes);
            }
            at = close + 1;
        }
        out
    }
    let fp = |bytes: &[u8; 32]| <Fp as FieldOps>::from_bytes_le(bytes).expect("fp");
    let pair = |key: &str| -> (Fp, Fp) {
        let values = hex_values_after(text, key, 2);
        (fp(&values[0]), fp(&values[1]))
    };
    let pairs = |key: &str, count: usize| -> Vec<(Fp, Fp)> {
        let values = hex_values_after(text, key, 2 * count);
        values
            .chunks(2)
            .map(|pair| (fp(&pair[0]), fp(&pair[1])))
            .collect()
    };
    let mut evals = StepEvals {
        public: pair("public"),
        w: [zero; 15],
        z: pair("z"),
        s: [zero; 6],
        coefficients: [zero; 15],
        selectors: [zero; 6],
    };
    evals.w.copy_from_slice(&pairs("w", 15));
    evals.s.copy_from_slice(&pairs("s", 6));
    evals
        .coefficients
        .copy_from_slice(&pairs("coefficients", 15));
    for (i, key) in [
        "generic_selector",
        "poseidon_selector",
        "complete_add_selector",
        "mul_selector",
        "emul_selector",
        "endomul_scalar_selector",
    ]
    .iter()
    .enumerate()
    {
        evals.selectors[i] = pair(key);
    }
    evals
}

fn m4c_step_proof_with_evals() -> ProverProofWire {
    let mut proof = m4c_step_proof().expect("M4c step proof");
    proof.evals = m4c_evals_from_json(M4C_STEP_PROOF_JSON);
    let pos = M4C_STEP_PROOF_JSON.find("\"ft_eval1\"").expect("ft_eval1");
    let hex: String = M4C_STEP_PROOF_JSON[pos + 10..]
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(64)
        .collect();
    let mut bytes = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        bytes[i] = u8::from_str_radix(core::str::from_utf8(chunk).expect("hex"), 16)
            .expect("hex");
    }
    proof.ft_eval1 = <Fp as FieldOps>::from_bytes_le(&bytes).expect("ft_eval1");
    proof
}

pub fn m4c_reference_step_proof_verifies_under_the_reference_transcript() {
    let wire = m4c_step_proof_with_evals();
    let public = [m4c_step_public().expect("step public")];
    let vk_wire = m4c_step_vk().expect("step VK");
    let trace = step_verifier_trace(&wire, &public, &vk_wire, step_srs()).expect("trace");
    let mut proof = step_proof_from_wire(&wire, &public).expect("step proof");
    proof.ft_comm = trace.ft_comm;
    proof.ft_eval0 = trace.ft_eval0;
    proof.combined_inner_product = trace.cip;
    let index = crate::kimchi::step::StepIndex {
        vk: step_vk_from_wire(&vk_wire).expect("vk"),
        srs: step_srs().clone(),
    };
    assert!(crate::kimchi::step::verify(&index, &proof).expect("verify"));
    assert_eq!(wire.prev_challenges, 0, "archived proof prior challenges");
    println!("Verified archived Mina M4c Step proof with the reference transcript");

    assert!(matches!(
        step_verifier_trace(&wire, &[], &vk_wire, step_srs()),
        Err(CommandProvingError::StepPublicMismatch)
    ));
    proof.public_input[0] = public[0].add(&Fp::one());
    assert!(!crate::kimchi::step::verify(&index, &proof).expect("verify altered public input"));
    println!("Rejected missing and altered Mina M4c Step public inputs");
}
