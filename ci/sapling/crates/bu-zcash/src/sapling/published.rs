//! Authentication of the published Sapling ceremony parameter files.

use bu_core::hash::Blake2b;
use bu_groth16::groth16::{Groth16Error, Groth16Result, VerifyingKey, ZcashParameters};

use super::prover::{load_parameters, load_verifying_key};
use super::spend::{OUTPUT_NUM_PUBLIC, SPEND_NUM_PUBLIC};

/// Identifies the complete published Sapling parameter file to authenticate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaplingParameterKind {
    /// The published `sapling-spend.params` file.
    Spend,
    /// The published `sapling-output.params` file.
    Output,
}

struct ParameterDescriptor {
    byte_len: usize,
    digest: [u8; 64],
    ic_len: usize,
}

// Whole-file byte lengths and BLAKE2b-512 digests from zcash_proofs 0.31.0.
const SPEND: ParameterDescriptor = ParameterDescriptor {
    byte_len: 47_958_396,
    digest: [
        0x82, 0x70, 0x78, 0x5a, 0x1a, 0x0d, 0x0b, 0xc7, 0x71, 0x96, 0xf0, 0x00, 0xee, 0x6d, 0x22,
        0x1c, 0x9c, 0x98, 0x94, 0xf5, 0x53, 0x07, 0xbd, 0x93, 0x57, 0xc3, 0xf0, 0x10, 0x5d, 0x31,
        0xca, 0x63, 0x99, 0x1a, 0xb9, 0x13, 0x24, 0x16, 0x0d, 0x8f, 0x53, 0xe2, 0xbb, 0xd3, 0xc2,
        0x63, 0x3a, 0x6e, 0xb8, 0xbd, 0xf5, 0x20, 0x5d, 0x82, 0x2e, 0x7f, 0x3f, 0x73, 0xed, 0xac,
        0x51, 0xb2, 0xb7, 0x0c,
    ],
    ic_len: SPEND_NUM_PUBLIC + 1,
};

const OUTPUT: ParameterDescriptor = ParameterDescriptor {
    byte_len: 3_592_860,
    digest: [
        0x65, 0x7e, 0x3d, 0x38, 0xdb, 0xb5, 0xcb, 0x5e, 0x7d, 0xd2, 0x97, 0x0e, 0x8b, 0x03, 0xd6,
        0x9b, 0x47, 0x87, 0xdd, 0x90, 0x72, 0x85, 0xb5, 0xa7, 0xf0, 0x79, 0x0d, 0xcc, 0x80, 0x72,
        0xf6, 0x0b, 0xf5, 0x93, 0xb3, 0x2c, 0xc2, 0xd1, 0xc0, 0x30, 0xe0, 0x0f, 0xf5, 0xae, 0x64,
        0xbf, 0x84, 0xc5, 0xc3, 0xbe, 0xb8, 0x4d, 0xdc, 0x84, 0x1d, 0x48, 0x26, 0x4b, 0x4a, 0x17,
        0x17, 0x44, 0xd0, 0x28,
    ],
    ic_len: OUTPUT_NUM_PUBLIC + 1,
};

impl SaplingParameterKind {
    const fn descriptor(self) -> &'static ParameterDescriptor {
        match self {
            Self::Spend => &SPEND,
            Self::Output => &OUTPUT,
        }
    }
}

impl ParameterDescriptor {
    fn authenticate(&self, bytes: &[u8]) -> Groth16Result<()> {
        if bytes.len() != self.byte_len {
            return Err(Groth16Error::InvalidLength);
        }

        let mut hash = Blake2b::new_512();
        hash.update(bytes);
        if hash.finalize() != self.digest {
            return Err(Groth16Error::VerificationFailed);
        }
        Ok(())
    }

    fn check_ic_len(&self, ic_len: usize) -> Groth16Result<()> {
        if ic_len != self.ic_len {
            return Err(Groth16Error::InputLength);
        }
        Ok(())
    }

    fn load_parameters(&self, bytes: &[u8]) -> Groth16Result<ZcashParameters> {
        self.authenticate(bytes)?;
        let parameters = load_parameters(bytes, true)?;
        self.check_ic_len(parameters.vk.ic.len())?;
        Ok(parameters)
    }

    fn load_verifying_key(&self, bytes: &[u8]) -> Groth16Result<VerifyingKey> {
        self.authenticate(bytes)?;
        let key = load_verifying_key(bytes, true)?;
        self.check_ic_len(key.ic.len())?;
        Ok(key)
    }
}

/// Authenticate and decode the published Sapling parameters for `kind`.
///
/// Pass the complete file, including its trailing ceremony data. The exact
/// length and BLAKE2b-512 digest are checked before decoding any query vectors.
/// The existing checked decoder handles the authenticated bytes.
///
/// A wrong length returns [`Groth16Error::InvalidLength`], a digest mismatch
/// returns [`Groth16Error::VerificationFailed`], and a wrong verifying-key input
/// count returns [`Groth16Error::InputLength`].
pub fn load_published_parameters(
    bytes: &[u8],
    kind: SaplingParameterKind,
) -> Groth16Result<ZcashParameters> {
    kind.descriptor().load_parameters(bytes)
}

/// Authenticate the complete published Sapling file and load only its verifying key.
///
/// This checks the same length and digest as [`load_published_parameters`],
/// then uses checked decoding of the verifying-key prefix. It skips the
/// proving query tables and returns the same errors for authentication and
/// input-count failures.
pub fn load_published_verifying_key(
    bytes: &[u8],
    kind: SaplingParameterKind,
) -> Groth16Result<VerifyingKey> {
    kind.descriptor().load_verifying_key(bytes)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use bu_core::hash::blake2b_512;
    use bu_curves::curve::bls::{G1Point, G2Point};
    use bu_curves::curve::traits::CurvePoint;
    use bu_groth16::groth16::BellmanVerifyingKey;

    use super::*;

    fn descriptor(bytes: &[u8], ic_len: usize) -> ParameterDescriptor {
        ParameterDescriptor {
            byte_len: bytes.len(),
            digest: blake2b_512(bytes).unwrap(),
            ic_len,
        }
    }

    fn parameters(ic_len: usize) -> ZcashParameters {
        let g1 = G1Point::generator();
        let g2 = G2Point::generator();
        ZcashParameters {
            vk: BellmanVerifyingKey {
                alpha_g1: g1,
                beta_g1: g1,
                beta_g2: g2,
                gamma_g2: g2,
                delta_g1: g1,
                delta_g2: g2,
                ic: vec![g1; ic_len],
            },
            h: vec![g1],
            l: vec![g1],
            a: vec![g1],
            b_g1: vec![g1],
            b_g2: vec![g2],
        }
    }

    #[test]
    fn length_and_digest_are_checked_before_decode() {
        let bytes = [0x7b; 8];
        let expected = descriptor(&[0x42; 8], 6);
        for wrong_length in [&bytes[..7], &[0x7b; 9][..]] {
            assert_eq!(
                expected.load_parameters(wrong_length).unwrap_err(),
                Groth16Error::InvalidLength,
            );
            assert_eq!(
                expected.load_verifying_key(wrong_length).unwrap_err(),
                Groth16Error::InvalidLength,
            );
        }
        assert_eq!(
            expected.load_parameters(&bytes).unwrap_err(),
            Groth16Error::VerificationFailed,
        );
        assert_eq!(
            expected.load_verifying_key(&bytes).unwrap_err(),
            Groth16Error::VerificationFailed,
        );

        let authenticated = descriptor(&bytes, 6);
        assert_eq!(
            authenticated.load_parameters(&bytes).unwrap_err(),
            Groth16Error::InvalidLength,
        );
        assert_eq!(
            authenticated.load_verifying_key(&bytes).unwrap_err(),
            Groth16Error::InvalidLength,
        );
    }

    #[test]
    fn checked_decoders_enforce_the_circuit_input_count() {
        for (kind, ic_len) in [
            (SaplingParameterKind::Spend, 8),
            (SaplingParameterKind::Output, 6),
        ] {
            assert_eq!(kind.descriptor().ic_len, ic_len);
            let mut bytes = parameters(ic_len).encode().unwrap();
            bytes.extend_from_slice(b"synthetic ceremony suffix");
            let expected = descriptor(&bytes, ic_len);
            let full = expected.load_parameters(&bytes).unwrap();
            assert_eq!(full.vk.ic.len(), ic_len);
            assert_eq!(full.h.len(), 1);
            assert_eq!(
                expected.load_verifying_key(&bytes).unwrap().ic.len(),
                ic_len
            );

            let wrong_shape = descriptor(&bytes, ic_len + 1);
            assert_eq!(
                wrong_shape.load_parameters(&bytes).unwrap_err(),
                Groth16Error::InputLength,
            );
            assert_eq!(
                wrong_shape.load_verifying_key(&bytes).unwrap_err(),
                Groth16Error::InputLength,
            );
        }
    }

    #[test]
    fn verifying_key_skips_queries_but_authenticates_all_bytes() {
        let mut bytes = parameters(6).vk.encode().unwrap();
        bytes.push(0);
        let expected = descriptor(&bytes, 6);

        assert_eq!(expected.load_verifying_key(&bytes).unwrap().ic.len(), 6);
        assert_eq!(
            expected.load_parameters(&bytes).unwrap_err(),
            Groth16Error::InvalidLength,
        );

        *bytes.last_mut().unwrap() = 1;
        assert_eq!(
            expected.load_verifying_key(&bytes).unwrap_err(),
            Groth16Error::VerificationFailed,
        );
        assert_eq!(
            expected.load_parameters(&bytes).unwrap_err(),
            Groth16Error::VerificationFailed,
        );
    }

    #[test]
    fn both_paths_use_the_existing_checked_point_policy() {
        let mut invalid = parameters(6);
        invalid.vk.alpha_g1 = G1Point::identity();
        let bytes = invalid.encode().unwrap();
        let expected = descriptor(&bytes, 6);

        assert_eq!(
            expected.load_parameters(&bytes).unwrap_err(),
            Groth16Error::InvalidPoint,
        );
        assert_eq!(
            expected.load_verifying_key(&bytes).unwrap_err(),
            Groth16Error::InvalidPoint,
        );
    }
}
