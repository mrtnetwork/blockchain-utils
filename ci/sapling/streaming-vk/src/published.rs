//! Authentication of the published Sapling ceremony parameter files.

use bu_core::hash::Blake2b;
use bu_curves::curve::bls::{G1Point, G2Point};
use bu_curves::curve::traits::CurvePoint;
use bu_groth16::groth16::{Groth16Error, Groth16Result, VerifyingKey};

use super::prover::load_verifying_key;
use super::spend::{OUTPUT_NUM_PUBLIC, SPEND_NUM_PUBLIC};

const IC_COUNT_OFFSET: usize = 3 * G1Point::UNCOMPRESSED_BYTES + 3 * G2Point::UNCOMPRESSED_BYTES;
const VK_HEADER_BYTES: usize = IC_COUNT_OFFSET + core::mem::size_of::<u32>();
const MAX_VK_BYTES: usize = VK_HEADER_BYTES + SPEND.ic_len * G1Point::UNCOMPRESSED_BYTES;
const STREAM_CHUNK_BYTES: usize = 4096;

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
        self.check_digest(hash)
    }

    fn check_digest(&self, hash: Blake2b) -> Groth16Result<()> {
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

    fn load_verifying_key(&self, bytes: &[u8]) -> Groth16Result<VerifyingKey> {
        self.authenticate(bytes)?;
        self.decode_verifying_key(bytes)
    }

    fn decode_verifying_key(&self, bytes: &[u8]) -> Groth16Result<VerifyingKey> {
        let key = load_verifying_key(bytes, true)?;
        self.check_ic_len(key.ic.len())?;
        Ok(key)
    }

    fn load_verifying_key_from_reader(
        &self,
        mut read: impl FnMut(&mut [u8]) -> Groth16Result<usize>,
    ) -> Groth16Result<VerifyingKey> {
        let mut prefix = [0; MAX_VK_BYTES];
        let prefix_len = self
            .byte_len
            .min(VK_HEADER_BYTES + self.ic_len * G1Point::UNCOMPRESSED_BYTES);
        let prefix = prefix
            .get_mut(..prefix_len)
            .ok_or(Groth16Error::InvalidLength)?;
        read_exact(&mut read, prefix)?;
        let mut hash = Blake2b::new_512();
        hash.update(prefix);

        let mut remaining = self.byte_len - prefix.len();
        let mut chunk = [0; STREAM_CHUNK_BYTES];
        while remaining != 0 {
            let count = remaining.min(chunk.len());
            let bytes = &mut chunk[..count];
            read_exact(&mut read, bytes)?;
            hash.update(bytes);
            remaining -= count;
        }
        if read(&mut chunk[..1])? != 0 {
            return Err(Groth16Error::InvalidLength);
        }
        self.check_digest(hash)?;

        let key = self.decode_verifying_key(prefix);
        if matches!(&key, Err(Groth16Error::InvalidLength)) && prefix.len() >= VK_HEADER_BYTES {
            // The reader retains the known VK width. Distinguish an unexpectedly
            // large IC from a count that exceeds the actual authenticated file.
            let mut bytes = [0; 4];
            bytes.copy_from_slice(&prefix[IC_COUNT_OFFSET..VK_HEADER_BYTES]);
            let count = u32::from_be_bytes(bytes) as usize;
            let max_count = (self.byte_len - VK_HEADER_BYTES) / G1Point::UNCOMPRESSED_BYTES;
            if count > self.ic_len && count <= max_count {
                return Err(Groth16Error::InputLength);
            }
        }
        key
    }
}

fn read_exact(
    read: &mut impl FnMut(&mut [u8]) -> Groth16Result<usize>,
    mut bytes: &mut [u8],
) -> Groth16Result<()> {
    while !bytes.is_empty() {
        let count = read(bytes)?;
        if count == 0 || count > bytes.len() {
            return Err(Groth16Error::InvalidLength);
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

/// Authenticate the complete published Sapling file and load only its verifying key.
///
/// The exact file length and digest are checked before decoding the
/// verifying-key prefix.
pub fn load_published_verifying_key(
    bytes: &[u8],
    kind: SaplingParameterKind,
) -> Groth16Result<VerifyingKey> {
    kind.descriptor().load_verifying_key(bytes)
}

/// Stream a complete published Sapling parameter file into its verifying key.
///
/// Fill the supplied buffer from the current position, returning the number of
/// bytes read or zero at EOF. Short reads are allowed. This consumes the exact
/// file, checks EOF and verifies its BLAKE2b-512 digest before decoding the VK.
/// It keeps just the VK prefix and reuses a 4 KiB read buffer for the rest.
///
/// A short or long file returns [`Groth16Error::InvalidLength`], a digest
/// mismatch returns [`Groth16Error::VerificationFailed`], and an unexpected
/// VK input count returns [`Groth16Error::InputLength`]. Errors returned by the
/// reader and checked point-decoding errors propagate to the caller.
pub fn load_published_verifying_key_from_reader(
    read: impl FnMut(&mut [u8]) -> Groth16Result<usize>,
    kind: SaplingParameterKind,
) -> Groth16Result<VerifyingKey> {
    kind.descriptor().load_verifying_key_from_reader(read)
}
