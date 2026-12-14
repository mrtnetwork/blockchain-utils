use alloc::vec::Vec;

use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
    CurvePoint,
};
use bu_varuna::{hash::AleoPoseidon, keys::aleo::AleoViewKey};

use crate::bhp1024::bhp1024_hash_value;
use crate::builder::ExecError;
use crate::generator_g_table::GENERATOR_G;
use crate::ids::field_bits_le;
use crate::poseidon::{domain_fr_from_bytes, network_hash_value};

use super::{
    plaintext::microcredits_bits_le, point_coordinates, point_x, record_bits_le, validate_point,
    CreditsPlaintextRecord, CreditsRecordVersion, ENCRYPTION_DOMAIN, MICROCREDITS_NAME,
};

const FIELD_BYTES: usize = 32;
const ONE_FIELD: [u8; 2] = 1u16.to_le_bytes();
const PRIVATE_ENTRY: u8 = 2;
const ENTRY_BYTES: usize = 1 + ONE_FIELD.len() + FIELD_BYTES;
const ENTRY_HEADER_BYTES: usize = 2 + MICROCREDITS_NAME.len() + 2 + 1 + ONE_FIELD.len();
const OWNER_OFFSET: usize = 1 + ONE_FIELD.len();
const ENTRY_OFFSET: usize = OWNER_OFFSET + FIELD_BYTES;
const AMOUNT_OFFSET: usize = ENTRY_OFFSET + ENTRY_HEADER_BYTES;
const NONCE_OFFSET: usize = AMOUNT_OFFSET + FIELD_BYTES;
const LITERAL_PREFIX_BITS: usize = 2 + u8::BITS as usize + u16::BITS as usize;
const AMOUNT_TERMINATOR_BIT: usize = LITERAL_PREFIX_BITS + u64::BITS as usize;

/// The encrypted owner and microcredits entry of a credits record.
#[derive(Clone)]
pub struct CreditsRecordCiphertext {
    owner: Fr,
    microcredits: Fr,
    nonce: EdwardsBls12Point,
    version: CreditsRecordVersion,
}

/// Record output metadata from a verified ledger transition.
pub struct CreditsRecordOutputId {
    pub commitment: Fr,
    pub checksum: Fr,
    /// V0 omits the sender. V1 carries a nonzero encrypted sender field.
    pub sender_ciphertext: Option<Fr>,
}

/// A record opened with its owner's view key and checked against its ledger output.
pub struct OpenedCreditsRecord {
    pub record: CreditsPlaintextRecord,
    pub sender: Option<EdwardsBls12Point>,
}

impl CreditsRecordCiphertext {
    /// Length of a canonical credits record with one private field per entry.
    pub const BYTE_LEN: usize = NONCE_OFFSET + FIELD_BYTES;

    pub const fn size_bytes(&self) -> usize {
        Self::BYTE_LEN
    }

    pub const fn version(&self) -> CreditsRecordVersion {
        self.version
    }

    pub fn owner_field(&self) -> &Fr {
        &self.owner
    }

    pub fn microcredits_field(&self) -> &Fr {
        &self.microcredits
    }

    pub fn nonce(&self) -> &EdwardsBls12Point {
        &self.nonce
    }

    /// Reads one canonical 118-byte private credits ciphertext record.
    pub fn from_bytes_le(bytes: &[u8]) -> Result<Self, ExecError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(ExecError::InvalidLength);
        }
        let version = match bytes[0] {
            1 => CreditsRecordVersion::V0,
            3 => CreditsRecordVersion::V1,
            _ => return Err(ExecError::Parse),
        };
        if bytes[1..OWNER_OFFSET] != ONE_FIELD
            || bytes[ENTRY_OFFSET..AMOUNT_OFFSET] != entry_header()
        {
            return Err(ExecError::Parse);
        }
        let read_field = |bytes: &[u8]| {
            let bytes = bytes.try_into().map_err(|_| ExecError::InvalidLength)?;
            Fr::from_bytes_le(bytes).map_err(|_| ExecError::Parse)
        };
        let owner = read_field(&bytes[OWNER_OFFSET..ENTRY_OFFSET])?;
        let microcredits = read_field(&bytes[AMOUNT_OFFSET..NONCE_OFFSET])?;
        let nonce =
            EdwardsBls12Point::from_bytes(&bytes[NONCE_OFFSET..]).map_err(|_| ExecError::Parse)?;
        Ok(Self {
            owner,
            microcredits,
            nonce,
            version,
        })
    }

    /// Writes the owner field, private microcredits entry and compressed nonce.
    pub fn to_bytes_le(&self) -> Result<Vec<u8>, ExecError> {
        let mut bytes = alloc::vec![0; Self::BYTE_LEN];
        bytes[0] = match self.version {
            CreditsRecordVersion::V0 => 1,
            CreditsRecordVersion::V1 => 3,
        };
        bytes[1..OWNER_OFFSET].copy_from_slice(&ONE_FIELD);
        bytes[ENTRY_OFFSET..AMOUNT_OFFSET].copy_from_slice(&entry_header());
        let mut field = [0; FIELD_BYTES];
        self.owner.to_bytes_le(&mut field);
        bytes[OWNER_OFFSET..ENTRY_OFFSET].copy_from_slice(&field);
        self.microcredits.to_bytes_le(&mut field);
        bytes[AMOUNT_OFFSET..NONCE_OFFSET].copy_from_slice(&field);
        self.nonce
            .to_bytes_compressed(&mut bytes[NONCE_OFFSET..])
            .map_err(|_| ExecError::ConstraintUnsatisfied)?;
        Ok(bytes)
    }

    /// The transition response checksum includes the version bits for both variants.
    pub fn response_checksum(&self) -> Result<Fr, ExecError> {
        Ok(self.checksum_with_nonce(&point_x(&self.nonce)?, true))
    }

    /// The ledger checksum includes the version bits for V1 and omits them for V0.
    pub fn ledger_checksum(&self) -> Result<Fr, ExecError> {
        Ok(self.checksum_with_nonce(
            &point_x(&self.nonce)?,
            self.version == CreditsRecordVersion::V1,
        ))
    }

    /// Opens records belonging to the supplied view key. Returns `None` for a
    /// different owner. Take all fields of `output_id` from the same verified
    /// ledger transition. The checksum and commitment bind the record body.
    /// Authenticate the independent encrypted sender through ledger verification.
    /// Sender recovery checks both possible y-coordinates before reporting
    /// an invalid sender.
    pub fn open(
        &self,
        view_key: &AleoViewKey,
        output_id: &CreditsRecordOutputId,
    ) -> Result<Option<OpenedCreditsRecord>, ExecError> {
        let sender_ciphertext = match (self.version, output_id.sender_ciphertext) {
            (CreditsRecordVersion::V0, None) => None,
            (CreditsRecordVersion::V1, Some(sender)) if !sender.is_zero() => Some(sender),
            _ => return Err(ExecError::ConstraintUnsatisfied),
        };
        let owner = view_key
            .address()
            .map_err(|_| ExecError::InvalidLength)?
            .point();
        let owner_x = point_x(&owner)?;
        let nonce_x = point_x(&self.nonce)?;
        let record_view_key = point_x(&self.nonce.mul(&view_key.scalar()))?;
        let [owner_mask, amount_mask] = encryption_stream(&record_view_key)?;
        if self.owner.sub(&owner_mask).ct_eq(&owner_x) == 0 {
            return Ok(None);
        }

        let checksum = self.checksum_with_nonce(&nonce_x, self.version == CreditsRecordVersion::V1);
        if checksum.ct_eq(&output_id.checksum) == 0 {
            return Err(ExecError::ConstraintUnsatisfied);
        }
        let record = CreditsPlaintextRecord {
            owner,
            microcredits: unpack_amount(&self.microcredits.sub(&amount_mask))?,
            nonce: self.nonce,
            version: self.version,
        };
        let commitment =
            record.commitment_from_coordinates(&owner_x, &nonce_x, &record_view_key)?;
        if commitment.ct_eq(&output_id.commitment) == 0 {
            return Err(ExecError::ConstraintUnsatisfied);
        }

        let sender = sender_ciphertext
            .map(|ciphertext| {
                let sender_x = ciphertext.sub(&sender_mask(&record_view_key)?);
                EdwardsBls12Point::from_x_coordinate(sender_x)
                    .map_err(|_| ExecError::ConstraintUnsatisfied)
            })
            .transpose()?;
        Ok(Some(OpenedCreditsRecord { record, sender }))
    }

    fn checksum_with_nonce(&self, nonce_x: &Fr, include_version: bool) -> Fr {
        let version_bits = include_version.then_some(self.version.bits_le());
        let bits = record_bits_le(
            field_bits_le(&self.owner),
            field_bits_le(&self.microcredits),
            self.version == CreditsRecordVersion::V1,
            field_bits_le(nonce_x),
            version_bits.into_iter().flatten(),
            |bit| bit,
        );
        bhp1024_hash_value(&bits)
    }
}

impl CreditsPlaintextRecord {
    /// Encrypts an output with the nonzero randomizer that generates its nonce.
    /// Supply no sender for V0 and the signer address for V1.
    pub fn encrypt_output(
        &self,
        randomizer: &EdwardsBls12Scalar,
        sender: Option<&EdwardsBls12Point>,
    ) -> Result<(CreditsRecordCiphertext, CreditsRecordOutputId), ExecError> {
        if randomizer.is_zero() {
            return Err(ExecError::InvalidLength);
        }
        let ((owner_x, _), nonce_x) = self.checked_coordinates()?;
        let actual = point_coordinates(&self.nonce)?;
        let expected = point_coordinates(&GENERATOR_G[0].point().mul(randomizer))?;
        if (actual.0.ct_eq(&expected.0) & actual.1.ct_eq(&expected.1)) == 0 {
            return Err(ExecError::ConstraintUnsatisfied);
        }

        let record_view_key = point_x(&self.owner.mul(randomizer))?;
        let sender_ciphertext = match (self.version, sender) {
            (CreditsRecordVersion::V0, None) => None,
            (CreditsRecordVersion::V1, Some(sender)) => {
                validate_point(sender)?;
                let field = point_x(sender)?.add(&sender_mask(&record_view_key)?);
                if field.is_zero() {
                    return Err(ExecError::ConstraintUnsatisfied);
                }
                Some(field)
            }
            _ => return Err(ExecError::ConstraintUnsatisfied),
        };

        let [owner_mask, amount_mask] = encryption_stream(&record_view_key)?;
        let ciphertext = CreditsRecordCiphertext {
            owner: owner_x.add(&owner_mask),
            microcredits: pack_amount(self.microcredits)?.add(&amount_mask),
            nonce: self.nonce,
            version: self.version,
        };
        let id = CreditsRecordOutputId {
            commitment: self.commitment_from_coordinates(&owner_x, &nonce_x, &record_view_key)?,
            checksum: ciphertext
                .checksum_with_nonce(&nonce_x, self.version == CreditsRecordVersion::V1),
            sender_ciphertext,
        };
        Ok((ciphertext, id))
    }
}

fn entry_header() -> [u8; ENTRY_HEADER_BYTES] {
    let mut header = [0; ENTRY_HEADER_BYTES];
    header[0] = 1; // One record entry.
    header[1] = MICROCREDITS_NAME.len() as u8;
    let name_end = 2 + MICROCREDITS_NAME.len();
    header[2..name_end].copy_from_slice(MICROCREDITS_NAME);
    header[name_end..name_end + 2].copy_from_slice(&(ENTRY_BYTES as u16).to_le_bytes());
    header[name_end + 2] = PRIVATE_ENTRY;
    header[name_end + 3..].copy_from_slice(&ONE_FIELD);
    header
}

fn encryption_stream(record_view_key: &Fr) -> Result<[Fr; 2], ExecError> {
    let domain = domain_fr_from_bytes(ENCRYPTION_DOMAIN);
    AleoPoseidon::<8>::network_hash_many(&[domain, *record_view_key], 2)
        .map_err(|_| ExecError::Unsupported)?
        .try_into()
        .map_err(|_| ExecError::InvalidLength)
}

fn sender_mask(record_view_key: &Fr) -> Result<Fr, ExecError> {
    network_hash_value::<4>(&[
        domain_fr_from_bytes(ENCRYPTION_DOMAIN),
        *record_view_key,
        Fr::one(),
    ])
}

fn pack_amount(amount: u64) -> Result<Fr, ExecError> {
    let mut bytes = [0; FIELD_BYTES];
    for (i, bit) in microcredits_bits_le(amount).chain([true]).enumerate() {
        bytes[i / 8] |= u8::from(bit) << (i % 8);
    }
    Fr::from_bytes_le(&bytes).map_err(|_| ExecError::InvalidLength)
}

fn unpack_amount(field: &Fr) -> Result<u64, ExecError> {
    let bits = field_bits_le(field);
    let amount = bits[LITERAL_PREFIX_BITS..AMOUNT_TERMINATOR_BIT]
        .iter()
        .enumerate()
        .fold(0, |value, (i, bit)| value | (u64::from(*bit) << i));
    // Comparing the entire field checks the literal prefix, terminus and high padding.
    if pack_amount(amount)?.ct_eq(field) == 0 {
        return Err(ExecError::Parse);
    }
    Ok(amount)
}

#[cfg(test)]
mod tests;
