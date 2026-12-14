//! Circuit representation of the private `credits.aleo/credits` record.

mod input;

pub use input::{CCreditsRecordInputId, CreditsRecordInputId};

use alloc::vec::Vec;

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};

use crate::bhp_circuit::{bhp1024_hash_circuit_field, bhp512_commit_circuit};
use crate::builder::{acc_from_bits_le, Builder, CBool, CField, ExecError};
use crate::poseidon::{domain_fr_from_bytes, hash_many_psd, hash_psd4, hash_to_scalar_psd2};
use crate::request::literal_bits_with_prefix;
use crate::values::{g_scalar_multiply, CAddress, CGroup, CScalar, CU64};

const ENCRYPTION_DOMAIN: &[u8] = b"AleoSymmetricEncryption0";
const CREDITS_RECORD_PREFIX: &[u8] = b"creditsaleocredits";
const MICROCREDITS_NAME: &[u8] = b"microcredits";
const U64_VARIANT: u8 = 12;

/// The two supported credits record versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CreditsRecordVersion {
    V0 = 0,
    V1 = 1,
}

impl CreditsRecordVersion {
    fn bits_le(self) -> [bool; 8] {
        core::array::from_fn(|i| (self as u8 >> i) & 1 != 0)
    }
}

/// Plaintext credits record with a private owner and private microcredits entry.
#[derive(Clone)]
pub struct CCreditsRecord {
    owner: CAddress,
    microcredits: CU64,
    nonce: CGroup,
    version_bits: [CBool; 8],
}

impl CCreditsRecord {
    /// Injects an existing record, including eight private version bits.
    pub fn new_private(
        b: &mut Builder,
        owner: &EdwardsBls12Point,
        microcredits: u64,
        nonce: &EdwardsBls12Point,
        version: CreditsRecordVersion,
    ) -> Result<Self, ExecError> {
        validate_point(owner)?;
        validate_point(nonce)?;
        let owner = CAddress::new_private(b, owner)?;
        let microcredits = CU64::new_private(b, microcredits)?;
        let nonce = CGroup::new_private(b, nonce)?;
        let version_bits = private_version_bits(b, version)?;
        Ok(Self {
            owner,
            microcredits,
            nonce,
            version_bits,
        })
    }

    /// Constructs a record from circuit values with a constant version.
    /// The owner and nonce must come from constrained group values.
    pub fn from_parts(
        owner: CAddress,
        microcredits: CU64,
        nonce: CGroup,
        version: CreditsRecordVersion,
    ) -> Self {
        Self {
            owner,
            microcredits,
            nonce,
            version_bits: version.bits_le().map(CBool::constant),
        }
    }

    /// Cast a credits record at the given destination register, as the program does.
    pub(crate) fn cast(
        b: &mut Builder,
        owner: CAddress,
        microcredits: CU64,
        tvk: &CField,
        register: u64,
    ) -> Result<Self, ExecError> {
        let randomizer = record_randomizer(b, tvk, register)?;
        let nonce = g_scalar_multiply(b, &randomizer)?;
        // snarkVM injects the output version privately. Consensus checks the
        // version when it verifies the transaction output.
        let version_bits = private_version_bits(b, CreditsRecordVersion::V1)?;
        Ok(Self {
            owner,
            microcredits,
            nonce,
            version_bits,
        })
    }

    pub fn owner(&self) -> &CAddress {
        &self.owner
    }

    pub fn microcredits(&self) -> &CU64 {
        &self.microcredits
    }

    pub fn nonce(&self) -> &CGroup {
        &self.nonce
    }

    pub fn version_bits_le(&self) -> &[CBool; 8] {
        &self.version_bits
    }

    /// The hiding flag is derived in the circuit from the encoded U8 version.
    pub fn is_hiding(&self, b: &mut Builder) -> Result<CBool, ExecError> {
        is_hiding(b, &self.version_bits)
    }

    /// Encodes the microcredits plaintext literal for record encoding or encryption.
    pub fn microcredits_plaintext_bits_le(&self) -> Vec<CBool> {
        literal_bits_with_prefix(U64_VARIANT, 64, self.microcredits.to_bits_le())
    }

    /// Encodes the plaintext record in little-endian circuit bit order.
    pub fn to_bits_le(&self, b: &mut Builder) -> Result<Vec<CBool>, ExecError> {
        let owner_bits = b.field_to_bits_le(self.owner.group().x())?;
        record_bits_le(
            b,
            owner_bits,
            self.microcredits_plaintext_bits_le(),
            &self.nonce,
            &self.version_bits,
        )
    }

    /// Encrypts using the scalar that generates the record nonce and returns the record view key.
    pub fn encrypt_symmetric(
        &self,
        b: &mut Builder,
        randomizer: &CScalar,
    ) -> Result<(CCreditsRecordCiphertext, CField), ExecError> {
        let expected_nonce = g_scalar_multiply(b, randomizer)?;
        // The reference group assertion compares the x-coordinate linear combinations.
        b.enforce_equal(self.nonce.x(), expected_nonce.x())?;
        let record_view_key = self
            .owner
            .group()
            .mul_scalar(b, randomizer)?
            .to_x_coordinate();
        let ciphertext = self.encrypt_symmetric_unchecked(b, &record_view_key)?;
        Ok((ciphertext, record_view_key))
    }

    /// Encrypts with an already-derived view key. The caller is responsible for
    /// enforcing the nonce and key relations when proving checked encryption.
    pub(crate) fn encrypt_symmetric_unchecked(
        &self,
        b: &mut Builder,
        record_view_key: &CField,
    ) -> Result<CCreditsRecordCiphertext, ExecError> {
        let randomizers = encryption_randomizers(b, record_view_key, 2)?;
        let owner = self.owner.group().x().add(&randomizers[0]);

        let mut amount_bits = self.microcredits_plaintext_bits_le();
        amount_bits.push(CBool::constant(true)); // Plaintext field packing terminus.
        let microcredits = b.field_from_bits_le(&amount_bits)?.add(&randomizers[1]);
        Ok(CCreditsRecordCiphertext {
            owner,
            microcredits,
            nonce: self.nonce.clone(),
            version_bits: self.version_bits.clone(),
        })
    }

    /// Computes the credits record commitment under its record view key.
    pub fn to_commitment(
        &self,
        b: &mut Builder,
        record_view_key: &CField,
    ) -> Result<CField, ExecError> {
        // Consecutive identifier bits of the program name, network, and record name.
        let mut preimage: Vec<_> = identifier_bits_le(CREDITS_RECORD_PREFIX).collect();
        let record_bits = self.to_bits_le(b)?;
        preimage.extend_from_slice(&record_bits[..record_bits.len() - self.version_bits.len()]);
        let digest = bhp1024_hash_circuit_field(b, &preimage)?;

        let mut hiding_preimage = b.field_to_bits_le(&digest)?;
        hiding_preimage.extend_from_slice(&self.version_bits);
        let domain = b.constant(domain_fr_from_bytes(b"AleoCommitment0"));
        let nonce = hash_to_scalar_psd2(b, &[domain, record_view_key.clone()])?;
        let commitment = bhp512_commit_circuit(b, &hiding_preimage, &nonce)?.to_x_coordinate();

        let is_hiding = self.is_hiding(b)?;
        b.select(&is_hiding.not(), &digest, &commitment)
    }

    /// Computes a credits output ID from its transition view key and register locator.
    /// Use [`CCreditsRecordOutputId::allocate_public`] to bind the output as public inputs.
    pub fn to_output_id(
        &self,
        b: &mut Builder,
        tvk: &CField,
        output_register: u64,
        signer: &CAddress,
    ) -> Result<CCreditsRecordOutputId, ExecError> {
        let randomizer = record_randomizer(b, tvk, output_register)?;
        let (encrypted_record, record_view_key) = self.encrypt_symmetric(b, &randomizer)?;
        let commitment = self.to_commitment(b, &record_view_key)?;
        let checksum = encrypted_record.checksum(b)?;
        let domain = b.constant(domain_fr_from_bytes(ENCRYPTION_DOMAIN));
        let one = b.one();
        let sender_mask = hash_psd4(b, &[domain, record_view_key, one])?;
        let sender_ciphertext = signer.group().x().add(&sender_mask);
        Ok(CCreditsRecordOutputId {
            commitment,
            checksum,
            sender_ciphertext,
        })
    }
}

/// Encrypted credits record with one field each for the owner and microcredits.
#[derive(Clone)]
pub struct CCreditsRecordCiphertext {
    owner: CField,
    microcredits: CField,
    nonce: CGroup,
    version_bits: [CBool; 8],
}

impl CCreditsRecordCiphertext {
    pub fn owner_field(&self) -> &CField {
        &self.owner
    }

    pub fn microcredits_field(&self) -> &CField {
        &self.microcredits
    }

    pub fn nonce(&self) -> &CGroup {
        &self.nonce
    }

    pub fn version_bits_le(&self) -> &[CBool; 8] {
        &self.version_bits
    }

    /// Encodes the ciphertext for the record output checksum.
    pub fn to_bits_le(&self, b: &mut Builder) -> Result<Vec<CBool>, ExecError> {
        let owner_bits = b.field_to_bits_le(&self.owner)?;
        let amount_bits = b.field_to_bits_le(&self.microcredits)?;
        record_bits_le(b, owner_bits, amount_bits, &self.nonce, &self.version_bits)
    }

    /// Computes the BHP1024 checksum of the encrypted record.
    pub fn checksum(&self, b: &mut Builder) -> Result<CField, ExecError> {
        let bits = self.to_bits_le(b)?;
        bhp1024_hash_circuit_field(b, &bits)
    }
}

/// The commitment, checksum, and encrypted sender of a credits output.
#[derive(Clone)]
pub struct CCreditsRecordOutputId {
    pub commitment: CField,
    pub checksum: CField,
    pub sender_ciphertext: CField,
}

impl CCreditsRecordOutputId {
    /// Allocates the three output fields as public inputs in response order and
    /// constrains them to this output ID, allowing the reference zero sender sentinel.
    pub fn allocate_public(&self, b: &mut Builder) -> Result<Self, ExecError> {
        let commitment = b.new_public(self.commitment.value());
        let checksum = b.new_public(self.checksum.value());
        let sender_ciphertext = b.new_public(self.sender_ciphertext.value());
        b.enforce_equal(&commitment, &self.commitment)?;
        b.enforce_equal(&checksum, &self.checksum)?;
        let sender_equal = b.is_equal(&sender_ciphertext, &self.sender_ciphertext)?;
        let sender_zero = b.is_equal(&sender_ciphertext, &b.zero())?;
        let sender_valid = b.bool_or(&sender_equal, &sender_zero)?;
        let one = b.one();
        b.enforce_equal(&sender_valid.to_field(), &one)?;
        Ok(Self {
            commitment,
            checksum,
            sender_ciphertext,
        })
    }
}

fn private_version_bits(
    b: &mut Builder,
    version: CreditsRecordVersion,
) -> Result<[CBool; 8], ExecError> {
    let mut bits = version.bits_le().map(CBool::constant);
    for bit in &mut bits {
        *bit = b.new_private_bool(bit.value())?;
    }
    Ok(bits)
}

fn record_randomizer(b: &mut Builder, tvk: &CField, register: u64) -> Result<CScalar, ExecError> {
    let index = b.constant(Fr::from_u64(register));
    hash_to_scalar_psd2(b, &[tvk.clone(), index])
}

pub(crate) fn encryption_randomizers(
    b: &mut Builder,
    view_key: &CField,
    count: usize,
) -> Result<Vec<CField>, ExecError> {
    let domain = b.constant(domain_fr_from_bytes(ENCRYPTION_DOMAIN));
    hash_many_psd::<8>(b, &[domain, view_key.clone()], count)
}

pub(crate) fn validate_point(point: &EdwardsBls12Point) -> Result<(), ExecError> {
    let mut encoded = [0; 64];
    point
        .to_bytes_uncompressed(&mut encoded)
        .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    EdwardsBls12Point::from_bytes(&encoded).map_err(|_| ExecError::ConstraintUnsatisfied)?;
    Ok(())
}

fn record_bits_le(
    b: &mut Builder,
    owner_bits: Vec<CBool>,
    amount_bits: Vec<CBool>,
    nonce: &CGroup,
    version_bits: &[CBool; 8],
) -> Result<Vec<CBool>, ExecError> {
    let mut bits = alloc::vec![CBool::constant(true)]; // Private owner.
    bits.extend(owner_bits);
    let mut data: Vec<_> = identifier_bits_le(MICROCREDITS_NAME).collect();
    data.extend([CBool::constant(true), CBool::constant(false)]); // Private entry.
    data.extend(amount_bits);

    bits.extend(const_bits_le(data.len() as u32, 31));
    bits.push(is_hiding(b, version_bits)?);
    bits.extend(data);
    bits.extend(b.field_to_bits_le(nonce.x())?);
    bits.extend_from_slice(version_bits);
    Ok(bits)
}

fn is_hiding(b: &mut Builder, version_bits: &[CBool; 8]) -> Result<CBool, ExecError> {
    let version = acc_from_bits_le(version_bits);
    b.is_not_equal(&version, &b.zero())
}

fn identifier_bits_le(bytes: &[u8]) -> impl Iterator<Item = CBool> + '_ {
    bytes
        .iter()
        .flat_map(|&byte| const_bits_le(u32::from(byte), 8))
}

fn const_bits_le(value: u32, width: usize) -> impl Iterator<Item = CBool> {
    (0..width).map(move |i| CBool::constant((value >> i) & 1 != 0))
}
