//! Native and circuit representations of the private `credits.aleo/credits` record.

mod ciphertext;
mod input;
mod plaintext;

pub use ciphertext::{CreditsRecordCiphertext, CreditsRecordOutputId, OpenedCreditsRecord};
pub use input::{CCreditsRecordInputId, CreditsRecordInputId};
pub use plaintext::CreditsPlaintextRecord;
pub(crate) use plaintext::{point_coordinates, point_x, sk_tag_from_view_key};

use alloc::vec::Vec;

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};

use crate::bhp_circuit::{bhp1024_hash_circuit_field, bhp512_commit_circuit};
use crate::builder::{acc_from_bits_le, Builder, CBool, CField, ExecError};
use crate::poseidon::{domain_fr_from_bytes, hash_many_psd, hash_psd4, hash_to_scalar_psd2};
use crate::request::literal_bits_with_prefix;
use crate::values::{g_scalar_multiply, CAddress, CGroup, CScalar, CU64};

pub(crate) const ENCRYPTION_DOMAIN: &[u8] = b"AleoSymmetricEncryption0";
const COMMITMENT_DOMAIN: &[u8] = b"AleoCommitment0";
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
        let hiding = self.is_hiding(b)?;
        let nonce_bits = b.field_to_bits_le(self.nonce.x())?;
        Ok(record_bits_le(
            owner_bits,
            self.microcredits_plaintext_bits_le(),
            hiding,
            nonce_bits,
            self.version_bits.iter().cloned(),
            CBool::constant,
        ))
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
        let mut preimage: Vec<_> = identifier_bits_le(CREDITS_RECORD_PREFIX)
            .map(CBool::constant)
            .collect();
        let record_bits = self.to_bits_le(b)?;
        preimage.extend_from_slice(&record_bits[..record_bits.len() - self.version_bits.len()]);
        let digest = bhp1024_hash_circuit_field(b, &preimage)?;

        let mut hiding_preimage = b.field_to_bits_le(&digest)?;
        hiding_preimage.extend_from_slice(&self.version_bits);
        let domain = b.constant(domain_fr_from_bytes(COMMITMENT_DOMAIN));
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
        let hiding = is_hiding(b, &self.version_bits)?;
        let nonce_bits = b.field_to_bits_le(self.nonce.x())?;
        Ok(record_bits_le(
            owner_bits,
            amount_bits,
            hiding,
            nonce_bits,
            self.version_bits.iter().cloned(),
            CBool::constant,
        ))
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

fn record_bits_le<Bit>(
    owner_bits: Vec<Bit>,
    amount_bits: Vec<Bit>,
    hiding: Bit,
    nonce_bits: Vec<Bit>,
    version_bits: impl IntoIterator<Item = Bit>,
    constant: impl Fn(bool) -> Bit,
) -> Vec<Bit> {
    let mut bits = alloc::vec![constant(true)]; // Private owner.
    bits.extend(owner_bits);
    let data_len = 8 * MICROCREDITS_NAME.len() + 2 + amount_bits.len();
    bits.extend(integer_bits_le(data_len as u64, 31).map(&constant));
    bits.push(hiding);
    bits.extend(identifier_bits_le(MICROCREDITS_NAME).map(&constant));
    bits.extend([constant(true), constant(false)]); // Private entry.
    bits.extend(amount_bits);
    bits.extend(nonce_bits);
    bits.extend(version_bits);
    bits
}

fn is_hiding(b: &mut Builder, version_bits: &[CBool; 8]) -> Result<CBool, ExecError> {
    let version = acc_from_bits_le(version_bits);
    b.is_not_equal(&version, &b.zero())
}

fn identifier_bits_le(bytes: &[u8]) -> impl Iterator<Item = bool> + '_ {
    bytes
        .iter()
        .flat_map(|&byte| integer_bits_le(u64::from(byte), 8))
}

fn integer_bits_le(value: u64, width: usize) -> impl Iterator<Item = bool> {
    (0..width).map(move |i| (value >> i) & 1 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bits: &[CBool]) -> u64 {
        bits.iter()
            .enumerate()
            .fold(0, |value, (i, bit)| value | (u64::from(bit.value()) << i))
    }

    #[test]
    fn plaintext_bit_layout() {
        let owner = EdwardsBls12Point::generator();
        let nonce = owner.double();
        let amount = 0x0102_0304_0506_0789;
        for version in [CreditsRecordVersion::V0, CreditsRecordVersion::V1] {
            let mut b = Builder::new();
            let record = CCreditsRecord::new_private(&mut b, &owner, amount, &nonce, version)
                .expect("inject credits record");
            let bits = record.to_bits_le(&mut b).expect("encode credits record");
            assert_eq!(bits.len(), 735);
            assert!(bits[0].value());
            for (encoded, point) in [(&bits[1..254], owner), (&bits[474..727], nonce)] {
                let (x, _) = point.affine_xy().expect("affine point");
                let mut bytes = [0; 32];
                x.to_bytes_be(&mut bytes);
                for (i, bit) in encoded.iter().enumerate() {
                    assert!(!bit.is_constant());
                    assert_eq!(bit.value(), (bytes[31 - i / 8] >> (i % 8)) & 1 != 0);
                }
            }
            assert_eq!(read(&bits[254..285]), 188);
            assert_eq!(bits[285].value(), version == CreditsRecordVersion::V1);
            assert!(!bits[285].is_constant());
            for (byte, encoded) in MICROCREDITS_NAME.iter().zip(bits[286..382].chunks_exact(8)) {
                assert_eq!(read(encoded), u64::from(*byte));
            }
            assert_eq!(read(&bits[382..386]), 1);
            assert_eq!(read(&bits[386..394]), 12);
            assert_eq!(read(&bits[394..410]), 64);
            assert_eq!(read(&bits[410..474]), amount);
            assert_eq!(read(&bits[727..]), version as u64);
            assert!(bits[727..].iter().all(|bit| !bit.is_constant()));
            let circuit = b.finish();
            assert!(circuit.r1cs.is_satisfied(&circuit.assignment));
        }
    }

    #[test]
    fn commitment_matches_snarkvm() {
        // MainnetV0 credits.aleo/credits with generator owner, doubled-generator nonce,
        // amount 0x0102_0304_0506_0789 and record view key 42.
        let owner = EdwardsBls12Point::generator();
        for (version, expected) in [
            (
                CreditsRecordVersion::V0,
                "0c24b934819693748f92cc055e47d599ca8360f26718fe1b68e55fb01e6f31fb",
            ),
            (
                CreditsRecordVersion::V1,
                "0fb0b7df6f6f51bcfbdaf1343a9324c5925c5fa143f1ccafb38cd6911670d212",
            ),
        ] {
            let native = CreditsPlaintextRecord {
                owner,
                microcredits: 0x0102_0304_0506_0789,
                nonce: owner.double(),
                version,
            };
            let native_commitment = native.commitment(&Fr::from_u64(42)).expect("native commitment");
            let mut bytes = [0; 32];
            native_commitment.to_bytes_be(&mut bytes);
            assert_eq!(hex(&bytes), expected);

            let mut b = Builder::new();
            let record = CCreditsRecord::new_private(
                &mut b,
                &owner,
                0x0102_0304_0506_0789,
                &owner.double(),
                version,
            )
            .expect("inject credits record");
            let record_view_key = b.new_private(Fr::from_u64(42));
            let commitment = record
                .to_commitment(&mut b, &record_view_key)
                .expect("credits record commitment");
            assert_eq!(field_hex(&commitment), expected);
            let circuit = b.finish();
            assert!(circuit.r1cs.is_satisfied(&circuit.assignment));
        }
    }

    fn hex(bytes: &[u8]) -> alloc::string::String {
        bytes
            .iter()
            .map(|byte| alloc::format!("{byte:02x}"))
            .collect()
    }

    fn field_hex(field: &CField) -> alloc::string::String {
        let mut bytes = [0; 32];
        field.value().to_bytes_be(&mut bytes);
        hex(&bytes)
    }

    #[test]
    fn encryption_and_output_id_match_snarkvm() {
        let owner = EdwardsBls12Point::generator();
        // The MainnetV0 nonce X for transition view key 42 and register locator 3.
        let nonce = EdwardsBls12Point::from_bytes(&[
            0x34, 0x8d, 0x78, 0x94, 0x71, 0x1f, 0x2b, 0xf9, 0x32, 0x76, 0xdd, 0x86, 0x0d, 0x8c,
            0x39, 0xf2, 0xa4, 0xfa, 0x51, 0x3b, 0x18, 0xd3, 0x65, 0xd9, 0x9f, 0xa5, 0x01, 0x6e,
            0xec, 0x49, 0x59, 0x03,
        ])
        .expect("snarkVM nonce");
        for (version, ciphertext_bits, commitment, checksum) in [
            (
                CreditsRecordVersion::V0,
                concat!(
                    "57a26c9ac3c721177e25b468d981a1ed7b382b9dd0e6847f46657144cbcbbbd8570000405bda98dcdb985c19591add5c03",
                    "9a7e65982761eceeba277bf55ba7171fb80af6ffe9ed47551c0d99f90f668ca6118f32ee63255fc6aedbb08131479e543f6",
                    "a0763ba2cfbb334c08d3d296b0000"
                ),
                "025f436720202a90cbfdd25368a00adaa7790722508b255c5dd6c041a559d213",
                "1028ebdabfa1ed1bcce53c984c57b0779bcecafbaca0493a50a18f15959f63b4",
            ),
            (
                CreditsRecordVersion::V1,
                concat!(
                    "57a26c9ac3c721177e25b468d981a1ed7b382b9dd0e6847f46657144cbcbbbd8570000605bda98dcdb985c19591add5c03",
                    "9a7e65982761eceeba277bf55ba7171fb80af6ffe9ed47551c0d99f90f668ca6118f32ee63255fc6aedbb08131479e543f6",
                    "a0763ba2cfbb334c08d3d296b0400"
                ),
                "0417d7368bb80ce4d2d7cb89fdcc5ad25d2ac220d06cc6d88473b2b5b1f45ac9",
                "030a9413d88d1cd222b304f5f238e9a04f9cc8a794dcd50c1aa3087350f82b6f",
            ),
        ] {
            let mut b = Builder::new();
            let record = CCreditsRecord::new_private(
                &mut b,
                &owner,
                0x0102_0304_0506_0789,
                &nonce,
                version,
            ).expect("record");
            let tvk = b.new_private(Fr::from_u64(42));
            let register = b.constant(Fr::from_u64(3));
            let randomizer = hash_to_scalar_psd2(&mut b, &[tvk.clone(), register]).expect("hash to scalar");
            let (ciphertext, view_key) = record.encrypt_symmetric(&mut b, &randomizer).expect("encrypt record");
            assert_eq!(field_hex(&view_key), "105d5d7dc6d9af7bcd0c6e3387752685634b9a26d22ea4e652b63942b0b92b93");
            assert_eq!(field_hex(ciphertext.owner_field()), "0c5de5e5a238b2a33fc273684e959c3df6d0c0ecb45a12bf0b90e3e1cd36512b");
            assert_eq!(field_hex(ciphertext.microcredits_field()), "0c660ff9990d1c5547ede9fff60ab81f17a75bf57b27baeeec612798657e9a03");
            let bits = ciphertext.to_bits_le(&mut b).expect("ciphertext bits");
            assert_eq!(bits.len(), 898);
            let packed: Vec<_> = bits.chunks(8).map(|chunk| read(chunk) as u8).collect();
            assert_eq!(hex(&packed), ciphertext_bits);

            let signer = CAddress::new_private(&mut b, &owner.double()).expect("signer");
            let output = record.to_output_id(&mut b, &tvk, 3, &signer).expect("expected output ID");
            assert_eq!(field_hex(&output.commitment), commitment);
            assert_eq!(field_hex(&output.checksum), checksum);
            assert_eq!(field_hex(&output.sender_ciphertext), "0e84e06e3504db4755d8304fc63be14e3fd05450a9e7d396bd351ac4102296b5");
            assert_eq!(b.num_public_excl_one(), 0);
            output.allocate_public(&mut b).expect("public output ID");
            let built = b.finish();
            assert_eq!(built.r1cs.num_public, 3);
            for (actual, expected) in built.assignment[1..4].iter().zip([
                output.commitment.value(), output.checksum.value(), output.sender_ciphertext.value()
            ]) {
                assert_eq!(actual.ct_eq(&expected), 1);
            }
            assert!(built.r1cs.is_satisfied(&built.assignment));
        }
    }

    #[test]
    fn rejects_invalid_owner_or_nonce_before_injection() {
        let mut b = Builder::new();
        let valid = EdwardsBls12Point::generator();
        let invalid = EdwardsBls12Point::from_affine_coords(Fr::zero(), Fr::zero());
        for (owner, nonce) in [(&invalid, &valid), (&valid, &invalid)] {
            assert!(matches!(
                CCreditsRecord::new_private(&mut b, owner, 0, nonce, CreditsRecordVersion::V1),
                Err(ExecError::ConstraintUnsatisfied)
            ));
        }
        assert_eq!(b.num_private(), 0);
        assert_eq!(b.num_constraints(), 0);
    }

    #[test]
    fn checked_encryption_constrains_the_nonce() {
        use bu_curves::curve::edwards_bls12::EdwardsBls12Scalar;

        let mut b = Builder::new();
        let record = CCreditsRecord::new_private(
            &mut b,
            &EdwardsBls12Point::generator(),
            0,
            &EdwardsBls12Point::identity(),
            CreditsRecordVersion::V1,
        )
        .expect("record");
        let randomizer = CScalar::new_constant(&b, &EdwardsBls12Scalar::from_u64(1));
        record
            .encrypt_symmetric(&mut b, &randomizer)
            .expect("generate assignment");
        let built = b.finish();
        assert!(!built.r1cs.is_satisfied(&built.assignment));
    }

    #[test]
    fn constructed_record_version_is_constant() {
        let mut b = Builder::new();
        let record = CCreditsRecord::from_parts(
            CAddress::zero(&b),
            CU64::new_constant(&b, 0),
            CGroup::zero(&b),
            CreditsRecordVersion::V1,
        );
        let bits = record.to_bits_le(&mut b).expect("encode credits record");
        assert!(bits[285].value());
        assert!(bits[285].is_constant());
        assert_eq!(read(&bits[727..]), 1);
        assert!(b.finish().r1cs.constraints.is_empty());
    }
}
