//! Value-level encoding of static credits ledger transitions.

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;
use bu_curves::curve::traits::CurvePoint;

use crate::builder::ExecError;
use crate::credits_record::{
    validate_point, CreditsRecordCiphertext, CreditsRecordOutputId, CreditsRecordVersion,
};
use crate::finalize::FValue;
use crate::ids::{
    check_transition_counts, typed_transition_id, INPUT_PRIVATE_VARIANT, INPUT_PUBLIC_VARIANT,
    MAX_TRANSITION_INPUTS, OUTPUT_FUTURE_VARIANT, RECORD_VARIANT,
};
use crate::poseidon::network_hash_value;

const TRANSITION_WIRE_VERSION: u8 = 1;
const SENDER_WIRE_VERSION: u8 = 0;
const MAX_FUTURE_DEPTH: usize = 32;
const MAX_IDENTIFIER_BYTES: usize = 252 / 8;
const MAX_CIPHERTEXT_FIELDS: usize = (128 * 1024 * 8) / 252;

/// Static ledger inputs used by credits transitions.
pub enum TransitionInput<'a> {
    /// Public input ID and optional literal plaintext.
    Public {
        id: Fr,
        plaintext: Option<&'a FValue>,
    },
    /// Ciphertext hash and optional encrypted fields.
    Private {
        ciphertext_hash: Fr,
        ciphertext: Option<&'a [Fr]>,
    },
    /// The public fields of a record spend.
    Record { serial_number: Fr, tag: Fr },
}

impl TransitionInput<'_> {
    pub(crate) fn leaf(&self) -> (u8, &Fr) {
        match self {
            Self::Public { id, .. } => (INPUT_PUBLIC_VARIANT, id),
            Self::Private {
                ciphertext_hash, ..
            } => (INPUT_PRIVATE_VARIANT, ciphertext_hash),
            Self::Record { serial_number, .. } => (RECORD_VARIANT, serial_number),
        }
    }

    fn write(&self, wire: &mut Wire<'_>) -> Result<(), ExecError> {
        let (variant, id) = self.leaf();
        wire.byte(variant)?;
        wire.field(id)?;
        match self {
            Self::Public { plaintext, .. } => wire.optional(*plaintext, Wire::plaintext),
            Self::Private { ciphertext, .. } => wire.optional(*ciphertext, Wire::ciphertext),
            Self::Record { tag, .. } => wire.field(tag),
        }
    }
}

/// Static ledger outputs used by credits transitions.
pub enum TransitionOutput<'a> {
    /// Record commitment, ledger checksum, and optional public ciphertext.
    /// A present V1 ciphertext requires a nonzero sender ciphertext.
    Record {
        id: CreditsRecordOutputId,
        ciphertext: Option<&'a CreditsRecordCiphertext>,
    },
    /// Future output ID and optional future arguments.
    Future {
        id: Fr,
        future: Option<&'a TransitionFuture<'a>>,
    },
}

impl TransitionOutput<'_> {
    pub(crate) fn leaf(&self) -> (u8, &Fr) {
        match self {
            Self::Record { id, .. } => (RECORD_VARIANT, &id.commitment),
            Self::Future { id, .. } => (OUTPUT_FUTURE_VARIANT, id),
        }
    }

    fn write(&self, wire: &mut Wire<'_>) -> Result<(), ExecError> {
        let (variant, id) = self.leaf();
        wire.byte(variant)?;
        wire.field(id)?;
        match self {
            Self::Record { id, ciphertext } => {
                let sender = match (
                    ciphertext.map(CreditsRecordCiphertext::version),
                    id.sender_ciphertext.as_ref(),
                ) {
                    (Some(CreditsRecordVersion::V1), Some(sender)) if !sender.is_zero() => {
                        Some(sender)
                    }
                    (Some(CreditsRecordVersion::V0) | None, None) => None,
                    _ => return Err(ExecError::ConstraintUnsatisfied),
                };
                wire.field(&id.checksum)?;
                wire.optional(*ciphertext, Wire::record_ciphertext)?;
                if let Some(sender) = sender {
                    wire.byte(SENDER_WIRE_VERSION)?;
                    wire.field(sender)?;
                }
                Ok(())
            }
            Self::Future { future, .. } => {
                wire.optional(*future, |wire, future| wire.future(future, 0))
            }
        }
    }
}

/// One future argument stored in the transition output.
pub enum TransitionArgument<'a> {
    Plaintext(&'a FValue),
    Future(&'a TransitionFuture<'a>),
}

/// A static future carrying literal plaintext or nested future arguments.
pub struct TransitionFuture<'a> {
    pub program_id: &'a str,
    pub function_name: &'a str,
    pub arguments: &'a [TransitionArgument<'a>],
}

/// The public ledger fields of a static credits transition. The wire format
/// derives the transition ID from the ordered leaves and transition commitment.
pub struct LedgerTransition<'a> {
    pub program_id: &'a str,
    pub function_name: &'a str,
    pub inputs: &'a [TransitionInput<'a>],
    pub outputs: &'a [TransitionOutput<'a>],
    pub tpk: EdwardsBls12Point,
    pub tcm: Fr,
    pub scm: Fr,
}

impl LedgerTransition<'_> {
    /// Derive the transition ID from the input and output identifiers.
    pub fn id(&self) -> Result<Fr, ExecError> {
        typed_transition_id(self.inputs, self.outputs, &self.tcm)
    }

    /// Check transmitted private fields against their Poseidon8 hashes and
    /// present record ciphertexts against their ledger checksums. The sender
    /// field, public and future IDs, and record commitment require their
    /// respective proof bindings.
    pub fn validate_ciphertext_digests(&self) -> Result<(), ExecError> {
        check_transition_counts(self.inputs.len(), self.outputs.len())?;
        for input in self.inputs {
            if let TransitionInput::Private {
                ciphertext_hash,
                ciphertext: Some(fields),
            } = input
            {
                ciphertext_count(fields.len())?;
                if network_hash_value::<8>(fields)?.ct_eq(ciphertext_hash) != 1 {
                    return Err(ExecError::ConstraintUnsatisfied);
                }
            }
        }
        for output in self.outputs {
            if let TransitionOutput::Record {
                id,
                ciphertext: Some(record),
            } = output
            {
                if record.ledger_checksum()?.ct_eq(&id.checksum) != 1 {
                    return Err(ExecError::ConstraintUnsatisfied);
                }
            }
        }
        Ok(())
    }

    /// Measure the exact wire length, checking every encoded length and tag.
    pub fn size_bytes(&self) -> Result<usize, ExecError> {
        let mut wire = Wire {
            buffer: None,
            size: 0,
        };
        self.write(&mut wire, None)?;
        Ok(wire.size)
    }

    /// Serialize the checked wire structure in the canonical snarkVM 4.12.0
    /// layout. Use [`Self::validate_ciphertext_digests`] to check the supplied
    /// hashes and checksums against transmitted ciphertexts.
    pub fn to_bytes_le(&self) -> Result<Vec<u8>, ExecError> {
        let size = self.size_bytes()?;
        let id = self.id()?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| ExecError::Overflow)?;
        let mut wire = Wire {
            buffer: Some(&mut bytes),
            size: 0,
        };
        self.write(&mut wire, Some(&id))?;
        debug_assert_eq!(bytes.len(), size);
        Ok(bytes)
    }

    fn write(&self, wire: &mut Wire<'_>, id: Option<&Fr>) -> Result<(), ExecError> {
        check_transition_counts(self.inputs.len(), self.outputs.len())?;
        wire.byte(TRANSITION_WIRE_VERSION)?;
        wire.field(id.unwrap_or(&Fr::zero()))?;
        wire.program_id(self.program_id)?;
        wire.identifier(self.function_name)?;
        wire.count(self.inputs.len())?;
        for input in self.inputs {
            input.write(wire)?;
        }
        wire.count(self.outputs.len())?;
        for output in self.outputs {
            output.write(wire)?;
        }
        wire.group(&self.tpk)?;
        wire.field(&self.tcm)?;
        wire.field(&self.scm)
    }
}

fn ciphertext_count(count: usize) -> Result<u16, ExecError> {
    if count > MAX_CIPHERTEXT_FIELDS {
        return Err(ExecError::InvalidLength);
    }
    u16::try_from(count).map_err(|_| ExecError::InvalidLength)
}

/// One traversal serves both serialization and size calculation.
struct Wire<'a> {
    buffer: Option<&'a mut Vec<u8>>,
    size: usize,
}

impl Wire<'_> {
    fn advance(&mut self, size: usize) -> Result<(), ExecError> {
        self.size = self.size.checked_add(size).ok_or(ExecError::Overflow)?;
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), ExecError> {
        self.advance(bytes.len())?;
        if let Some(buffer) = &mut self.buffer {
            buffer.extend_from_slice(bytes);
        }
        Ok(())
    }

    fn byte(&mut self, value: u8) -> Result<(), ExecError> {
        self.write(&[value])
    }

    fn count(&mut self, count: usize) -> Result<(), ExecError> {
        self.byte(u8::try_from(count).map_err(|_| ExecError::InvalidLength)?)
    }

    fn field(&mut self, field: &Fr) -> Result<(), ExecError> {
        let mut bytes = [0; 32];
        if self.buffer.is_some() {
            field.to_bytes_le(&mut bytes);
        }
        self.write(&bytes)
    }

    fn group(&mut self, point: &EdwardsBls12Point) -> Result<(), ExecError> {
        let mut bytes = [0; 32];
        if self.buffer.is_some() {
            point
                .to_bytes_compressed(&mut bytes)
                .map_err(|_| ExecError::ConstraintUnsatisfied)?;
        } else {
            validate_point(point)?;
        }
        self.write(&bytes)
    }

    fn optional<T>(
        &mut self,
        value: Option<T>,
        write: impl FnOnce(&mut Self, T) -> Result<(), ExecError>,
    ) -> Result<(), ExecError> {
        self.byte(u8::from(value.is_some()))?;
        if let Some(value) = value {
            write(self, value)?;
        }
        Ok(())
    }

    fn program_id(&mut self, program_id: &str) -> Result<(), ExecError> {
        let (name, network) = program_id.split_once('.').ok_or(ExecError::Parse)?;
        if network != "aleo"
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(ExecError::Parse);
        }
        self.identifier(name)?;
        self.identifier(network)
    }

    fn identifier(&mut self, name: &str) -> Result<(), ExecError> {
        const LITERAL_TYPES: &[&str] = &[
            "address",
            "boolean",
            "field",
            "group",
            "i8",
            "i16",
            "i32",
            "i64",
            "i128",
            "u8",
            "u16",
            "u32",
            "u64",
            "u128",
            "scalar",
            "signature",
            "string",
            "identifier",
        ];
        if name.len() > MAX_IDENTIFIER_BYTES {
            return Err(ExecError::InvalidLength);
        }
        if !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || LITERAL_TYPES.contains(&name)
        {
            return Err(ExecError::Parse);
        }
        self.count(name.len())?;
        self.write(name.as_bytes())
    }

    fn plaintext(&mut self, value: &FValue) -> Result<(), ExecError> {
        self.byte(0)?; // Literal plaintext.
        let variant: u16 = match value {
            FValue::Address(_) => 0,
            FValue::Bool(_) => 1,
            FValue::Field(_) => 2,
            FValue::U32(_) => 11,
            FValue::U64(_) => 12,
        };
        self.write(&variant.to_le_bytes())?;
        match value {
            FValue::Address(point) => self.group(point),
            FValue::Bool(value) => self.byte(u8::from(*value)),
            FValue::Field(value) => self.field(value),
            FValue::U32(value) => self.write(&value.to_le_bytes()),
            FValue::U64(value) => self.write(&value.to_le_bytes()),
        }
    }

    fn ciphertext(&mut self, fields: &[Fr]) -> Result<(), ExecError> {
        let count = ciphertext_count(fields.len())?;
        self.write(&count.to_le_bytes())?;
        for field in fields {
            self.field(field)?;
        }
        Ok(())
    }

    fn record_ciphertext(&mut self, ciphertext: &CreditsRecordCiphertext) -> Result<(), ExecError> {
        if self.buffer.is_some() {
            self.write(&ciphertext.to_bytes_le()?)
        } else {
            self.advance(ciphertext.size_bytes())
        }
    }

    fn future(&mut self, future: &TransitionFuture<'_>, depth: usize) -> Result<(), ExecError> {
        if depth > MAX_FUTURE_DEPTH || future.arguments.len() > MAX_TRANSITION_INPUTS {
            return Err(ExecError::InvalidLength);
        }
        self.program_id(future.program_id)?;
        self.identifier(future.function_name)?;
        self.count(future.arguments.len())?;
        for argument in future.arguments {
            let length_offset = self.size;
            self.write(&[0; 2])?;
            let start = self.size;
            match argument {
                TransitionArgument::Plaintext(value) => {
                    self.byte(0)?;
                    self.plaintext(value)?;
                }
                TransitionArgument::Future(value) => {
                    self.byte(1)?;
                    self.future(value, depth + 1)?;
                }
            }
            let length = u16::try_from(self.size - start).map_err(|_| ExecError::InvalidLength)?;
            if let Some(buffer) = &mut self.buffer {
                buffer[length_offset..start].copy_from_slice(&length.to_le_bytes());
            }
        }
        Ok(())
    }
}
