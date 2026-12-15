//! Shared transaction projection for the sole Mainnet credits upgrade.

use alloc::vec::Vec;
use bu_core::ct::ct_is_zero_slice;
use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};
use bu_exec::builder::ExecError;
use bu_exec::credits_record::{CreditsPlaintextRecord, CreditsRecordVersion};
use bu_exec::package::{prepare_upgrade, prove_upgrade, MainnetUpgradeProofKeys, UpgradePackageInputs};
use bu_exec::state_path::{StatePathValue, STATE_PATH_WIRE_BYTES};
use bu_varuna::aleo::api::{AleoParams, AleoVersion};
use bu_varuna::keys::aleo::AleoPrivateKey;

const PACKET_VERSION: u8 = 1;
const FIELD_BYTES: usize = 32;
const ENTROPY_BYTES: usize = 32;
const U64_BYTES: usize = 8;
const VERIFIER_BYTES: usize = 673;
const UPGRADE_PREFIX_BYTES: usize = 1 + 3 * FIELD_BYTES;
const RECORD_INPUT_BYTES: usize = 1 + 2 * FIELD_BYTES + U64_BYTES + STATE_PATH_WIRE_BYTES;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Upgrade,
}

impl Operation {
    pub(super) fn check_lengths(
        self,
        inputs: usize,
        verifiers: usize,
        entropy: usize,
    ) -> Result<(), TransactionError> {
        let (input_size, verifier_count) = match self {
            Self::Upgrade => (UPGRADE_PREFIX_BYTES + RECORD_INPUT_BYTES, 2),
        };
        if inputs != input_size
            || verifiers != verifier_count * VERIFIER_BYTES
            || entropy != ENTROPY_BYTES
        {
            return Err(TransactionError::Length);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TransactionError {
    Length,
    Kind,
    Parse,
    InvalidPoint,
    Prove,
    Internal,
}

struct Packet<'a>(&'a [u8]);

impl<'a> Packet<'a> {
    fn read<const N: usize>(&mut self) -> Result<&'a [u8; N], TransactionError> {
        let (bytes, tail) = self.0.split_at_checked(N).ok_or(TransactionError::Length)?;
        self.0 = tail;
        bytes.try_into().map_err(|_| TransactionError::Length)
    }

    fn field(&mut self) -> Result<Fr, TransactionError> {
        Fr::from_bytes_le(self.read()?).map_err(|_| TransactionError::Parse)
    }

    fn check_version(&mut self) -> Result<(), TransactionError> {
        if self.read::<1>()?[0] != PACKET_VERSION {
            return Err(TransactionError::Kind);
        }
        Ok(())
    }

    fn point(&mut self) -> Result<EdwardsBls12Point, TransactionError> {
        EdwardsBls12Point::from_bytes(self.read::<FIELD_BYTES>()?)
            .map_err(|_| TransactionError::InvalidPoint)
    }

    fn integer(&mut self) -> Result<u64, TransactionError> {
        Ok(u64::from_le_bytes(*self.read()?))
    }

    fn record(&mut self) -> Result<CreditsPlaintextRecord, TransactionError> {
        let version = match self.read::<1>()?[0] {
            0 => CreditsRecordVersion::V0,
            1 => CreditsRecordVersion::V1,
            _ => return Err(TransactionError::Parse),
        };
        Ok(CreditsPlaintextRecord {
            version,
            owner: self.point()?,
            nonce: self.point()?,
            microcredits: self.integer()?,
        })
    }

    fn record_spend(
        &mut self,
    ) -> Result<(CreditsPlaintextRecord, StatePathValue), TransactionError> {
        let record = self.record()?;
        let path = StatePathValue::from_bytes_le(self.read::<STATE_PATH_WIRE_BYTES>()?)
            .map_err(|_| TransactionError::Parse)?;
        Ok((record, path))
    }
}

struct UpgradeInputs {
    private_key: AleoPrivateKey,
    request_nonce: Fr,
    expected_global_state_root: Fr,
    record: CreditsPlaintextRecord,
    state_path: StatePathValue,
}

impl UpgradeInputs {
    fn decode(packet: &mut Packet<'_>) -> Result<Self, TransactionError> {
        packet.check_version()?;
        let seed = packet.read()?;
        let request_nonce = packet.field()?;
        let expected_global_state_root = packet.field()?;
        if request_nonce.is_zero() || expected_global_state_root.is_zero() {
            return Err(TransactionError::Parse);
        }
        let private_key =
            AleoPrivateKey::from_seed_le(seed).map_err(|_| TransactionError::Parse)?;
        let (record, state_path) = packet.record_spend()?;
        Ok(Self {
            private_key,
            request_nonce,
            expected_global_state_root,
            record,
            state_path,
        })
    }
}

fn input_error(error: ExecError) -> TransactionError {
    match error {
        ExecError::InvalidScope | ExecError::Unsupported => TransactionError::Internal,
        _ => TransactionError::Parse,
    }
}

/// Use parameters already authenticated against the intended Mainnet SRS.
/// The SRS loader validates the carrier encoding and does not establish provenance.
pub(super) fn prove_transaction(
    operation: Operation,
    params: &AleoParams,
    inputs: &[u8],
    verifiers: &[u8],
    entropy: &[u8],
) -> Result<Vec<u8>, TransactionError> {
    operation.check_lengths(inputs.len(), verifiers.len(), entropy.len())?;
    if params.version != AleoVersion::V3 {
        return Err(TransactionError::Kind);
    }
    let entropy: &[u8; ENTROPY_BYTES] = entropy.try_into().map_err(|_| TransactionError::Length)?;
    if ct_is_zero_slice(entropy) == 1 {
        return Err(TransactionError::Parse);
    }

    let mut packet = Packet(inputs);
    let (main, remaining_verifiers) = verifiers.split_at(VERIFIER_BYTES);
    match operation {
        Operation::Upgrade => {
            let input = UpgradeInputs::decode(&mut packet)?;
            let keys = MainnetUpgradeProofKeys::from_verifier_bytes(main, remaining_verifiers)
                .map_err(|_| TransactionError::Parse)?;
            let package = prepare_upgrade(&UpgradePackageInputs {
                private_key: &input.private_key,
                record: &input.record,
                request_nonce: input.request_nonce,
                state_path: &input.state_path,
                expected_global_state_root: input.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_upgrade(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
    }
}
