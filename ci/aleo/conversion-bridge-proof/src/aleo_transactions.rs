//! V1 inputs for canonical Mainnet credits transactions with a public fee.
//!
//! All operations read `1u8 || account_seed || recipient || amount || priority_fee
//! || main_nonce || fee_nonce || trusted_global_root`. Fields and compressed
//! x-coordinates use 32-byte LE. Amount and priority fee use u64 LE.
//! Private-to-public and transfer_private continue with `record_version_u8 ||
//! owner || record_nonce || record_balance_u64_le || state_path`. Use
//! `StatePathValue::to_bytes_le`.
//! The verifier pack concatenates the exact versioned Mainnet transfer artifact,
//! the V1 inclusion artifact for record spends, and the public fee artifact.
//! The separate, required entropy carries 32 cryptographically random bytes.

use alloc::vec::Vec;
use bu_core::ct::ct_is_zero_slice;
use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};
use bu_exec::builder::ExecError;
use bu_exec::credits_record::{CreditsPlaintextRecord, CreditsRecordVersion};
use bu_exec::package::{
    prepare_private_to_public, prepare_public_to_private, prepare_transfer_private,
    prove_private_to_public, prove_public_to_private, prove_transfer_private,
    MainnetPrivateToPublicProofKeys, MainnetPublicToPrivateProofKeys,
    MainnetTransferPrivateProofKeys, PrivateToPublicPackageInputs, PublicToPrivatePackageInputs,
    TransferPrivatePackageInputs,
};
use bu_exec::state_path::{StatePathValue, STATE_PATH_WIRE_BYTES};
use bu_varuna::aleo::api::{AleoParams, AleoVersion};
use bu_varuna::keys::aleo::AleoPrivateKey;

const PACKET_VERSION: u8 = 1;
const FIELD_BYTES: usize = 32;
const ENTROPY_BYTES: usize = 32;
const U64_BYTES: usize = 8;
const VERIFIER_BYTES: usize = 673;
const COMMON_INPUT_BYTES: usize = 1 + 5 * FIELD_BYTES + 2 * U64_BYTES;
const RECORD_INPUT_BYTES: usize = 1 + 2 * FIELD_BYTES + U64_BYTES + STATE_PATH_WIRE_BYTES;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    PrivateToPublic,
    PublicToPrivate,
    TransferPrivate,
}

impl Operation {
    pub(super) fn check_lengths(
        self,
        inputs: usize,
        verifiers: usize,
        entropy: usize,
    ) -> Result<(), TransactionError> {
        let (input_size, verifier_count) = match self {
            Self::PrivateToPublic | Self::TransferPrivate => {
                (COMMON_INPUT_BYTES + RECORD_INPUT_BYTES, 3)
            }
            Self::PublicToPrivate => (COMMON_INPUT_BYTES, 2),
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

struct CommonInputs {
    private_key: AleoPrivateKey,
    recipient: EdwardsBls12Point,
    amount: u64,
    priority_fee: u64,
    main_nonce: Fr,
    fee_nonce: Fr,
    expected_global_state_root: Fr,
}

impl CommonInputs {
    fn decode(packet: &mut Packet<'_>) -> Result<Self, TransactionError> {
        if packet.read::<1>()?[0] != PACKET_VERSION {
            return Err(TransactionError::Kind);
        }
        let seed = packet.read()?;
        let recipient = packet.point()?;
        let amount = packet.integer()?;
        let priority_fee = packet.integer()?;
        let main_nonce = packet.field()?;
        let fee_nonce = packet.field()?;
        let expected_global_state_root = packet.field()?;
        if main_nonce.is_zero()
            || fee_nonce.is_zero()
            || main_nonce.ct_eq(&fee_nonce) == 1
            || expected_global_state_root.is_zero()
        {
            return Err(TransactionError::Parse);
        }
        let private_key =
            AleoPrivateKey::from_seed_le(seed).map_err(|_| TransactionError::Parse)?;
        Ok(Self {
            private_key,
            recipient,
            amount,
            priority_fee,
            main_nonce,
            fee_nonce,
            expected_global_state_root,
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
    let CommonInputs {
        private_key,
        recipient,
        amount,
        priority_fee,
        main_nonce,
        fee_nonce,
        expected_global_state_root,
    } = CommonInputs::decode(&mut packet)?;
    let (transfer, remaining_verifiers) = verifiers.split_at(VERIFIER_BYTES);
    match operation {
        Operation::PrivateToPublic => {
            let (inclusion, fee) = remaining_verifiers.split_at(VERIFIER_BYTES);
            let keys =
                MainnetPrivateToPublicProofKeys::from_verifier_bytes(transfer, inclusion, fee)
                    .map_err(|_| TransactionError::Parse)?;
            let (record, state_path) = packet.record_spend()?;
            let package = prepare_private_to_public(&PrivateToPublicPackageInputs {
                private_key: &private_key,
                record: &record,
                recipient,
                amount,
                priority_fee,
                main_nonce,
                fee_nonce,
                state_path: &state_path,
                expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_private_to_public(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::PublicToPrivate => {
            let keys =
                MainnetPublicToPrivateProofKeys::from_verifier_bytes(transfer, remaining_verifiers)
                    .map_err(|_| TransactionError::Parse)?;
            let package = prepare_public_to_private(&PublicToPrivatePackageInputs {
                private_key: &private_key,
                recipient,
                amount,
                priority_fee,
                main_nonce,
                fee_nonce,
                expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_public_to_private(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::TransferPrivate => {
            let (inclusion, fee) = remaining_verifiers.split_at(VERIFIER_BYTES);
            let keys =
                MainnetTransferPrivateProofKeys::from_verifier_bytes(transfer, inclusion, fee)
                    .map_err(|_| TransactionError::Parse)?;
            let (record, state_path) = packet.record_spend()?;
            let package = prepare_transfer_private(&TransferPrivatePackageInputs {
                private_key: &private_key,
                record: &record,
                recipient,
                amount,
                priority_fee,
                main_nonce,
                fee_nonce,
                state_path: &state_path,
                expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_transfer_private(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
    }
}

#[cfg(test)]
mod tests;
