//! V1 inputs for canonical Mainnet credits transactions.
//!
//! Transfers read `1u8 || account_seed || recipient || amount || priority_fee ||
//! main_nonce || fee_nonce || trusted_global_root`, followed by one record and
//! path for a record spend. For public-to-private with a private fee, that
//! record and path fund the fee. Join reads `1u8 || account_seed || priority_fee ||
//! main_nonce || fee_nonce || trusted_global_root`, followed by the two records
//! and their respective paths in request order.
//! A sole split reads `1u8 || account_seed || amount || request_nonce ||
//! trusted_global_root`, followed by one record and path.
//!
//! Fields and compressed x-coordinates use 32-byte LE. Amounts and priority fees
//! use u64 LE. Each record spend is `record_version_u8 || owner || record_nonce ||
//! record_balance_u64_le || state_path` with `StatePathValue::to_bytes_le`.
//! The verifier pack concatenates the exact versioned Mainnet operation artifact,
//! the V1 inclusion artifact for record spends, and the public fee artifact
//! for operations that pay a separate public fee. Public-to-private with a
//! private fee uses transfer, private fee, V1 inclusion order.
//! The separate, required entropy carries 32 cryptographically random bytes.

use alloc::vec::Vec;
use bu_core::ct::ct_is_zero_slice;
use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};
use bu_exec::builder::ExecError;
use bu_exec::credits_record::{CreditsPlaintextRecord, CreditsRecordVersion};
use bu_exec::package::{
    prepare_join, prepare_private_to_public, prepare_public_to_private,
    prepare_public_to_private_with_private_fee, prepare_split, prepare_transfer_private,
    prepare_transfer_public, prove_join, prove_private_to_public, prove_public_to_private,
    prove_public_to_private_with_private_fee, prove_split, prove_transfer_private,
    prove_transfer_public, JoinPackageInputs, MainnetJoinProofKeys,
    MainnetPrivateToPublicProofKeys, MainnetPublicToPrivateProofKeys,
    MainnetPublicToPrivateWithPrivateFeeProofKeys, MainnetSplitProofKeys,
    MainnetTransferPrivateProofKeys, MainnetTransferPublicProofKeys, PrivateToPublicPackageInputs,
    PublicToPrivatePackageInputs, PublicToPrivateWithPrivateFeeInputs, SplitPackageInputs,
    TransferPrivatePackageInputs, TransferPublicPackageInputs,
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
const JOIN_PREFIX_BYTES: usize = 1 + 4 * FIELD_BYTES + U64_BYTES;
const SPLIT_PREFIX_BYTES: usize = 1 + 3 * FIELD_BYTES + U64_BYTES;
const RECORD_INPUT_BYTES: usize = 1 + 2 * FIELD_BYTES + U64_BYTES + STATE_PATH_WIRE_BYTES;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    PrivateToPublic,
    PublicToPrivate,
    TransferPrivate,
    Join,
    Split,
    PublicToPrivateWithPrivateFee,
    TransferPublic,
}

impl Operation {
    pub(super) fn check_lengths(
        self,
        inputs: usize,
        verifiers: usize,
        entropy: usize,
    ) -> Result<(), TransactionError> {
        let (input_size, verifier_count) = match self {
            Self::PrivateToPublic | Self::TransferPrivate | Self::PublicToPrivateWithPrivateFee => {
                (COMMON_INPUT_BYTES + RECORD_INPUT_BYTES, 3)
            }
            Self::PublicToPrivate | Self::TransferPublic => (COMMON_INPUT_BYTES, 2),
            Self::Join => (JOIN_PREFIX_BYTES + 2 * RECORD_INPUT_BYTES, 3),
            Self::Split => (SPLIT_PREFIX_BYTES + RECORD_INPUT_BYTES, 2),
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
        packet.check_version()?;
        let seed = packet.read()?;
        let recipient = packet.point()?;
        let amount = packet.integer()?;
        let priority_fee = packet.integer()?;
        let main_nonce = packet.field()?;
        let fee_nonce = packet.field()?;
        let expected_global_state_root = packet.field()?;
        validate_request_fields(&main_nonce, &fee_nonce, &expected_global_state_root)?;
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

struct JoinInputs {
    private_key: AleoPrivateKey,
    priority_fee: u64,
    main_nonce: Fr,
    fee_nonce: Fr,
    expected_global_state_root: Fr,
    records: [(CreditsPlaintextRecord, StatePathValue); 2],
}

impl JoinInputs {
    fn decode(packet: &mut Packet<'_>) -> Result<Self, TransactionError> {
        packet.check_version()?;
        let seed = packet.read()?;
        let priority_fee = packet.integer()?;
        let main_nonce = packet.field()?;
        let fee_nonce = packet.field()?;
        let expected_global_state_root = packet.field()?;
        validate_request_fields(&main_nonce, &fee_nonce, &expected_global_state_root)?;
        let private_key =
            AleoPrivateKey::from_seed_le(seed).map_err(|_| TransactionError::Parse)?;
        let records = [packet.record_spend()?, packet.record_spend()?];
        Ok(Self {
            private_key,
            priority_fee,
            main_nonce,
            fee_nonce,
            expected_global_state_root,
            records,
        })
    }
}

struct SplitInputs {
    private_key: AleoPrivateKey,
    amount: u64,
    request_nonce: Fr,
    expected_global_state_root: Fr,
    record: CreditsPlaintextRecord,
    state_path: StatePathValue,
}

impl SplitInputs {
    fn decode(packet: &mut Packet<'_>) -> Result<Self, TransactionError> {
        packet.check_version()?;
        let seed = packet.read()?;
        let amount = packet.integer()?;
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
            amount,
            request_nonce,
            expected_global_state_root,
            record,
            state_path,
        })
    }
}

fn validate_request_fields(
    main_nonce: &Fr,
    fee_nonce: &Fr,
    root: &Fr,
) -> Result<(), TransactionError> {
    if main_nonce.is_zero()
        || fee_nonce.is_zero()
        || main_nonce.ct_eq(fee_nonce) == 1
        || root.is_zero()
    {
        return Err(TransactionError::Parse);
    }
    Ok(())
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
        Operation::PrivateToPublic => {
            let common = CommonInputs::decode(&mut packet)?;
            let (inclusion, fee) = remaining_verifiers.split_at(VERIFIER_BYTES);
            let keys = MainnetPrivateToPublicProofKeys::from_verifier_bytes(main, inclusion, fee)
                .map_err(|_| TransactionError::Parse)?;
            let (record, state_path) = packet.record_spend()?;
            let package = prepare_private_to_public(&PrivateToPublicPackageInputs {
                private_key: &common.private_key,
                record: &record,
                recipient: common.recipient,
                amount: common.amount,
                priority_fee: common.priority_fee,
                main_nonce: common.main_nonce,
                fee_nonce: common.fee_nonce,
                state_path: &state_path,
                expected_global_state_root: common.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_private_to_public(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::PublicToPrivate => {
            let common = CommonInputs::decode(&mut packet)?;
            let keys =
                MainnetPublicToPrivateProofKeys::from_verifier_bytes(main, remaining_verifiers)
                    .map_err(|_| TransactionError::Parse)?;
            let package = prepare_public_to_private(&PublicToPrivatePackageInputs {
                private_key: &common.private_key,
                recipient: common.recipient,
                amount: common.amount,
                priority_fee: common.priority_fee,
                main_nonce: common.main_nonce,
                fee_nonce: common.fee_nonce,
                expected_global_state_root: common.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_public_to_private(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::TransferPrivate => {
            let common = CommonInputs::decode(&mut packet)?;
            let (inclusion, fee) = remaining_verifiers.split_at(VERIFIER_BYTES);
            let keys = MainnetTransferPrivateProofKeys::from_verifier_bytes(main, inclusion, fee)
                .map_err(|_| TransactionError::Parse)?;
            let (record, state_path) = packet.record_spend()?;
            let package = prepare_transfer_private(&TransferPrivatePackageInputs {
                private_key: &common.private_key,
                record: &record,
                recipient: common.recipient,
                amount: common.amount,
                priority_fee: common.priority_fee,
                main_nonce: common.main_nonce,
                fee_nonce: common.fee_nonce,
                state_path: &state_path,
                expected_global_state_root: common.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_transfer_private(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::Join => {
            let input = JoinInputs::decode(&mut packet)?;
            let (inclusion, fee) = remaining_verifiers.split_at(VERIFIER_BYTES);
            let keys = MainnetJoinProofKeys::from_verifier_bytes(main, inclusion, fee)
                .map_err(|_| TransactionError::Parse)?;
            let package = prepare_join(&JoinPackageInputs {
                private_key: &input.private_key,
                records: input
                    .records
                    .each_ref()
                    .map(|(record, path)| (record, path)),
                priority_fee: input.priority_fee,
                main_nonce: input.main_nonce,
                fee_nonce: input.fee_nonce,
                expected_global_state_root: input.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_join(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::Split => {
            let input = SplitInputs::decode(&mut packet)?;
            let keys = MainnetSplitProofKeys::from_verifier_bytes(main, remaining_verifiers)
                .map_err(|_| TransactionError::Parse)?;
            let package = prepare_split(&SplitPackageInputs {
                private_key: &input.private_key,
                record: &input.record,
                amount: input.amount,
                request_nonce: input.request_nonce,
                state_path: &input.state_path,
                expected_global_state_root: input.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_split(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::PublicToPrivateWithPrivateFee => {
            let common = CommonInputs::decode(&mut packet)?;
            let (fee_record, fee_state_path) = packet.record_spend()?;
            let (private_fee, inclusion) = remaining_verifiers.split_at(VERIFIER_BYTES);
            let keys = MainnetPublicToPrivateWithPrivateFeeProofKeys::from_verifier_bytes(
                main,
                private_fee,
                inclusion,
            )
            .map_err(|_| TransactionError::Parse)?;
            let package =
                prepare_public_to_private_with_private_fee(&PublicToPrivateWithPrivateFeeInputs {
                    transfer: PublicToPrivatePackageInputs {
                        private_key: &common.private_key,
                        recipient: common.recipient,
                        amount: common.amount,
                        priority_fee: common.priority_fee,
                        main_nonce: common.main_nonce,
                        fee_nonce: common.fee_nonce,
                        expected_global_state_root: common.expected_global_state_root,
                    },
                    fee_record: &fee_record,
                    fee_state_path: &fee_state_path,
                })
                .map_err(input_error)?;
            prove_public_to_private_with_private_fee(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
        Operation::TransferPublic => {
            let common = CommonInputs::decode(&mut packet)?;
            let keys =
                MainnetTransferPublicProofKeys::from_verifier_bytes(main, remaining_verifiers)
                    .map_err(|_| TransactionError::Parse)?;
            let package = prepare_transfer_public(&TransferPublicPackageInputs {
                private_key: &common.private_key,
                recipient: common.recipient,
                amount: common.amount,
                priority_fee: common.priority_fee,
                main_nonce: common.main_nonce,
                fee_nonce: common.fee_nonce,
                expected_global_state_root: common.expected_global_state_root,
            })
            .map_err(input_error)?;
            prove_transfer_public(package, params, &keys, entropy)
                .and_then(|proved| proved.transaction_wire())
                .map_err(|_| TransactionError::Prove)
        }
    }
}

#[cfg(test)]
mod tests;
