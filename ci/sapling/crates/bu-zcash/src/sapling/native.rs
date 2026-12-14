//! Shared Sapling position bits.

use alloc::vec::Vec;

/// Position scalar bits from auth_path is_right flags (depth bits).
pub fn position_bits_from_path(auth_path: &[([u8; 32], bool)]) -> Vec<bool> {
    auth_path.iter().map(|(_, r)| *r).collect()
}
