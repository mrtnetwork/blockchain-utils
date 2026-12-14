//! HMAC (RFC 2104) – works with any [`Digest`] that is [`HmacCapable`].
//!
//! Pure `no_std`, zero-dependency.

use super::digest::{Digest, HmacCapable};
use super::error::{HashError, HashResult};
use super::sha256::{Sha256, SHA256_LEN};

/// Generic HMAC context.
///
/// ```ignore
/// let mut mac = Hmac::<Sha256>::new(b"key")?;
/// mac.update(b"message");
/// let mut tag = [0u8; 32];
/// mac.finalize_into(&mut tag)?;
/// ```
pub struct Hmac<D: Digest + HmacCapable> {
    inner: D,
    opad: [u8; 128], // max block we support
    block_size: usize,
    output_size: usize,
}

impl<D: Digest + HmacCapable> Hmac<D> {
    /// Create a new HMAC context with the given key.
    pub fn new(key: &[u8]) -> HashResult<Self> {
        let block = D::BLOCK_SIZE;
        if block > 128 {
            return Err(HashError::Unsupported);
        }

        let mut k = [0u8; 128];
        if key.len() > block {
            // Hash long keys
            let mut tmp = [0u8; 64];
            if D::OUTPUT_SIZE > 64 {
                return Err(HashError::Unsupported);
            }
            D::hash_into(key, &mut tmp[..D::OUTPUT_SIZE])?;
            k[..D::OUTPUT_SIZE].copy_from_slice(&tmp[..D::OUTPUT_SIZE]);
        } else {
            k[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; 128];
        let mut opad = [0x5cu8; 128];
        for i in 0..block {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }

        let mut inner = D::new();
        inner.update(&ipad[..block]);

        Ok(Self {
            inner,
            opad,
            block_size: block,
            output_size: D::OUTPUT_SIZE,
        })
    }

    /// Absorb message data.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalize into `out` (must be ≥ OUTPUT_SIZE).
    pub fn finalize_into(self, out: &mut [u8]) -> HashResult<()> {
        if out.len() < self.output_size {
            return Err(HashError::OutputTooSmall);
        }
        let mut inner_hash = [0u8; 64];
        self.inner
            .finalize_into(&mut inner_hash[..self.output_size])?;

        let mut outer = D::new();
        outer.update(&self.opad[..self.block_size]);
        outer.update(&inner_hash[..self.output_size]);
        outer.finalize_into(out)
    }
}

/// Generic one-shot HMAC.
pub fn hmac<D: Digest + HmacCapable>(key: &[u8], message: &[u8], out: &mut [u8]) -> HashResult<()> {
    let mut mac = Hmac::<D>::new(key)?;
    mac.update(message);
    mac.finalize_into(out)
}

/// HMAC-SHA256 one-shot. Returns fixed 32-byte array.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> HashResult<[u8; SHA256_LEN]> {
    let mut out = [0u8; SHA256_LEN];
    hmac::<Sha256>(key, message, &mut out)?;
    Ok(out)
}
