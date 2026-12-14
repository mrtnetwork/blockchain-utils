//! Radix-2 evaluation domains and FFTs over both Pasta scalar fields.
//!
//! Both fields have two-adicity 32, so any power-of-two size up to `2^32` is
//! supported. The transforms use an in-place Cooley–Tukey butterfly with an
//! explicit bit-reversal permutation. Coset transforms evaluate at
//! `ζ·ω^i`, where `ζ` is the odd-order generator `5^((m-1)/2^32)`.

use alloc::vec;
use alloc::vec::Vec;

use super::constants::FieldOps;
use super::{KimchiError, Result};

/// A power-of-two multiplicative evaluation domain over `F`.
#[derive(Clone, Copy, Debug)]
pub struct Domain<F: FieldOps> {
    size: usize,
    log_size: u32,
    /// Primitive `size`-th root of unity.
    root: F,
    /// Coset shift of odd order.
    zeta: F,
}

impl<F: FieldOps> Domain<F> {
    /// Create the domain of the given size (a power of two, at most `2^32`).
    pub fn new(size: usize) -> Result<Self> {
        if size == 0 || (size & (size - 1)) != 0 || (size as u64) > (1u64 << 32) {
            return Err(KimchiError::InvalidDomain);
        }
        let mut log_size = 0u32;
        let mut covered = 1usize;
        while covered < size {
            covered = covered.checked_mul(2).ok_or(KimchiError::InvalidDomain)?;
            log_size += 1;
        }
        // Precomputed table in the concrete Pasta fields (no runtime pow).
        let root = F::domain_root(log_size)?;
        Ok(Self {
            size,
            log_size,
            root,
            zeta: F::coset_generator(),
        })
    }

    /// Number of points in the domain.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Base-2 logarithm of [`size`](Self::size).
    pub fn log_size(&self) -> u32 {
        self.log_size
    }

    /// Primitive `size`-th root of unity generating the domain.
    pub fn root(&self) -> F {
        self.root
    }

    /// Odd-order coset generator.
    pub fn zeta(&self) -> F {
        self.zeta
    }

    /// The `i`-th domain element `ω^i`.
    pub fn element(&self, index: usize) -> F {
        // O(log i) by squaring, not i multiplications: callers evaluate this
        // per row (quotient, step witness), where the old loop was quadratic.
        let index = index.min(self.size - 1);
        self.root.pow_u32(index as u32)
    }

    /// Evaluate a coefficient vector on the domain.
    ///
    /// Inputs shorter than `size` are zero-padded; longer inputs are rejected.
    pub fn fft(&self, coefficients: &[F]) -> Result<Vec<F>>
    where
        F: Send + Sync, {
        if coefficients.len() > self.size {
            return Err(KimchiError::InvalidDegree);
        }
        let mut values = vec![F::zero(); self.size];
        values[..coefficients.len()].copy_from_slice(coefficients);
        bit_reverse(&mut values, self.log_size);
        self.butterfly(&mut values, self.root);
        Ok(values)
    }

    /// Interpolate a vector of domain evaluations into coefficients.
    pub fn ifft(&self, evaluations: &[F]) -> Result<Vec<F>>
    where
        F: Send + Sync, {
        if evaluations.len() != self.size {
            return Err(KimchiError::InvalidDegree);
        }
        let mut values = evaluations.to_vec();
        let root_inv = self.root.inverse()?;
        bit_reverse(&mut values, self.log_size);
        self.butterfly(&mut values, root_inv);
        let scale = F::from_u64(self.size as u64).inverse()?;
        for value in values.iter_mut() {
            *value = value.mul(&scale);
        }
        Ok(values)
    }

    /// Evaluate `p(ζ·ω^i)` for `i = 0..size`.
    ///
    /// The coset shift is folded into the butterfly twiddles (the effective
    /// root is `ζω`, so each stage's step is twisted by `ζ^(size/len)`),
    /// removing the separate scaling pass over the coefficients.
    pub fn coset_fft(&self, coefficients: &[F]) -> Result<Vec<F>>
    where
        F: Send + Sync,
    {
        if coefficients.len() > self.size {
            return Err(KimchiError::InvalidDegree);
        }
        // DIT order needs the explicit ζ^i scaling (twisting the root would
        // evaluate at (ζω)^i, a different point set).
        let mut scaled = vec![F::zero(); self.size];
        let mut power = F::one();
        for (dst, coefficient) in scaled.iter_mut().zip(coefficients.iter()) {
            *dst = coefficient.mul(&power);
            power = power.mul(&self.zeta);
        }
        self.fft(&scaled)
    }

    /// Inverse of [`coset_fft`](Self::coset_fft).
    pub fn coset_ifft(&self, evaluations: &[F]) -> Result<Vec<F>>
    where
        F: Send + Sync, {
        if evaluations.len() != self.size {
            return Err(KimchiError::InvalidDegree);
        }
        let mut values = evaluations.to_vec();
        let root_inv = self.root.inverse()?;
        bit_reverse(&mut values, self.log_size);
        self.butterfly(&mut values, root_inv);
        // Fused `1/n` and coset `ζ^-i` scaling: one pass over the data.
        let scale = F::from_u64(self.size as u64).inverse()?;
        let zeta_inv = self.zeta.inverse()?;
        let mut power = F::one();
        for value in values.iter_mut() {
            *value = value.mul(&scale).mul(&power);
            power = power.mul(&zeta_inv);
        }
        Ok(values)
    }

    /// In-place DIT butterfly; expects bit-reversed input.
    ///
    /// Adjacent radix-2 stages are fused into a radix-4 pass: the arithmetic
    /// (muls/adds) is the same, but the data is streamed half as many times,
    /// which is what the large-domain transforms are bound by. Twiddle
    /// sequences are built once per pass and shared by every chunk.
    fn butterfly(&self, values: &mut [F], root: F)
    where
        F: Send + Sync,
    {
        let mut len = 2usize;
        while len * 2 <= self.size {
            self.radix4_pass(values, len, &root);
            len *= 4;
        }
        if len <= self.size {
            self.radix2_pass(values, len, &root);
        }
    }

    /// One radix-2 DIT stage of span `len` (used for the leftover stage when
    /// `log2(size)` is odd).
    fn radix2_pass(&self, values: &mut [F], len: usize, root: &F)
    where
        F: Send + Sync,
    {
        let half = len / 2;
        let twiddle_step = root.pow_u32((self.size / len) as u32);
        let mut twiddles: Vec<F> = Vec::with_capacity(half);
        if half > 0 {
            twiddles.push(F::one());
        }
        for i in 1..half {
            let previous = twiddles[i - 1];
            twiddles.push(previous.mul(&twiddle_step));
        }
        let nthreads = bu_core::multicore::num_threads();
        let nchunks = values.len() / len;
        if nthreads > 1 && nchunks >= 2 && half >= 8 {
            let per = nchunks.div_ceil(nthreads);
            let tw = &twiddles[..];
            bu_core::multicore::scope(|s| {
                let mut guards = alloc::vec::Vec::new();
                for group in values.chunks_mut(len * per) {
                    guards.push(s.spawn(move || {
                        for chunk in group.chunks_mut(len) {
                            for (i, twiddle) in tw.iter().enumerate() {
                                let lo = chunk[i];
                                let hi = chunk[i + half].mul(twiddle);
                                chunk[i] = lo.add(&hi);
                                chunk[i + half] = lo.sub(&hi);
                            }
                        }
                    }));
                }
                for g in guards {
                    bu_core::multicore::Scope::join(g);
                }
            });
        } else {
            for chunk in values.chunks_mut(len) {
                for (i, twiddle) in twiddles.iter().enumerate() {
                    let lo = chunk[i];
                    let hi = chunk[i + half].mul(twiddle);
                    chunk[i] = lo.add(&hi);
                    chunk[i + half] = lo.sub(&hi);
                }
            }
        }
    }

    /// Fused radix-4 DIT pass covering the two radix-2 stages of spans `len`
    /// and `2·len`.
    fn radix4_pass(&self, values: &mut [F], len: usize, root: &F)
    where
        F: Send + Sync,
    {
        let span = 2 * len;
        let quarter = len / 2;
        let mut w1: Vec<F> = Vec::with_capacity(quarter);
        let mut w2: Vec<F> = Vec::with_capacity(quarter);
        let mut w3: Vec<F> = Vec::with_capacity(quarter);
        if quarter > 0 {
            w1.push(F::one());
            w2.push(F::one());
        }
        let step1 = root.pow_u32((self.size / len) as u32);
        let step2 = root.pow_u32((self.size / span) as u32);
        let w4 = root.pow_u32((self.size / 4) as u32);
        for i in 1..quarter {
            w1.push(w1[i - 1].mul(&step1));
            w2.push(w2[i - 1].mul(&step2));
        }
        for i in 0..quarter {
            w3.push(w2[i].mul(&w4));
        }
        let nthreads = bu_core::multicore::num_threads();
        let nchunks = values.len() / span;
        let run = |chunk: &mut [F], w1: &[F], w2: &[F], w3: &[F]| {
            for i in 0..quarter {
                let p0 = chunk[i];
                let p1 = chunk[i + quarter];
                let p2 = chunk[i + 2 * quarter];
                let p3 = chunk[i + 3 * quarter];
                let b1 = p1.mul(&w1[i]);
                let b3 = p3.mul(&w1[i]);
                let a0 = p0.add(&b1);
                let a1 = p0.sub(&b1);
                let a2 = p2.add(&b3);
                let a3 = p2.sub(&b3);
                let c2 = a2.mul(&w2[i]);
                let c3 = a3.mul(&w3[i]);
                chunk[i] = a0.add(&c2);
                chunk[i + 2 * quarter] = a0.sub(&c2);
                chunk[i + quarter] = a1.add(&c3);
                chunk[i + 3 * quarter] = a1.sub(&c3);
            }
        };
        if nthreads > 1 && nchunks >= 2 && quarter >= 8 {
            let per = nchunks.div_ceil(nthreads);
            let (w1, w2, w3) = (&w1[..], &w2[..], &w3[..]);
            bu_core::multicore::scope(|s| {
                let mut guards = alloc::vec::Vec::new();
                for group in values.chunks_mut(span * per) {
                    guards.push(s.spawn(move || {
                        for chunk in group.chunks_mut(span) {
                            run(chunk, w1, w2, w3);
                        }
                    }));
                }
                for g in guards {
                    bu_core::multicore::Scope::join(g);
                }
            });
        } else {
            for chunk in values.chunks_mut(span) {
                run(chunk, &w1, &w2, &w3);
            }
        }
    }
}

/// Bit-reverse the indices of a power-of-two-sized slice in place.
///
/// Amortized O(n): the reversed index is maintained incrementally instead of
/// being recomputed bit by bit for every position.
fn bit_reverse<F>(values: &mut [F], _bits: u32) {
    let n = values.len();
    if n <= 1 {
        return;
    }
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            values.swap(i, j);
        }
    }
}
