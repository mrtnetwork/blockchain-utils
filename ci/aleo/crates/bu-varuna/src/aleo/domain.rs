

































use bu_curves::curve::bls12_377::Fr;
use alloc::vec::Vec;




const TWO_ADICITY: u32 = 47;

#[derive(Clone, Debug)]
pub struct Domain {
    pub size: usize,
    pub log_size: u32,
    pub omega: Fr,
    pub omega_inv: Fr,
    pub size_inv: Fr,

    stage_roots: Vec<Fr>,
    stage_roots_inv: Vec<Fr>,
}

impl Domain {
    pub(crate) fn supports_size(n: usize) -> bool {
        n.is_power_of_two() && n.trailing_zeros() <= TWO_ADICITY
    }



    pub fn new(n: usize) -> Option<Self> {

        if !Self::supports_size(n) {
            return None;
        }
        let log_size = n.trailing_zeros();
        let omega = root_of_unity(log_size)?;
        let omega_inv = omega.invert().ok()?;
        let size_inv = Fr::from_u64(n as u64).invert().ok()?;

        let mut stage_roots = Vec::with_capacity(log_size as usize);
        let mut stage_roots_inv = Vec::with_capacity(log_size as usize);
        let mut m = 1usize;
        while m < n {
            stage_roots.push(omega.pow_u64((n / (2 * m)) as u64));
            stage_roots_inv.push(omega_inv.pow_u64((n / (2 * m)) as u64));
            m *= 2;
        }
        Some(Self {
            size: n,
            log_size,
            omega,
            omega_inv,
            size_inv,
            stage_roots,
            stage_roots_inv,
        })
    }




    pub fn fft(&self, a: &mut [Fr]) {
        assert_eq!(a.len(), self.size);
        bit_reverse(a);
        let mut m = 1usize;
        let mut stage = 0usize;
        while m < self.size {
            let w_m = &self.stage_roots[stage];
            let mut k = 0usize;
            while k < self.size {
                let mut w = Fr::one();
                for j in 0..m {
                    let t = a[k + j + m].mul(&w);
                    let u = a[k + j];
                    a[k + j] = u.add(&t);
                    a[k + j + m] = u.sub(&t);
                    w = w.mul(w_m);
                }
                k += 2 * m;
            }
            m *= 2;
            stage += 1;
        }
    }




    pub fn ifft(&self, a: &mut [Fr]) {
        assert_eq!(a.len(), self.size);
        bit_reverse(a);
        let mut m = 1usize;
        let mut stage = 0usize;
        while m < self.size {
            let w_m = &self.stage_roots_inv[stage];
            let mut k = 0usize;
            while k < self.size {
                let mut w = Fr::one();
                for j in 0..m {
                    let t = a[k + j + m].mul(&w);
                    let u = a[k + j];
                    a[k + j] = u.add(&t);
                    a[k + j + m] = u.sub(&t);
                    w = w.mul(w_m);
                }
                k += 2 * m;
            }
            m *= 2;
            stage += 1;
        }
        for x in a.iter_mut() {
            *x = x.mul(&self.size_inv);
        }
    }




    pub fn coset_fft(&self, a: &mut [Fr], g: &Fr) {
        let mut pow = Fr::one();
        for x in a.iter_mut() {
            *x = x.mul(&pow);
            pow = pow.mul(g);
        }
        self.fft(a);
    }





    pub fn coset_ifft(&self, a: &mut [Fr], g: &Fr) {
        self.ifft(a);
        let g_inv = g.invert().expect("g inv");
        let mut pow = Fr::one();
        for x in a.iter_mut() {
            *x = x.mul(&pow);
            pow = pow.mul(&g_inv);
        }
    }







    pub fn fft_vartime(&self, a: &mut [Fr]) {
        assert_eq!(a.len(), self.size);
        bit_reverse(a);
        let mut m = 1usize;
        let mut stage = 0usize;
        while m < self.size {
            let w_m = self.stage_roots[stage];
            fft_stage_blocks(a, m, w_m);
            m *= 2;
            stage += 1;
        }
    }




    pub fn ifft_vartime(&self, a: &mut [Fr]) {
        assert_eq!(a.len(), self.size);
        bit_reverse(a);
        let mut m = 1usize;
        let mut stage = 0usize;
        while m < self.size {
            let w_m = self.stage_roots_inv[stage];
            fft_stage_blocks(a, m, w_m);
            m *= 2;
            stage += 1;
        }
        let size_inv = self.size_inv;
        par_chunks_mut(a, |_, slice| {
            for x in slice.iter_mut() {
                *x = x.mul(&size_inv);
            }
        });
    }




    pub fn coset_fft_vartime(&self, a: &mut [Fr], g: &Fr) {
        par_chunks_mut(a, |base, slice| {
            let mut pow = g.pow_u64(base as u64);
            for x in slice.iter_mut() {
                *x = x.mul(&pow);
                pow = pow.mul(g);
            }
        });
        self.fft_vartime(a);
    }





    pub fn coset_ifft_vartime(&self, a: &mut [Fr], g: &Fr) {
        self.ifft_vartime(a);
        let g_inv = g.invert().expect("g inv");
        par_chunks_mut(a, |base, slice| {
            let mut pow = g_inv.pow_u64(base as u64);
            for x in slice.iter_mut() {
                *x = x.mul(&pow);
                pow = pow.mul(&g_inv);
            }
        });
    }
}











fn trimmed_len(p: &[Fr]) -> usize {
    let mut n = p.len();
    while n > 0 && p[n - 1].is_zero() {
        n -= 1;
    }
    n
}





















pub fn interpolate_omega(values: &[Fr]) -> Vec<Fr> {
    let domain = Domain::new(values.len())
        .expect("interpolate_omega: length must be a power of two <= 2^47");
    let mut a = values.to_vec();
    domain.ifft_vartime(&mut a);
    a.truncate(trimmed_len(&a));
    a
}











pub fn poly_mul_fft(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    let alen = trimmed_len(a);
    let blen = trimmed_len(b);
    if alen == 0 || blen == 0 {
        return Vec::new();
    }
    let out_len = alen + blen - 1;
    let mut n = 1usize;
    while n < out_len {
        n = n
            .checked_mul(2)
            .expect("poly_mul_fft: padded length overflow");
    }
    let domain = Domain::new(n).expect("poly_mul_fft: padded length exceeds 2^47");
    let mut fa = alloc::vec![Fr::zero(); n];
    fa[..alen].copy_from_slice(&a[..alen]);
    let mut fb = alloc::vec![Fr::zero(); n];
    fb[..blen].copy_from_slice(&b[..blen]);
    domain.fft_vartime(&mut fa);
    domain.fft_vartime(&mut fb);
    for i in 0..n {
        fa[i] = fa[i].mul(&fb[i]);
    }
    domain.ifft_vartime(&mut fa);
    fa.truncate(out_len);
    fa.truncate(trimmed_len(&fa));
    fa
}





pub fn is_omega_order(points: &[Fr], domain: &Domain) -> bool {
    if points.len() != domain.size {
        return false;
    }
    if points[0].ct_eq(&Fr::one()) != 1 {
        return false;
    }
    for i in 1..points.len() {
        if points[i].ct_eq(&points[i - 1].mul(&domain.omega)) != 1 {
            return false;
        }
    }
    true
}

fn fft_stage_blocks(a: &mut [Fr], m: usize, w_m: Fr) {
    #[cfg(all(feature = "std", feature = "multicore", not(target_arch = "wasm32")))]
    {
        let num_blocks = a.len() / (2 * m);
        let nthreads = num_blocks.clamp(1, 8);
        if nthreads > 1 {
            let mut blocks: Vec<&mut [Fr]> = a.chunks_mut(2 * m).collect();
            let per = num_blocks.div_ceil(nthreads);
            std::thread::scope(|scope| {
                for group in blocks.chunks_mut(per) {
                    scope.spawn(move || {
                        for blk in group.iter_mut() {
                            let mut w = Fr::one();
                            for j in 0..m {
                                let t = blk[j + m].mul(&w);
                                let u = blk[j];
                                blk[j] = u.add(&t);
                                blk[j + m] = u.sub(&t);
                                w = w.mul(&w_m);
                            }
                        }
                    });
                }
            });
            return;
        }
    }
    let n = a.len();
    let mut k = 0usize;
    while k < n {
        let mut w = Fr::one();
        for j in 0..m {
            let t = a[k + j + m].mul(&w);
            let u = a[k + j];
            a[k + j] = u.add(&t);
            a[k + j + m] = u.sub(&t);
            w = w.mul(&w_m);
        }
        k += 2 * m;
    }
}

fn bit_reverse(a: &mut [Fr]) {
    let n = a.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
}









fn par_chunks_mut(a: &mut [Fr], f: impl Fn(usize, &mut [Fr]) + Send + Sync) {
    #[cfg(all(feature = "std", feature = "multicore", not(target_arch = "wasm32")))]
    {
        const MAX_THREADS: usize = 8;
        const MIN_CHUNK: usize = 4096;
        let n = a.len();
        if n >= MIN_CHUNK {
            let nthreads = MAX_THREADS.min(n.div_ceil(MIN_CHUNK)).max(1);
            if nthreads > 1 {
                let chunk = n.div_ceil(nthreads);
                std::thread::scope(|scope| {
                    for (t, slice) in a.chunks_mut(chunk).enumerate() {
                        let f = &f;
                        scope.spawn(move || {
                            f(t * chunk, slice);
                        });
                    }
                });
                return;
            }
        }
    }
    f(0, a);
}







fn root_of_unity(log_n: u32) -> Option<Fr> {
    if log_n > TWO_ADICITY {
        return None;
    }

    let omega_47 = Fr::from_bytes_be(&[
        0x11, 0xd4, 0xb7, 0xf6, 0x0c, 0xb9, 0x2c, 0xc1, 0x60, 0xc6, 0x94, 0x77, 0xd1, 0xa8, 0xa1,
        0x2f, 0x9b, 0x50, 0x6e, 0xe3, 0x63, 0xe3, 0xf0, 0x4a, 0x47, 0x6e, 0xf4, 0xa4, 0xec, 0x2a,
        0x89, 0x5e,
    ])
    .ok()?;
    let mut w = omega_47;
    for _ in 0..(TWO_ADICITY - log_n) {
        w = w.square();
    }
    Some(w)
}
