

































use bu_curves::curve::bls12_377::g1::Jac;
use bu_curves::curve::bls12_377::{Fq, Fr, G1Point, G2Point};
use bu_curves::curve::traits::CurvePoint;
use alloc::vec;
use alloc::vec::Vec;


const SCALAR_BITS: usize = 253;



fn chunk_bits_c(n: usize) -> usize {
    if n < 32 {
        return 3;
    }

    let mut c = 1usize;
    let mut prod = 1u64;
    loop {
        let next = prod.saturating_mul(271828) / 100000;
        if next == 0 {
            break;
        }
        prod = next;
        if prod as usize >= n || c >= 20 {
            break;
        }
        c += 1;
    }
    let c = if c < 3 { 3 } else { c };
    if c > 12 {
        12
    } else {
        c
    }
}




#[inline(always)]
fn window_value(le: &[u8; 32], bit_off: usize, c: usize) -> u64 {

    let byte_off = bit_off >> 3;
    if byte_off >= 32 {
        return 0;
    }
    let bit_in = bit_off & 7;
    let mut v = (le[byte_off] as u64) >> bit_in;
    if byte_off + 1 < 32 {
        v |= (le[byte_off + 1] as u64) << (8 - bit_in);
    }
    if bit_in + c > 16 && byte_off + 2 < 32 {
        v |= (le[byte_off + 2] as u64) << (16 - bit_in);
    }
    v & ((1u64 << c) - 1)
}

fn is_one(le: &[u8; 32]) -> bool {
    le[0] == 1 && le[1..].iter().all(|&b| b == 0)
}

fn is_zero_bytes(le: &[u8; 32]) -> bool {
    le.iter().all(|&b| b == 0)
}


fn scalar_to_le(s: &Fr) -> [u8; 32] {
    let mut be = [0u8; 32];
    s.to_bytes_be(&mut be);
    let mut le = [0u8; 32];
    for (l, b) in le.iter_mut().zip(be.iter().rev()) {
        *l = *b;
    }
    le
}




fn pippenger_le<P: CurvePoint<Scalar = Fr>>(bases: &[P], les: &[[u8; 32]], c: usize) -> P {
    debug_assert_eq!(bases.len(), les.len());
    let n = bases.len();
    if n == 0 {
        return P::identity();
    }

    let num_chunks = SCALAR_BITS.div_ceil(c);
    let id = P::identity();
    let mut parts: Vec<P> = Vec::with_capacity(num_chunks);

    for chunk in 0..num_chunks {
        let bit_off = chunk * c;
        let mut buckets = vec![id.clone(); (1 << c) - 1];
        let mut acc = id.clone();

        let handle_trivial = chunk == 0;

        for (base, le) in bases.iter().zip(les.iter()).take(n) {
            if is_zero_bytes(le) {
                continue;
            }
            if is_one(le) {
                if handle_trivial {
                    acc = acc.add(base);
                }
                continue;
            }
            let exp = window_value(le, bit_off, c);
            if exp != 0 {
                let idx = (exp - 1) as usize;
                buckets[idx] = buckets[idx].add(base);
            }
        }



        let mut running = id.clone();
        for b in buckets.iter().rev() {
            if b.ct_is_identity() == 0 {
                running = running.add(b);
            }
            acc = acc.add(&running);
        }
        parts.push(acc);
    }


    let mut acc = id;
    let mut started = false;
    for part in parts.into_iter().rev() {
        if !started {
            if part.ct_is_identity() == 1 {
                continue;
            }
            acc = part;
            started = true;
            continue;
        }
        for _ in 0..c {
            acc = acc.double();
        }
        acc = acc.add(&part);
    }
    acc
}



fn msm<P: CurvePoint<Scalar = Fr>>(bases: &[P], scalars: &[Fr]) -> P {
    let n = bases.len();
    debug_assert_eq!(n, scalars.len());
    if n == 0 {
        return P::identity();
    }
    let mut les = Vec::with_capacity(n);
    for s in scalars.iter() {
        les.push(scalar_to_le(s));
    }
    pippenger_le(bases, &les, chunk_bits_c(n))
}








pub fn msm_g1_vartime(bases: &[G1Point], scalars: &[Fr]) -> G1Point {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "msm_g1_vartime: bases and scalars must have equal length"
    );
    msm(bases, scalars)
}





pub fn msm_g2_vartime(bases: &[G2Point], scalars: &[Fr]) -> G2Point {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "msm_g2_vartime: bases and scalars must have equal length"
    );
    msm(bases, scalars)
}



































pub(crate) const AFFINE_MSM_THRESHOLD: usize = 512;





fn affine_window_bits(n: usize) -> usize {
    if n >= 16384 {
        10
    } else if n >= 4096 {
        8
    } else if n >= 1024 {
        6
    } else {
        4
    }
}



















fn g1_double_vartime(p: &G1Point) -> G1Point {
    if p.inner.infinity == 1 || p.inner.z.is_zero() || p.inner.y.is_zero() {
        return G1Point::identity();
    }
    let xx = p.inner.x.square_vartime();
    let yy = p.inner.y.square_vartime();
    let yyyy = yy.square_vartime();
    let s = p
        .inner
        .x
        .add_vartime(&yy)
        .square_vartime()
        .sub_vartime(&xx)
        .sub_vartime(&yyyy);
    let s = s.add_vartime(&s);
    let m = xx.add_vartime(&xx).add_vartime(&xx);
    let t = m.square_vartime().sub_vartime(&s).sub_vartime(&s);
    let yyyy8 = yyyy.add_vartime(&yyyy);
    let yyyy8 = yyyy8.add_vartime(&yyyy8);
    let yyyy8 = yyyy8.add_vartime(&yyyy8);
    let y3 = m.mul_vartime(&s.sub_vartime(&t)).sub_vartime(&yyyy8);
    let z3 = p.inner.y.add_vartime(&p.inner.y).mul_vartime(&p.inner.z);
    G1Point {
        inner: Jac {
            x: t,
            y: y3,
            z: z3,
            infinity: 0,
        },
    }
}
















fn g1_add_vartime(a: &G1Point, b: &G1Point) -> G1Point {
    if a.inner.infinity == 1 || a.inner.z.is_zero() {
        return *b;
    }
    if b.inner.infinity == 1 || b.inner.z.is_zero() {
        return *a;
    }
    let z1sq = a.inner.z.square_vartime();
    let z2sq = b.inner.z.square_vartime();
    let u1 = a.inner.x.mul_vartime(&z2sq);
    let u2 = b.inner.x.mul_vartime(&z1sq);
    let s1 = a.inner.y.mul_vartime(&z2sq.mul_vartime(&b.inner.z));
    let s2 = b.inner.y.mul_vartime(&z1sq.mul_vartime(&a.inner.z));
    let h = u2.sub_vartime(&u1);
    let r = s2.sub_vartime(&s1);
    if h.is_zero() {
        if r.is_zero() {
            return g1_double_vartime(a);
        }
        return G1Point::identity();
    }
    let h2 = h.square_vartime();
    let h3 = h2.mul_vartime(&h);
    let u1h2 = u1.mul_vartime(&h2);
    let x3 = r
        .square_vartime()
        .sub_vartime(&h3)
        .sub_vartime(&u1h2)
        .sub_vartime(&u1h2);
    let y3 = r
        .mul_vartime(&u1h2.sub_vartime(&x3))
        .sub_vartime(&s1.mul_vartime(&h3));
    let z3 = a.inner.z.mul_vartime(&b.inner.z).mul_vartime(&h);
    G1Point {
        inner: Jac {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        },
    }
}





















fn mixed_add_g1_vartime(acc: &G1Point, x: &Fq, y: &Fq) -> G1Point {
    if acc.inner.infinity == 1 || acc.inner.z.is_zero() {
        return G1Point::from_affine(*x, *y);
    }
    let z1 = acc.inner.z;
    let z1sq = z1.square_vartime();
    let u2 = x.mul_vartime(&z1sq);
    let s2 = y.mul_vartime(&z1sq.mul_vartime(&z1));
    let h = u2.sub_vartime(&acc.inner.x);
    if h.is_zero() {
        if s2.to_mont_limbs() == acc.inner.y.to_mont_limbs() {
            return g1_double_vartime(acc);
        }
        return G1Point::identity();
    }
    let hh = h.square_vartime();
    let i = hh.add_vartime(&hh).add_vartime(&hh).add_vartime(&hh);
    let j = h.mul_vartime(&i);
    let r = s2.sub_vartime(&acc.inner.y);
    let r = r.add_vartime(&r);
    let v = acc.inner.x.mul_vartime(&i);
    let x3 = r
        .square_vartime()
        .sub_vartime(&j)
        .sub_vartime(&v)
        .sub_vartime(&v);
    let y1j = acc.inner.y.mul_vartime(&j);
    let y3 = r
        .mul_vartime(&v.sub_vartime(&x3))
        .sub_vartime(&y1j.add_vartime(&y1j));
    let z3 = z1.mul_vartime(&h);
    let z3 = z3.add_vartime(&z3);
    G1Point {
        inner: Jac {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        },
    }
}






fn batch_to_affine(bases: &[G1Point]) -> Vec<Option<(Fq, Fq)>> {
    let n = bases.len();
    let mut prefix: Vec<Fq> = Vec::with_capacity(n);
    let mut acc = Fq::one();
    for b in bases.iter() {
        if b.ct_is_identity() == 0 {
            acc = acc.mul(&b.inner.z);
        }
        prefix.push(acc);
    }


    let mut total_inv = acc.invert().unwrap_or_else(|_| Fq::zero());
    let mut out = vec![None; n];
    for i in (0..n).rev() {
        if bases[i].ct_is_identity() == 1 {
            continue;
        }
        let zinv = if i == 0 {
            total_inv
        } else {
            total_inv.mul(&prefix[i - 1])
        };
        total_inv = total_inv.mul(&bases[i].inner.z);
        let z2 = zinv.square();
        out[i] = Some((
            bases[i].inner.x.mul(&z2),
            bases[i].inner.y.mul(&z2.mul(&zinv)),
        ));
    }
    out
}















fn msm_g1_affine_core(bases: &[G1Point], scalars: &[Fr]) -> G1Point {
    debug_assert_eq!(bases.len(), scalars.len());
    let n = bases.len();
    if n == 0 {
        return G1Point::identity();
    }
    let mut les: Vec<[u8; 32]> = Vec::with_capacity(n);
    for s in scalars.iter() {
        les.push(scalar_to_le(s));
    }
    let affines = batch_to_affine(bases);
    let c = affine_window_bits(n);
    let num_windows = SCALAR_BITS.div_ceil(c);
    let id = G1Point::identity();
    let mut res = id;
    for w in (0..num_windows).rev() {
        if w != num_windows - 1 {
            for _ in 0..c {
                res = res.double();
            }
        }
        let bit_off = w * c;
        let mut buckets = vec![id.clone(); (1 << c) - 1];
        for i in 0..n {
            let (x, y) = match &affines[i] {
                Some(p) => p,
                None => continue,
            };
            let d = window_value(&les[i], bit_off, c);
            if d != 0 {
                let idx = (d - 1) as usize;
                buckets[idx] = mixed_add_g1_vartime(&buckets[idx].clone(), x, y);
            }
        }



        let mut running = id;
        let mut window_sum = id;
        for b in buckets.iter().rev() {
            if b.ct_is_identity() == 0 {
                running = if running.ct_is_identity() == 1 {
                    *b
                } else {
                    g1_add_vartime(&running, b)
                };
            }
            if running.ct_is_identity() == 0 {
                window_sum = if window_sum.ct_is_identity() == 1 {
                    running
                } else {
                    g1_add_vartime(&window_sum, &running)
                };
            }
        }
        if window_sum.ct_is_identity() == 0 {
            res = if res.ct_is_identity() == 1 {
                window_sum
            } else {
                g1_add_vartime(&res, &window_sum)
            };
        }
    }
    res
}
























pub fn msm_g1_affine_vartime(bases: &[G1Point], scalars: &[Fr]) -> G1Point {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "msm_g1_affine_vartime: bases and scalars must have equal length"
    );
    msm_g1_affine_core(bases, scalars)
}













pub(crate) fn msm_g1_dispatch(bases: &[G1Point], scalars: &[Fr]) -> G1Point {
    debug_assert_eq!(bases.len(), scalars.len());
    if bases.len() >= AFFINE_MSM_THRESHOLD {
        #[cfg(all(feature = "aleo-prover", feature = "multicore"))]
        return msm_g1_parallel(bases, scalars);
        #[cfg(not(all(feature = "aleo-prover", feature = "multicore")))]
        return msm_g1_affine_vartime(bases, scalars);
    }
    msm_g1_vartime(bases, scalars)
}





























#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
fn pippenger_window_le<P: CurvePoint<Scalar = Fr> + Send + Sync>(
    bases: &[P],
    les: &[[u8; 32]],
    chunk: usize,
    c: usize,
) -> P {
    debug_assert_eq!(bases.len(), les.len());
    let id = P::identity();
    let bit_off = chunk * c;
    let mut buckets = vec![id.clone(); (1 << c) - 1];
    let mut acc = id.clone();

    let handle_trivial = chunk == 0;

    for (base, le) in bases.iter().zip(les.iter()) {
        if is_zero_bytes(le) {
            continue;
        }
        if is_one(le) {
            if handle_trivial {
                acc = acc.add(base);
            }
            continue;
        }
        let exp = window_value(le, bit_off, c);
        if exp != 0 {
            let idx = (exp - 1) as usize;
            buckets[idx] = buckets[idx].add(base);
        }
    }


    let mut running = id.clone();
    for b in buckets.iter().rev() {
        if b.ct_is_identity() == 0 {
            running = running.add(b);
        }
        acc = acc.add(&running);
    }
    acc
}











#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
fn msm_parallel<P: CurvePoint<Scalar = Fr> + Send + Sync>(bases: &[P], scalars: &[Fr]) -> P {
    debug_assert_eq!(bases.len(), scalars.len());
    let n = bases.len();
    if n == 0 {
        return P::identity();
    }

    let mut les = Vec::with_capacity(n);
    for s in scalars.iter() {
        les.push(scalar_to_le(s));
    }
    let c = chunk_bits_c(n);
    const SERIAL_CUTOFF: usize = 256;
    let nthreads = bu_core::multicore::num_threads();
    if n < SERIAL_CUTOFF || nthreads <= 1 {
        return pippenger_le(bases, &les, c);
    }

    let num_chunks = SCALAR_BITS.div_ceil(c);



    let nworkers = nthreads.min(16).min(num_chunks);
    if nworkers <= 1 {
        return pippenger_le(bases, &les, c);
    }
    let per_worker = num_chunks.div_ceil(nworkers);






    let parts: Vec<P> = bu_core::multicore::scope(|s| {
        let mut guards = Vec::new();
        let mut start = 0usize;
        while start < num_chunks {
            let end = start + per_worker;
            let end = if end > num_chunks { num_chunks } else { end };
            let (bases_ref, les_ref) = (bases, &les);
            guards.push(s.spawn(move || {
                let mut local = Vec::with_capacity(end - start);
                for chunk in start..end {
                    local.push(pippenger_window_le(bases_ref, les_ref, chunk, c));
                }
                local
            }));
            start = end;
        }
        let mut parts = Vec::with_capacity(num_chunks);
        for g in guards {
            parts.extend(bu_core::multicore::Scope::join(g));
        }
        parts
    });



    let id = P::identity();
    let mut acc = id;
    let mut started = false;
    for part in parts.into_iter().rev() {
        if !started {
            if part.ct_is_identity() == 1 {
                continue;
            }
            acc = part;
            started = true;
            continue;
        }
        for _ in 0..c {
            acc = acc.double();
        }
        acc = acc.add(&part);
    }
    acc
}













#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
fn msm_g1_affine_parallel(bases: &[G1Point], scalars: &[Fr]) -> G1Point {
    debug_assert_eq!(bases.len(), scalars.len());
    let n = bases.len();
    let nworkers = bu_core::multicore::num_threads()
        .min(16)
        .min(n / AFFINE_MSM_THRESHOLD);
    if nworkers <= 1 {
        return msm_g1_affine_core(bases, scalars);
    }
    let chunk_len = n.div_ceil(nworkers);
    let parts: Vec<G1Point> = bu_core::multicore::scope(|s| {
        let mut guards = Vec::new();
        for (bchunk, schunk) in bases.chunks(chunk_len).zip(scalars.chunks(chunk_len)) {
            guards.push(s.spawn(move || msm_g1_affine_core(bchunk, schunk)));
        }
        let mut parts = Vec::with_capacity(guards.len());
        for g in guards {
            parts.push(bu_core::multicore::Scope::join(g));
        }
        parts
    });
    let mut acc = G1Point::identity();
    for p in &parts {
        acc = acc.add(p);
    }
    acc
}






















#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
pub fn msm_g1_parallel(bases: &[G1Point], scalars: &[Fr]) -> G1Point {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "msm_g1_parallel: bases and scalars must have equal length"
    );
    if bases.len() >= AFFINE_MSM_THRESHOLD {
        return msm_g1_affine_parallel(bases, scalars);
    }
    msm_parallel(bases, scalars)
}









#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
pub fn msm_g2_parallel(bases: &[G2Point], scalars: &[Fr]) -> G2Point {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "msm_g2_parallel: bases and scalars must have equal length"
    );
    msm_parallel(bases, scalars)
}
