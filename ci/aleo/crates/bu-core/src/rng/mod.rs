








pub trait Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]);

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }
}


pub trait RngCore: Send {
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

impl<T: Rng + Send> RngCore for T {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        Rng::fill_bytes(self, dest);
    }
}








pub struct ChaCha20Rng {
    key: [u8; 32],
    stream_id: u64,
    block_counter: u64,
    buffer: [u8; 256],
    buffer_offset: usize,
}

impl ChaCha20Rng {

    pub fn new(seed: &[u8; 32], stream_id: u64) -> Self {
        Self {
            key: *seed,
            stream_id,
            block_counter: 0,
            buffer: [0u8; 256],
            buffer_offset: 256,
        }
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::new(seed, 0)
    }

    #[inline]
    fn rotl32(x: u32, n: u32) -> u32 {
        x.rotate_left(n)
    }

    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = Self::rotl32(s[d] ^ s[a], 16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = Self::rotl32(s[b] ^ s[c], 12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = Self::rotl32(s[d] ^ s[a], 8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = Self::rotl32(s[b] ^ s[c], 7);
    }



    fn block(key: &[u8; 32], counter: u64, stream_id: u64) -> [u8; 64] {
        let mut state = [0u32; 16];

        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;
        for i in 0..8 {
            state[4 + i] =
                u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }

        let c = counter.to_le_bytes();
        state[12] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        state[13] = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);

        let s = stream_id.to_le_bytes();
        state[14] = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        state[15] = u32::from_le_bytes([s[4], s[5], s[6], s[7]]);




        let mut working = state;
        for _ in 0..10 {
            Self::quarter_round(&mut working, 0, 4, 8, 12);
            Self::quarter_round(&mut working, 1, 5, 9, 13);
            Self::quarter_round(&mut working, 2, 6, 10, 14);
            Self::quarter_round(&mut working, 3, 7, 11, 15);
            Self::quarter_round(&mut working, 0, 5, 10, 15);
            Self::quarter_round(&mut working, 1, 6, 11, 12);
            Self::quarter_round(&mut working, 2, 7, 8, 13);
            Self::quarter_round(&mut working, 3, 4, 9, 14);
        }
        for i in 0..16 {
            working[i] = working[i].wrapping_add(state[i]);
        }
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[i * 4..i * 4 + 4].copy_from_slice(&working[i].to_le_bytes());
        }
        out
    }

    fn refill(&mut self) {

        for i in 0..4 {
            let b = Self::block(&self.key, self.block_counter + i as u64, self.stream_id);
            self.buffer[i * 64..(i + 1) * 64].copy_from_slice(&b);
        }
        self.block_counter = self.block_counter.wrapping_add(4);
        self.buffer_offset = 0;
    }


    pub fn next_bytes(&mut self, length: usize, out: &mut [u8]) {
        assert_eq!(out.len(), length);
        let mut written = 0;
        let fil = length + ((4 - (length % 4)) % 4);
        while written < fil {
            if self.buffer_offset >= 256 {
                self.refill();
            }
            let remaining = 256 - self.buffer_offset;
            let take = core::cmp::min(remaining, fil - written);
            let to_copy = if written + take <= length {
                take
            } else {
                length.saturating_sub(written)
            };
            if to_copy > 0 {
                out[written..written + to_copy].copy_from_slice(
                    &self.buffer[self.buffer_offset..self.buffer_offset + to_copy],
                );
            }
            self.buffer_offset += take;
            written += take;
        }
    }
}

impl Rng for ChaCha20Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut offset = 0;
        while offset < dest.len() {
            if self.buffer_offset >= 256 {
                self.refill();
            }
            let available = 256 - self.buffer_offset;
            let needed = dest.len() - offset;
            let take = core::cmp::min(available, needed);
            dest[offset..offset + take]
                .copy_from_slice(&self.buffer[self.buffer_offset..self.buffer_offset + take]);
            self.buffer_offset += take;
            offset += take;
        }
    }
}



#[cfg(feature = "std")]
mod global {
    use super::*;
    use std::sync::Mutex;

    struct State {
        seeded: bool,
        rng: ChaCha20Rng,
    }

    static GLOBAL: Mutex<State> = Mutex::new(State {
        seeded: false,
        rng: ChaCha20Rng {
            key: [0u8; 32],
            stream_id: 0,
            block_counter: 0,
            buffer: [0u8; 256],
            buffer_offset: 256,
        },
    });



    pub fn seed_global(seed: &[u8; 32]) -> bool {
        if crate::ct::ct_is_zero_slice(seed) == 1 {
            return false;
        }
        let Ok(mut g) = GLOBAL.lock() else {
            return false;
        };
        if g.seeded {
            return false;
        }
        g.rng = ChaCha20Rng::from_seed(seed);
        g.seeded = true;
        true
    }

    pub fn is_global_seeded() -> bool {
        GLOBAL.lock().map(|g| g.seeded).unwrap_or(false)
    }


    pub fn try_global_fill(dest: &mut [u8]) -> bool {
        let Ok(mut g) = GLOBAL.lock() else {
            return false;
        };
        if !g.seeded {
            return false;
        }
        Rng::fill_bytes(&mut g.rng, dest);
        true
    }

    pub fn global_fill(dest: &mut [u8]) {
        let mut g = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        Rng::fill_bytes(&mut g.rng, dest);
    }
}

#[cfg(not(feature = "std"))]
mod global {
    use super::*;


    pub fn seed_global(_seed: &[u8; 32]) -> bool {
        false
    }
    pub fn is_global_seeded() -> bool {
        false
    }

    pub fn try_global_fill(_dest: &mut [u8]) -> bool {
        false
    }
    pub fn global_fill(dest: &mut [u8]) {
        let mut rng = ChaCha20Rng::from_seed(&[0u8; 32]);
        Rng::fill_bytes(&mut rng, dest);
    }
}

pub use global::{global_fill, is_global_seeded, seed_global, try_global_fill};



pub fn fill_from_seed_or_global(seed: Option<&[u8; 32]>, dest: &mut [u8]) {
    match seed {
        Some(s) => {
            let mut rng = ChaCha20Rng::from_seed(s);
            Rng::fill_bytes(&mut rng, dest);
        }
        None => global_fill(dest),
    }
}


pub fn fill_bytes_with_seed(seed: &[u8; 32], dest: &mut [u8]) {
    fill_from_seed_or_global(Some(seed), dest);
}


pub fn random_32(seed: Option<&[u8; 32]>) -> [u8; 32] {
    let mut out = [0u8; 32];
    fill_from_seed_or_global(seed, &mut out);
    out
}
