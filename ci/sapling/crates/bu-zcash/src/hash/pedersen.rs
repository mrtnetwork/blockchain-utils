/// 6-bit personalization.
#[derive(Clone, Copy, Debug)]
pub enum Personalization {
    /// Note commitment: 111111
    NoteCommitment,
    /// Merkle tree layer `layer` (0..63) little-endian 6 bits
    MerkleTree { layer: u8 },
}

impl Personalization {
    pub fn bits(self) -> [bool; 6] {
        match self {
            Personalization::NoteCommitment => [true; 6],
            Personalization::MerkleTree { layer } => {
                let mut b = [false; 6];
                for (i, bit) in b.iter_mut().enumerate() {
                    *bit = ((layer >> i) & 1) == 1;
                }
                b
            }
        }
    }
}
