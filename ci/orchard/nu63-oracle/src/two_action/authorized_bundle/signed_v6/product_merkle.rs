//! Reached product Merkle tree and hash source for the synthetic two-output wallet fixture.
//! The inherited Orchard Halo2 S table matches every native S point's Montgomery limbs.

extern crate alloc;

use alloc::{collections::VecDeque, vec::Vec};
use bu_curves::curve::{pallas::PallasPoint, traits::CurvePoint};
use bu_halo2::orchard_halo2::tables_ipa_mont::SINSEMILLA_S2_MONT;
use core::{fmt, iter::repeat, num::TryFromIntError};

#[allow(dead_code)]
/// Errors for incremental Merkle tree operations. Every fallible API in this
/// module returns [`Result<_, MerkleError>`]; nothing panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleError {
    /// Frontier ommer count does not match the position.
    PositionMismatch {
        /// Required ommer count for the position.
        expected_ommers: u8,
    },
    /// The tree would exceed the maximum statically allowed depth.
    MaxDepthExceeded {
        /// Minimum depth the tree would require.
        depth: u8,
    },
    /// A part list has the wrong length (paths, tree parts).
    LengthMismatch {
        /// Required length.
        expected: usize,
        /// Provided length.
        found: usize,
    },
    /// The tree is full; no more leaves can be appended.
    TreeFull,
    /// A reconstructed tree is internally inconsistent.
    InconsistentTree,
    /// Requested data is absent (unknown checkpoint, unwitnessable range).
    Missing,
    /// A node encoding is invalid.
    InvalidEncoding,
    /// A position would underflow.
    PositionUnderflow,
    /// A leaf position does not fit in the tree depth.
    PositionOutOfRange {
        /// Tree depth in levels.
        depth: u8,
    },
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MerkleError::PositionMismatch { expected_ommers } => write!(
                f,
                "frontier ommer count mismatch: expected {expected_ommers}"
            ),
            MerkleError::MaxDepthExceeded { depth } => {
                write!(f, "tree exceeds maximum depth (needs {depth})")
            }
            MerkleError::LengthMismatch { expected, found } => {
                write!(f, "length mismatch: expected {expected}, found {found}")
            }
            MerkleError::TreeFull => write!(f, "tree is full"),
            MerkleError::InconsistentTree => write!(f, "inconsistent tree parts"),
            MerkleError::Missing => write!(f, "requested checkpoint or witness data is absent"),
            MerkleError::InvalidEncoding => write!(f, "invalid node encoding"),
            MerkleError::PositionUnderflow => write!(f, "position underflow"),
            MerkleError::PositionOutOfRange { depth } => {
                write!(f, "position does not fit in depth {depth}")
            }
        }
    }
}

impl core::error::Error for MerkleError {}

/// Position of a leaf in a Merkle tree.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Position(u64);

impl From<Position> for u64 {
    fn from(p: Position) -> Self {
        p.0
    }
}

impl From<u64> for Position {
    fn from(sz: u64) -> Self {
        Self(sz)
    }
}

impl TryFrom<usize> for Position {
    type Error = TryFromIntError;
    fn try_from(sz: usize) -> Result<Self, Self::Error> {
        <u64>::try_from(sz).map(Self)
    }
}

/// Index into tree levels (leaves are level 0). Depths involved never
/// approach the `u8` bounds; arithmetic wraps instead of panicking.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Level(u8);

impl Level {
    /// Iterate levels `[self, other)`.
    pub fn iter_to(self, other: Level) -> impl Iterator<Item = Self> {
        (self.0..other.0).map(Level)
    }
}

impl From<u8> for Level {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl From<Level> for u8 {
    fn from(level: Level) -> u8 {
        level.0
    }
}

/// Path from a leaf position to the tree root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath<H, const DEPTH: u8> {
    path_elems: Vec<H>,
    position: Position,
}

impl<H, const DEPTH: u8> MerklePath<H, DEPTH> {
    /// Build from parts; [`MerkleError::LengthMismatch`] unless exactly
    /// `DEPTH` elements are provided.
    pub fn from_parts(path_elems: Vec<H>, position: Position) -> Result<Self, MerkleError> {
        if path_elems.len() == usize::from(DEPTH) {
            Ok(MerklePath {
                path_elems,
                position,
            })
        } else {
            Err(MerkleError::LengthMismatch {
                expected: usize::from(DEPTH),
                found: path_elems.len(),
            })
        }
    }

    /// Sibling hashes from leaf level upward.
    pub fn path_elems(&self) -> &[H] {
        &self.path_elems
    }

    /// Witnessed leaf position.
    pub fn position(&self) -> Position {
        self.position
    }
}

impl<H: Hashable, const DEPTH: u8> MerklePath<H, DEPTH> {
    /// Root for `leaf` at [`MerklePath::position`].
    pub fn root(&self, leaf: H) -> H {
        self.path_elems
            .iter()
            .zip(0u8..)
            .fold(leaf, |root, (h, i)| {
                if (self.position.0 >> i) & 0x1 == 0 {
                    H::combine(i.into(), &root, h)
                } else {
                    H::combine(i.into(), h, &root)
                }
            })
    }
}

/// Operations making a type usable as a tree leaf/node value.
pub trait Hashable: fmt::Debug {
    /// Value of an empty leaf.
    fn empty_leaf() -> Self;

    /// Combine two level-`level` nodes into their level-`level+1` parent.
    fn combine(level: Level, a: &Self, b: &Self) -> Self;

    /// Empty-subtree root at `level` (iterated self-combine).
    fn empty_root(level: Level) -> Self
    where
        Self: Sized,
    {
        Level::from(0)
            .iter_to(level)
            .fold(Self::empty_leaf(), |v, lvl| Self::combine(lvl, &v, &v))
    }
}

/// Filler for [`CommitmentTree::root_at_depth`]: queued nodes, else empty roots.
pub struct PathFiller<H> {
    queue: VecDeque<H>,
}

impl<H: Hashable> PathFiller<H> {
    /// Filler yielding only empty roots.
    pub fn empty() -> Self {
        PathFiller {
            queue: VecDeque::new(),
        }
    }

    /// Filler yielding queued nodes first.
    pub fn new(queue: VecDeque<H>) -> Self {
        Self { queue }
    }

    /// Next node at `level`, or that level's empty root.
    pub fn next(&mut self, level: Level) -> H {
        self.queue
            .pop_front()
            .unwrap_or_else(|| H::empty_root(level))
    }
}

/// Legacy Merkle tree of note commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitmentTree<H, const DEPTH: u8> {
    pub(crate) left: Option<H>,
    pub(crate) right: Option<H>,
    pub(crate) parents: Vec<Option<H>>,
}

impl<H, const DEPTH: u8> CommitmentTree<H, DEPTH> {
    /// Empty tree.
    pub fn empty() -> Self {
        CommitmentTree {
            left: None,
            right: None,
            parents: Vec::new(),
        }
    }

    /// Whether no leaves are present.
    pub fn is_empty(&self) -> bool {
        self.left.is_none() && self.right.is_none()
    }

    /// Leaf count. A right-without-left tree (inconsistent) counts as
    /// empty rather than panicking.
    pub fn size(&self) -> usize {
        self.parents.iter().enumerate().fold(
            match (self.left.as_ref(), self.right.as_ref()) {
                (None, None) => 0,
                (Some(_), None) => 1,
                (Some(_), Some(_)) => 2,
                (None, Some(_)) => 0,
            },
            |acc, (i, p)| {
                // Deviation: shifts beyond the platform width saturate the
                // count instead of panicking; unreachable for real depths.
                let bit = 1usize.checked_shl((i + 1) as u32).unwrap_or(0);
                acc + if p.is_some() { bit } else { 0 }
            },
        )
    }

    pub(crate) fn is_complete(&self, depth: u8) -> bool {
        if depth == 0 {
            self.left.is_some() && self.right.is_none() && self.parents.is_empty()
        } else {
            self.left.is_some()
                && self.right.is_some()
                && self
                    .parents
                    .iter()
                    .chain(repeat(&None))
                    .take(depth.saturating_sub(1).into())
                    .all(|p| p.is_some())
        }
    }
}

impl<H: Hashable + Clone, const DEPTH: u8> CommitmentTree<H, DEPTH> {

    /// Append a leaf; [`MerkleError::TreeFull`] when complete.
    pub fn append(&mut self, node: H) -> Result<(), MerkleError> {
        if self.is_complete(DEPTH) {
            return Err(MerkleError::TreeFull);
        }

        match (&self.left, &self.right) {
            (None, _) => self.left = Some(node),
            (_, None) => self.right = Some(node),
            (Some(l), Some(r)) => {
                let mut combined = H::combine(0.into(), l, r);
                self.left = Some(node);
                self.right = None;

                for i in 0..DEPTH {
                    let i_usize = usize::from(i);
                    if i_usize < self.parents.len() {
                        if let Some(p) = &self.parents[i_usize] {
                            combined = H::combine((i + 1).into(), p, &combined);
                            self.parents[i_usize] = None;
                        } else {
                            self.parents[i_usize] = Some(combined);
                            break;
                        }
                    } else {
                        self.parents.push(Some(combined));
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    /// Current root.
    pub fn root(&self) -> H {
        self.root_at_depth(DEPTH, PathFiller::empty())
    }

    /// Root at `depth`, filling gaps from `filler` (depth 0 yields the
    /// empty leaf; real depths are always positive).
    pub fn root_at_depth(&self, depth: u8, mut filler: PathFiller<H>) -> H {
        if depth == 0 {
            return H::empty_leaf();
        }
        let leaf_root = H::combine(
            0.into(),
            &self
                .left
                .as_ref()
                .map_or_else(|| filler.next(0.into()), |n| n.clone()),
            &self
                .right
                .as_ref()
                .map_or_else(|| filler.next(0.into()), |n| n.clone()),
        );

        self.parents
            .iter()
            .chain(repeat(&None))
            .take(depth.saturating_sub(1).into())
            .zip(0u8..)
            .fold(leaf_root, |root, (p, i)| {
                let level = Level::from(i + 1);
                match p {
                    Some(node) => H::combine(level, node, &root),
                    None => H::combine(level, &root, &filler.next(level)),
                }
            })
    }
}

/// Witness to a leaf path that tracks tree appends.
///
/// Appending the same leaves in the same order to both the original
/// [`CommitmentTree`] and this witness yields a witness to the path from the
/// target position to the updated root.
#[derive(Clone, Debug)]
pub struct IncrementalWitness<H, const DEPTH: u8> {
    tree: CommitmentTree<H, DEPTH>,
    filled: Vec<H>,
    cursor_depth: u8,
    cursor: Option<CommitmentTree<H, DEPTH>>,
}

impl<H, const DEPTH: u8> IncrementalWitness<H, DEPTH> {
    /// Witness the newest leaf of `tree`; `None` when `tree` is empty.
    pub fn from_tree(tree: CommitmentTree<H, DEPTH>) -> Option<Self> {
        (!tree.is_empty()).then(|| IncrementalWitness {
            tree,
            filled: Vec::new(),
            cursor_depth: 0,
            cursor: None,
        })
    }

    /// Witnessed leaf position.
    pub fn witnessed_position(&self) -> Position {
        // Deviation: saturating instead of panicking; construction guarantees
        // a non-empty tree, so the size is at least 1 in practice.
        Position::try_from(self.tree.size().saturating_sub(1)).unwrap_or(Position::from(0))
    }

    /// Next unfilled-subtree depth.
    fn next_depth(&self) -> u8 {
        // Deviation: saturating instead of panicking; lengths involved are
        // bounded by real tree depths.
        let mut skip: u8 = self.filled.len().try_into().unwrap_or(u8::MAX);

        if self.tree.left.is_none() {
            if skip > 0 {
                skip -= 1;
            } else {
                return 0;
            }
        }

        if self.tree.right.is_none() {
            if skip > 0 {
                skip -= 1;
            } else {
                return 0;
            }
        }

        let mut d = 1;
        for p in &self.tree.parents {
            if p.is_none() {
                if skip > 0 {
                    skip -= 1;
                } else {
                    return d;
                }
            }
            d = d.saturating_add(1);
        }

        d.saturating_add(skip)
    }
}

impl<H: Hashable + Clone, const DEPTH: u8> IncrementalWitness<H, DEPTH> {
    fn filler(&self) -> PathFiller<H> {
        let cursor_root = self
            .cursor
            .as_ref()
            .map(|c| c.root_at_depth(self.cursor_depth, PathFiller::empty()));

        PathFiller::new(self.filled.iter().cloned().chain(cursor_root).collect())
    }

    /// Track an appended leaf; [`MerkleError::TreeFull`] when full.
    /// (Deviation: the original panics on an overfull cursor; here that
    /// surfaces as [`MerkleError::TreeFull`].)
    pub fn append(&mut self, node: H) -> Result<(), MerkleError> {
        if let Some(mut cursor) = self.cursor.take() {
            cursor.append(node)?;
            if cursor.is_complete(self.cursor_depth) {
                self.filled
                    .push(cursor.root_at_depth(self.cursor_depth, PathFiller::empty()));
            } else {
                self.cursor = Some(cursor);
            }
        } else {
            self.cursor_depth = self.next_depth();
            if self.cursor_depth >= DEPTH {
                return Err(MerkleError::TreeFull);
            }

            if self.cursor_depth == 0 {
                self.filled.push(node);
            } else {
                let mut cursor = CommitmentTree::empty();
                cursor.append(node)?;
                self.cursor = Some(cursor);
            }
        }

        Ok(())
    }

    /// Current root of the witnessed tree.
    pub fn root(&self) -> H {
        self.tree.root_at_depth(DEPTH, self.filler())
    }

    /// Current witness, or `None` when the tree is empty.
    pub fn path(&self) -> Option<MerklePath<H, DEPTH>> {
        self.path_inner(DEPTH)
    }

    fn path_inner(&self, depth: u8) -> Option<MerklePath<H, DEPTH>> {
        let mut filler = self.filler();
        let mut auth_path = Vec::new();

        if let Some(node) = &self.tree.left {
            if self.tree.right.is_some() {
                auth_path.push(node.clone());
            } else {
                auth_path.push(filler.next(0.into()));
            }
        } else {
            return None;
        }

        for (p, i) in self
            .tree
            .parents
            .iter()
            .chain(repeat(&None))
            .take(depth.saturating_sub(1).into())
            .zip(0u8..)
        {
            auth_path.push(match p {
                Some(node) => node.clone(),
                None => filler.next(Level::from(i + 1)),
            });
        }

        // Deviation: `None` instead of panicking on length mismatch;
        // unreachable because exactly `depth` elements are pushed.
        if auth_path.len() != usize::from(depth) {
            return None;
        }
        MerklePath::from_parts(auth_path, self.witnessed_position()).ok()
    }
}

/// Orchard note-commitment tree depth (protocol constant 32).
pub const ORCHARD_DEPTH: u8 = 32;

/// Orchard tree node: Pallas base-field element, little-endian 32 bytes
/// (x-coordinate, same encoding as the Orchard tree layer values).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrchardNode(pub [u8; 32]);

impl OrchardNode {

    /// Decode canonical field bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, MerkleError> {
        use bu_curves::curve::pallas::Fe;
        let mut be = [0u8; 32];
        for i in 0..32 {
            be[i] = bytes[31 - i];
        }
        Fe::from_bytes_be(&be)
            .map(|_| Self(*bytes))
            .map_err(|_| MerkleError::InvalidEncoding)
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Hashable for OrchardNode {
    fn empty_leaf() -> Self {
        // Uncommitted leaf `[2, 0, ..]` (protocol constant; matches the
        // Halo2 helper, see equivalence test).
        let mut le = [0u8; 32];
        le[0] = 2;
        Self(le)
    }

    /// Cached empty-subtree roots (see SaplingNode variant above).
    fn empty_root(level: Level) -> Self {
        {
            let l = u8::from(level) as usize;
            if l <= 32 {
                return Self(ORCHARD_EMPTY_CHAIN[l]);
            }
        }
        Level::from(0)
            .iter_to(level)
            .fold(Self::empty_leaf(), |v, lvl| Self::combine(lvl, &v, &v))
    }

    fn combine(level: Level, a: &Self, b: &Self) -> Self {
        let lvl: u8 = level.into();
        Self(orchard_merkle_crh_standalone(lvl, &a.0, &b.0))
    }
}

/// Orchard MerkleCRH without Halo2, for standalone
/// (`zcash-incrementalmerkle`) builds: `SinsemillaHash(
/// "z.cash:Orchard-MerkleCRH", l/u(10) || left_255 || right_255)` x-coordinate
/// (top bits cleared), zeros on degenerate input. Bit layout mirrors
/// the Orchard MerkleCRH (Sinsemilla-based) bit-for-bit.
pub(crate) fn orchard_merkle_crh_standalone(
    level: u8,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    use bu_curves::curve::pallas::to_bytes_pasta;
    // l/u layer prefix (10 bits) + low 255 bits of each hash (top bits
    // dropped, exactly like the Halo2 helper), padded to a K multiple.
    let mut bits = alloc::vec::Vec::with_capacity(10 + 255 + 255);
    for i in 0..10 {
        bits.push(((level as u16 >> i) & 1) == 1);
    }
    for h in [left, right] {
        for i in 0..255 {
            bits.push(((h[i / 8] >> (i % 8)) & 1) == 1);
        }
    }
    while bits.len() % K != 0 {
        bits.push(false);
    }
    // Single compile-time domain point (no per-call derivation, no cache).
    match MERKLE_CRH.try_hash_bits(&bits) {
        Some(p) => {
            let mut x = to_bytes_pasta(&p);
            x[31] &= 0x7f;
            x
        }
        None => [0u8; 32],
    }
}

/// Chunk bit-width.
pub const K: usize = 10;

#[inline]
fn s_point(idx: usize) -> PallasPoint {
    let [x, y] = SINSEMILLA_S2_MONT[idx];
    PallasPoint::from_affine_mont_limbs(x, y)
}

/// Sinsemilla hasher for a fixed domain string.
#[derive(Clone, Copy, Debug)]
pub struct Sinsemilla {
    q: PallasPoint,
}

/// Orchard MerkleCRH domain point as a compile-time constant (from the
/// `@generated` `SINS_MERKLE_Q` limbs): domain derivation runs zero times
/// at runtime instead of once per tree combine. Same single-home rule as
/// the Pedersen tables — no per-call `from_domain`, no `OnceLock`.
pub const MERKLE_CRH: Sinsemilla = Sinsemilla {
    q: PallasPoint::from_affine_mont_limbs(
        SINS_MERKLE_Q.0,
        SINS_MERKLE_Q.1,
    ),
};

impl Sinsemilla {
    ///  incomplete accumulation: returns `None` when an
    /// intermediate sum would use identity or `P == ±Q` (see `_IncompletePoint`).
    /// Incomplete addition matching `sinsemilla` crate / protocol:
    /// ⊥ if either is ∞ or x-coordinates equal (P = ±Q).
    fn incomplete_add(p: &PallasPoint, q: &PallasPoint) -> Option<PallasPoint> {
        if p.ct_is_identity() == 1 || q.ct_is_identity() == 1 {
            return None;
        }
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let mut c = [0u8; 32];
        p.to_bytes_compressed(&mut a).ok()?;
        q.to_bytes_compressed(&mut b).ok()?;
        q.neg().to_bytes_compressed(&mut c).ok()?;
        // Same compressed encoding ⇒ same point; same x different y ⇒ P = −Q
        // Pasta: x is LE in low 255 bits; equal x (ignore sign bit) ⇒ ⊥
        let mut ax = a;
        let mut bx = b;
        ax[31] &= 0x7f;
        bx[31] &= 0x7f;
        if ax == bx {
            return None;
        }
        Some(p.add(q))
    }

    pub fn try_hash_bits(&self, msg: &[bool]) -> Option<PallasPoint> {
        let mut padded = alloc::vec::Vec::from(msg);
        let rem = padded.len() % K;
        if rem != 0 {
            padded.extend(core::iter::repeat_n(false, K - rem));
        }
        // Upstream: fold (acc + S) + acc  (two incomplete adds)
        let mut acc: Option<PallasPoint> = Some(self.q);
        let mut i = 0;
        while i + K <= padded.len() {
            let mut idx: usize = 0;
            for j in 0..K {
                if padded[i + j] {
                    idx |= 1 << j;
                }
            }
            let cur = acc?;
            let s = s_point(idx);
            let t = Self::incomplete_add(&cur, &s)?;
            acc = Self::incomplete_add(&t, &cur);
            i += K;
        }
        acc
    }
}

/// Orchard empty-subtree roots `E[0..=32]` (node bytes LE).
pub static ORCHARD_EMPTY_CHAIN: [[u8; 32]; 33] = [
    [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0xd1, 0xab, 0x25, 0x07, 0xc8, 0x09, 0xc2, 0x71, 0x3c, 0x00, 0x0f, 0x52, 0x5e, 0x9f, 0xbd, 0xcb, 0x06, 0xc9, 0x58, 0x38, 0x4e, 0x51, 0xb9, 0xcc, 0x7f, 0x79, 0x2d, 0xde, 0x6c, 0x97, 0xf4, 0x11],
    [0xc7, 0x41, 0x3f, 0x46, 0x14, 0xcd, 0x64, 0x04, 0x3a, 0xbb, 0xab, 0x7c, 0xc1, 0x09, 0x5c, 0x9b, 0xb1, 0x04, 0x23, 0x1c, 0xea, 0x89, 0xe2, 0xc3, 0xe0, 0xdf, 0x83, 0x76, 0x95, 0x56, 0xd0, 0x30],
    [0x21, 0x11, 0xfc, 0x39, 0x77, 0x53, 0xe5, 0xfd, 0x50, 0xec, 0x74, 0x81, 0x6d, 0xf2, 0x7d, 0x6a, 0xda, 0x7e, 0xd2, 0xa9, 0xac, 0x38, 0x16, 0xaa, 0xb2, 0x57, 0x3c, 0x8f, 0xac, 0x79, 0x42, 0x04],
    [0x80, 0x6a, 0xfb, 0xfe, 0xb4, 0x5c, 0x64, 0xd4, 0xf2, 0x38, 0x4c, 0x51, 0xef, 0xf3, 0x07, 0x64, 0xb8, 0x45, 0x99, 0xae, 0x56, 0xa7, 0xab, 0x3d, 0x4a, 0x46, 0xd9, 0xce, 0x3a, 0xea, 0xb4, 0x31],
    [0x87, 0x3e, 0x41, 0x57, 0xf2, 0xc0, 0xf0, 0xc6, 0x45, 0xe8, 0x99, 0x36, 0x00, 0x69, 0xfc, 0xc9, 0xd2, 0xed, 0x9b, 0xc1, 0x1b, 0xf5, 0x98, 0x27, 0xaf, 0x02, 0x30, 0xed, 0x52, 0xed, 0xab, 0x18],
    [0x27, 0xab, 0x13, 0x20, 0x95, 0x3a, 0xe1, 0xad, 0x70, 0xc8, 0xc1, 0x5a, 0x12, 0x53, 0xa0, 0xa8, 0x6f, 0xbc, 0x8a, 0x0a, 0xa3, 0x6a, 0x84, 0x20, 0x72, 0x93, 0xf8, 0xa4, 0x95, 0xff, 0xc4, 0x02],
    [0x4e, 0x14, 0x56, 0x3d, 0xf1, 0x91, 0xa2, 0xa6, 0x5b, 0x4b, 0x37, 0x11, 0x3b, 0x52, 0x30, 0x68, 0x05, 0x55, 0x05, 0x1b, 0x22, 0xd7, 0x4a, 0x8e, 0x1f, 0x1d, 0x70, 0x6f, 0x90, 0xf3, 0x13, 0x3b],
    [0xb3, 0xbb, 0xe4, 0xf9, 0x93, 0xd1, 0x8a, 0x0f, 0x4e, 0xb7, 0xf4, 0x17, 0x4b, 0x1d, 0x85, 0x55, 0xce, 0x33, 0x96, 0x85, 0x5d, 0x04, 0x67, 0x6f, 0x1c, 0xe4, 0xf0, 0x6d, 0xda, 0x07, 0x37, 0x1f],
    [0x4e, 0xf5, 0xbd, 0xe9, 0xc6, 0xf0, 0xd7, 0x6a, 0xeb, 0x9e, 0x27, 0xe9, 0x3f, 0xba, 0x28, 0xc6, 0x79, 0xdf, 0xcb, 0x99, 0x1c, 0xbc, 0xb8, 0x39, 0x5a, 0x2b, 0x57, 0x92, 0x4c, 0xbd, 0x17, 0x0e],
    [0xa3, 0xc0, 0x25, 0x68, 0xac, 0xeb, 0xf5, 0xca, 0x1e, 0xc3, 0x0d, 0x6a, 0x7d, 0x7c, 0xd2, 0x17, 0xa4, 0x7d, 0x6a, 0x1b, 0x83, 0x11, 0xbf, 0x94, 0x62, 0xa5, 0xf9, 0x39, 0xc6, 0xb7, 0x43, 0x07],
    [0x3e, 0xf9, 0xb3, 0x0b, 0xae, 0x61, 0x22, 0xda, 0x16, 0x05, 0xba, 0xd6, 0xec, 0x5d, 0x49, 0xb4, 0x1d, 0x4d, 0x40, 0xca, 0xa9, 0x6c, 0x1c, 0xf6, 0x30, 0x2b, 0x66, 0xc5, 0xd2, 0xd1, 0x0d, 0x39],
    [0x22, 0xae, 0x28, 0x00, 0xcb, 0x93, 0xab, 0xe6, 0x3b, 0x70, 0xc1, 0x72, 0xde, 0x70, 0x36, 0x2d, 0x98, 0x30, 0xe5, 0x38, 0x00, 0x39, 0x88, 0x84, 0xa7, 0xa6, 0x4f, 0xf6, 0x8e, 0xd9, 0x9e, 0x0b],
    [0x18, 0x71, 0x10, 0xd9, 0x26, 0x72, 0xc2, 0x4c, 0xed, 0xb0, 0x97, 0x9c, 0xdf, 0xc9, 0x17, 0xa6, 0x05, 0x3b, 0x31, 0x0d, 0x14, 0x5c, 0x03, 0x1c, 0x72, 0x92, 0xbb, 0x1d, 0x65, 0xb7, 0x66, 0x1b],
    [0x3f, 0x98, 0xad, 0xbe, 0x36, 0x4f, 0x14, 0x8b, 0x0c, 0xc2, 0x04, 0x2c, 0xaf, 0xc6, 0xbe, 0x11, 0x66, 0xfa, 0xe3, 0x90, 0x90, 0xab, 0x4b, 0x35, 0x4b, 0xfb, 0x62, 0x17, 0xb9, 0x64, 0x45, 0x3b],
    [0x63, 0xf8, 0xdb, 0xd1, 0x0d, 0xf9, 0x36, 0xf1, 0x73, 0x49, 0x73, 0xe0, 0xb3, 0xbd, 0x25, 0xf4, 0xed, 0x44, 0x05, 0x66, 0xc9, 0x23, 0x08, 0x59, 0x03, 0xf6, 0x96, 0xbc, 0x63, 0x47, 0xec, 0x0f],
    [0x21, 0x82, 0x16, 0x3e, 0xac, 0x40, 0x61, 0x88, 0x5a, 0x31, 0x35, 0x68, 0x14, 0x8d, 0xfa, 0xe5, 0x64, 0xe4, 0x78, 0x06, 0x6d, 0xcb, 0xe3, 0x89, 0xa0, 0xdd, 0xb1, 0xec, 0xb7, 0xf5, 0xdc, 0x34],
    [0xbd, 0x9d, 0xc0, 0x68, 0x19, 0x18, 0xa3, 0xf3, 0xf9, 0xcd, 0x1f, 0x9e, 0x06, 0xaa, 0x1a, 0xd6, 0x89, 0x27, 0xda, 0x63, 0xac, 0xc1, 0x3b, 0x92, 0xa2, 0x57, 0x8b, 0x27, 0x38, 0xa6, 0xd3, 0x31],
    [0xca, 0x2c, 0xed, 0x95, 0x3b, 0x7f, 0xb9, 0x5e, 0x3b, 0xa9, 0x86, 0x33, 0x3d, 0xa9, 0xe6, 0x9c, 0xd3, 0x55, 0x22, 0x3c, 0x92, 0x97, 0x31, 0x09, 0x4b, 0x6c, 0x21, 0x74, 0xc7, 0x63, 0x8d, 0x2e],
    [0x55, 0x35, 0x4b, 0x96, 0xb5, 0x6f, 0x9e, 0x45, 0xaa, 0xe1, 0xe0, 0x09, 0x4d, 0x71, 0xee, 0x24, 0x8d, 0xab, 0xf6, 0x68, 0x11, 0x77, 0x78, 0xbd, 0xc3, 0xc1, 0x9c, 0xa5, 0x33, 0x1a, 0x4e, 0x1a],
    [0x70, 0x97, 0xb0, 0x4c, 0x2a, 0xa0, 0x45, 0xa0, 0xde, 0xff, 0xca, 0xca, 0x41, 0xc5, 0xac, 0x92, 0xe6, 0x94, 0x46, 0x65, 0x78, 0xf5, 0x90, 0x9e, 0x72, 0xbb, 0x78, 0xd3, 0x33, 0x10, 0xf7, 0x05],
    [0xe8, 0x1d, 0x68, 0x21, 0xff, 0x81, 0x3b, 0xd4, 0x10, 0x86, 0x7a, 0x3f, 0x22, 0xe8, 0xe5, 0xcb, 0x7a, 0xc5, 0x59, 0x9a, 0x61, 0x0a, 0xf5, 0xc3, 0x54, 0xeb, 0x39, 0x28, 0x77, 0x36, 0x2e, 0x01],
    [0x15, 0x7d, 0xe8, 0x56, 0x7f, 0x7c, 0x49, 0x96, 0xb8, 0xc4, 0xfd, 0xc9, 0x49, 0x38, 0xfd, 0x80, 0x8c, 0x3b, 0x2a, 0x5c, 0xcb, 0x79, 0xd1, 0xa6, 0x38, 0x58, 0xad, 0xaa, 0x9a, 0x6d, 0xd8, 0x24],
    [0xfe, 0x1f, 0xce, 0x51, 0xcd, 0x61, 0x20, 0xc1, 0x2c, 0x12, 0x46, 0x95, 0xc4, 0xf9, 0x8b, 0x27, 0x59, 0x18, 0xfc, 0xea, 0xe6, 0xeb, 0x20, 0x98, 0x73, 0xed, 0x73, 0xfe, 0x73, 0x77, 0x5d, 0x0b],
    [0x1f, 0x91, 0x98, 0x29, 0x12, 0x01, 0x26, 0x69, 0xf7, 0x4d, 0x0c, 0xfa, 0x10, 0x30, 0xff, 0x37, 0xb1, 0x52, 0x32, 0x4e, 0x5b, 0x83, 0x46, 0xb3, 0x33, 0x5a, 0x0a, 0xae, 0xb6, 0x3a, 0x0a, 0x2d],
    [0x5d, 0xec, 0x15, 0xf5, 0x2a, 0xf1, 0x7d, 0xa3, 0x93, 0x13, 0x96, 0x18, 0x3c, 0xbb, 0xbf, 0xbe, 0xa7, 0xed, 0x95, 0x07, 0x14, 0x54, 0x0a, 0xec, 0x06, 0xc6, 0x45, 0xc7, 0x54, 0x97, 0x55, 0x22],
    [0xe8, 0xae, 0x2a, 0xd9, 0x1d, 0x46, 0x3b, 0xab, 0x75, 0xee, 0x94, 0x1d, 0x33, 0xcc, 0x58, 0x17, 0xb6, 0x13, 0xc6, 0x3c, 0xda, 0x94, 0x3a, 0x4c, 0x07, 0xf6, 0x00, 0x59, 0x1b, 0x08, 0x8a, 0x25],
    [0xd5, 0x3f, 0xde, 0xe3, 0x71, 0xce, 0xf5, 0x96, 0x76, 0x68, 0x23, 0xf4, 0xa5, 0x18, 0xa5, 0x83, 0xb1, 0x15, 0x82, 0x43, 0xaf, 0xe8, 0x97, 0x00, 0xf0, 0xda, 0x76, 0xda, 0x46, 0xd0, 0x06, 0x0f],
    [0x15, 0xd2, 0x44, 0x4c, 0xef, 0xe7, 0x91, 0x4c, 0x9a, 0x61, 0xe8, 0x29, 0xc7, 0x30, 0xec, 0xeb, 0x21, 0x62, 0x88, 0xfe, 0xe8, 0x25, 0xf6, 0xb3, 0xb6, 0x29, 0x8f, 0x6f, 0x6b, 0x6b, 0xd6, 0x2e],
    [0x4c, 0x57, 0xa6, 0x17, 0xa0, 0xaa, 0x10, 0xea, 0x7a, 0x83, 0xaa, 0x6b, 0x6b, 0x0e, 0xd6, 0x85, 0xb6, 0xa3, 0xd9, 0xe5, 0xb8, 0xfd, 0x14, 0xf5, 0x6c, 0xdc, 0x18, 0x02, 0x1b, 0x12, 0x25, 0x3f],
    [0x3f, 0xd4, 0x91, 0x5c, 0x19, 0xbd, 0x83, 0x1a, 0x79, 0x20, 0xbe, 0x55, 0xd9, 0x69, 0xb2, 0xac, 0x23, 0x35, 0x9e, 0x25, 0x59, 0xda, 0x77, 0xde, 0x23, 0x73, 0xf0, 0x6c, 0xa0, 0x14, 0xba, 0x27],
    [0x87, 0xd0, 0x63, 0xcd, 0x07, 0xee, 0x49, 0x44, 0x22, 0x2b, 0x77, 0x62, 0x84, 0x0e, 0xb9, 0x4c, 0x68, 0x8b, 0xec, 0x74, 0x3f, 0xa8, 0xbd, 0xf7, 0x71, 0x5c, 0x8f, 0xe2, 0x9f, 0x10, 0x4c, 0x2a],
    [0xae, 0x29, 0x35, 0xf1, 0xdf, 0xd8, 0xa2, 0x4a, 0xed, 0x7c, 0x70, 0xdf, 0x7d, 0xe3, 0xa6, 0x68, 0xeb, 0x7a, 0x49, 0xb1, 0x31, 0x98, 0x80, 0xdd, 0xe2, 0xbb, 0xd9, 0x03, 0x1a, 0xe5, 0xd8, 0x2f],
];

/// Sinsemilla Orchard-MerkleCRH domain point (Montgomery limbs).
pub const SINS_MERKLE_Q: ([u64; 4], [u64; 4]) = (
    [0x19b057b69421a6cc, 0x3fba790e8d29ac97, 0x343f8345ab479616, 0x0681ca25530833b9],
    [0x257e08e35c43feb3, 0x978fc1b18ed2f056, 0x5ac828a6169eb13e, 0x3f48081eb7e76209],
);
