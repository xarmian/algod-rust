// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// algod-rust is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with algod-rust.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Merkle array tree implementation matching go-algorand's `crypto/merklearray`.
//!
//! Supports multiple hash functions (SHA-512/256, Sumhash-512) and both
//! regular Merkle trees and vector commitment trees with bit-reversal
//! permutation.
//!
//! References:
//!   - `go-algorand/crypto/merklearray/merkle.go`
//!   - `go-algorand/crypto/merklearray/layer.go`
//!   - `go-algorand/crypto/merklearray/proof.go`
//!   - `go-algorand/crypto/merklearray/vectorCommitmentArray.go`
//!   - `go-algorand/crypto/hashes.go`

use sha2::{Digest as _, Sha512_256};

use crate::sumhash::Sumhash512;

// ── Constants ────────────────────────────────────────────────────────

/// Maximum tree depth for encoded trees.
pub const MAX_ENCODED_TREE_DEPTH: usize = 16;

/// Maximum number of leaves on an encoded tree.
pub const MAX_NUM_LEAVES_ON_ENCODED_TREE: usize = 1 << MAX_ENCODED_TREE_DEPTH;

/// Decode-time allocation bound for `Proof.path` / `SingleLeafProof.path`,
/// matching go-algorand's `crypto/merklearray/proof.go`:
/// `Path []crypto.GenericDigest `codec:"pth,allocbound=MaxNumLeavesOnEncodedTree/2"``.
///
/// This is a hard upper bound on the number of sibling-hash elements a
/// decoded proof may contain — a proof claiming more than this is
/// structurally impossible for any tree bounded by `MAX_ENCODED_TREE_DEPTH`,
/// so it must be rejected before allocating space for it.
pub const MAX_PROOF_PATH_LEN: usize = MAX_NUM_LEAVES_ON_ENCODED_TREE / 2;

/// Decode-time allocation bound for `Tree.levels`, matching go-algorand's
/// `crypto/merklearray/merkle.go`: `Levels []Layer `codec:"lvls,allocbound=MaxEncodedTreeDepth+1"``.
pub const MAX_TREE_LEVELS: usize = MAX_ENCODED_TREE_DEPTH + 1;

/// Decode-time allocation bound for each `Layer` (one level's worth of
/// digests) within a decoded `Tree`, matching go-algorand's
/// `crypto/merklearray/layer.go`: `//msgp:allocbound Layer MaxNumLeavesOnEncodedTree`.
pub const MAX_LAYER_LEN: usize = MAX_NUM_LEAVES_ON_ENCODED_TREE;

/// Decode-time allocation bound for a single `GenericDigest`, matching
/// go-algorand's `crypto/digest.go`: `//msgp:allocbound GenericDigest MaxHashDigestSize`,
/// where `MaxHashDigestSize = SumhashDigestSize` (the largest digest this
/// repo's hash types produce).
pub const MAX_HASH_DIGEST_SIZE: usize = crate::sumhash::SUMHASH512_DIGEST_SIZE;

/// msgp wire-format constants used by the max-size estimators below,
/// matching go-algorand's `github.com/algorand/msgp/msgp` package (`size.go`):
/// worst-case encoded sizes for each wire type.
const MSGP_ARRAY_HEADER_SIZE: usize = 5;
const MSGP_BYTES_PREFIX_SIZE: usize = 5;
const MSGP_UINT8_SIZE: usize = 2;
const MSGP_UINT16_SIZE: usize = 3;

/// Domain separation prefix for Merkle array internal nodes.
const MA_PREFIX: &[u8] = b"MA";

/// Domain separation prefix for vector commitment bottom (padding) leaves.
const MB_PREFIX: &[u8] = b"MB";

// ── HashType / HashFactory ───────────────────────────────────────────

/// Hash function type, matching go-algorand's `crypto.HashType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum HashType {
    /// SHA-512/256 (32-byte output).
    #[default]
    Sha512_256 = 0,
    /// Sumhash-512 (64-byte output).
    Sumhash = 1,
    /// SHA-256 (32-byte output).
    Sha256 = 2,
    /// SHA-512 (64-byte output).
    Sha512 = 3,
}

impl HashType {
    /// Convert from u16, returning None for invalid values.
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::Sha512_256),
            1 => Some(Self::Sumhash),
            2 => Some(Self::Sha256),
            3 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Digest size in bytes for this hash type.
    pub fn digest_size(self) -> usize {
        match self {
            Self::Sha512_256 => 32,
            Self::Sumhash => 64,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    /// Lowercase name for this hash type, matching go-algorand's
    /// `crypto.HashType.String()`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha512_256 => "sha512_256",
            Self::Sumhash => "sumhash",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// Parse a hash type from its lowercase name, matching go-algorand's
    /// `crypto.UnmarshalHashType`.
    pub fn from_name(s: &str) -> Result<Self, MerkleError> {
        match s {
            "sha512_256" => Ok(Self::Sha512_256),
            "sumhash" => Ok(Self::Sumhash),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(MerkleError::UnsupportedHashType(other.to_string())),
        }
    }
}

/// Factory for creating hash instances, matching go-algorand's `crypto.HashFactory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashFactory {
    pub hash_type: HashType,
}

impl HashFactory {
    /// Create a new `HashFactory` with the given hash type.
    pub fn new(hash_type: HashType) -> Self {
        Self { hash_type }
    }

    /// From the wire form; an absent field is go's zero value (`Sha512_256`).
    /// A hash type go does not know is an error, never a default: it must not
    /// pass for an ordinary (if wrong) algorithm choice.
    pub fn from_wire(hf: Option<&algo_types::HashFactory>) -> Result<Self, String> {
        match hf {
            None => Ok(Self::default()),
            Some(h) => HashType::from_u16(h.hash_type)
                .map(Self::new)
                .ok_or_else(|| format!("unrecognized hash algorithm: {}", h.hash_type)),
        }
    }

    /// Compute a domain-separated hash: `H(prefix || data)`.
    pub fn hash_bytes(&self, parts: &[&[u8]]) -> GenericDigest {
        match self.hash_type {
            HashType::Sha512_256 => {
                let mut h = Sha512_256::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            HashType::Sumhash => {
                let mut h = Sumhash512::new();
                for p in parts {
                    h.write(p);
                }
                h.finalize().to_vec()
            }
            HashType::Sha256 => {
                use sha2::Sha256;
                let mut h = Sha256::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            HashType::Sha512 => {
                use sha2::Sha512;
                let mut h = Sha512::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
        }
    }

    /// Returns true if this is the zero/default value (used for omitempty).
    pub fn is_zero(&self) -> bool {
        self.hash_type as u16 == 0
    }

    /// Digest size for this factory's hash type.
    pub fn digest_size(&self) -> usize {
        self.hash_type.digest_size()
    }
}

// ── GenericDigest / Layer ────────────────────────────────────────────

/// A variable-length digest, matching go-algorand's `crypto.GenericDigest`.
pub type GenericDigest = Vec<u8>;

/// A layer of the Merkle tree: a dense array of digests at one level.
pub type Layer = Vec<GenericDigest>;

// ── Hashable / Array traits ──────────────────────────────────────────

/// Something that can be hashed with a domain separation prefix.
/// Matches go-algorand's `crypto.Hashable` interface.
pub trait Hashable {
    /// Returns the domain separation prefix and the data bytes.
    fn to_be_hashed(&self) -> (&[u8], Vec<u8>);
}

/// Interface for providing leaves to the tree builder.
/// Matches go-algorand's `merklearray.Array` interface.
pub trait Array {
    /// Number of elements in the array.
    fn length(&self) -> u64;

    /// Return the hashable element at `pos`.
    fn marshal(&self, pos: u64) -> Result<Box<dyn Hashable>, MerkleError>;
}

/// Compute `H(hashid || data)` using the given factory.
fn generic_hash_obj(factory: &HashFactory, h: &dyn Hashable) -> GenericDigest {
    let (prefix, data) = h.to_be_hashed();
    factory.hash_bytes(&[prefix, &data])
}

// ── Errors ───────────────────────────────────────────────────────────

/// Errors from merkle tree operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    RootMismatch,
    ProvingZeroCommitment,
    ProofIsNil,
    NonEmptyProofForEmptyElements,
    UnexpectedTreeDepth,
    PosOutOfBound {
        pos: u64,
        bound: u64,
    },
    /// An element's index does not fit a tree of `1 << path_len` leaves. go's
    /// `merkleTreeToVectorCommitmentIndex` (`ErrPosOutOfBound`).
    MsbIndexOutOfBound {
        msb_index: u64,
        bound: u64,
    },
    ProofLengthDigestSizeMismatch,
    /// A non-empty proof-path element's length didn't match the proof's own
    /// hash algorithm's digest size, matching go-algorand's
    /// `ErrPathElementSizeMismatch` (`crypto/merklearray/merkle.go`,
    /// `v5.0.1-stable`).
    PathElementSizeMismatch {
        index: usize,
        len: usize,
        digest_size: usize,
    },
    NoMoreSiblingHints,
    LevelBeyondTreeHeight {
        level: u64,
        height: usize,
    },
    InternalError(String),
    ArrayError(String),
    /// A decoded length prefix exceeded the field's allocation bound
    /// (matching go-algorand's msgp `allocbound` decode-time checks).
    /// Rejected before allocating, so a malicious length prefix can't be
    /// used to force a huge allocation from a small message.
    DecodeBoundExceeded {
        field: &'static str,
        len: usize,
        max: usize,
    },
    /// A hash-type name did not match any known `HashType`, matching
    /// go-algorand's `crypto.UnmarshalHashType` error.
    UnsupportedHashType(String),
}

impl std::fmt::Display for MerkleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootMismatch => write!(f, "root mismatch"),
            Self::ProvingZeroCommitment => write!(f, "proving in zero-length commitment"),
            Self::ProofIsNil => write!(f, "proof should not be nil"),
            Self::NonEmptyProofForEmptyElements => {
                write!(f, "non-empty proof for empty set of elements")
            }
            Self::UnexpectedTreeDepth => write!(f, "unexpected tree depth"),
            Self::PosOutOfBound { pos, bound } => {
                write!(f, "pos {pos} out of bound {bound}")
            }
            Self::MsbIndexOutOfBound { msb_index, bound } => {
                write!(
                    f,
                    "msbIndex {msb_index} >= 1^pathLen {bound}: pos out of bound"
                )
            }
            Self::ProofLengthDigestSizeMismatch => {
                write!(f, "proof length and digest size mismatched")
            }
            Self::PathElementSizeMismatch {
                index,
                len,
                digest_size,
            } => {
                write!(
                    f,
                    "proof path element length does not match digest size: path element {index} length {len}, digest size {digest_size}"
                )
            }
            Self::NoMoreSiblingHints => write!(f, "no more sibling hints"),
            Self::LevelBeyondTreeHeight { level, height } => {
                write!(f, "level {level} beyond tree height {height}")
            }
            Self::InternalError(msg) => write!(f, "internal error: {msg}"),
            Self::ArrayError(msg) => write!(f, "array error: {msg}"),
            Self::DecodeBoundExceeded { field, len, max } => write!(
                f,
                "decoded length {len} for field {field} exceeds allocation bound {max}"
            ),
            Self::UnsupportedHashType(name) => write!(f, "HashType not supported: {name}"),
        }
    }
}

impl std::error::Error for MerkleError {}

// ── Proof / SingleLeafProof ──────────────────────────────────────────

/// Merkle inclusion proof.
///
/// Serialized with msgpack field ordering: `hsh`, `pth`, `td` (alphabetical).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proof {
    /// Verification path (sibling hashes).
    pub path: Vec<GenericDigest>,
    /// Hash factory used by the tree.
    pub hash_factory: HashFactory,
    /// Depth of the tree (number of edges from root to leaf).
    pub tree_depth: u8,
}

impl Proof {
    /// From the wire form; an absent proof is go's zero value.
    pub fn from_wire(p: Option<&algo_types::MerkleProof>) -> Result<Self, String> {
        let Some(p) = p else {
            return Ok(Self::default());
        };
        let path = p.path.iter().flatten();
        Ok(Self {
            path: path
                .map(|e| e.as_ref().map(|b| b.to_vec()).unwrap_or_default())
                .collect(),
            hash_factory: HashFactory::from_wire(p.hash_factory.as_ref())?,
            tree_depth: p.tree_depth,
        })
    }
}

/// Single-leaf proof — wraps a `Proof` for a single element.
///
/// Serialized identically to `Proof` (Go embeds Proof in SingleLeafProof).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SingleLeafProof {
    pub proof: Proof,
}

impl SingleLeafProof {
    /// Serialize the proof into a fixed-length byte representation.
    ///
    /// Format: 1 byte tree_depth + (MAX_ENCODED_TREE_DEPTH * digest_size) bytes.
    /// Leading zeros fill unused proof positions.
    pub fn get_fixed_length_hashable_representation(&self) -> Vec<u8> {
        let digest_size = self.proof.hash_factory.digest_size();
        let mut bin = Vec::with_capacity(1 + MAX_ENCODED_TREE_DEPTH * digest_size);

        bin.push(self.proof.tree_depth);

        let zero_digest = vec![0u8; digest_size];

        // Leading zeros for unused depth positions.
        for _ in 0..(MAX_ENCODED_TREE_DEPTH as u8 - self.proof.tree_depth) {
            bin.extend_from_slice(&zero_digest);
        }

        // Proof path elements.
        for i in 0..self.proof.tree_depth as usize {
            if i < self.proof.path.len() && !self.proof.path[i].is_empty() {
                bin.extend_from_slice(&self.proof.path[i]);
            } else {
                bin.extend_from_slice(&zero_digest);
            }
        }

        bin
    }

    /// Concatenate the verification path into a single byte slice.
    ///
    /// This converts an empty element in the path (occurring when the tree
    /// is not a full tree) into a sequence of zero bytes, matching
    /// go-algorand's `SingleLeafProof.GetConcatenatedProof`.
    pub fn get_concatenated_proof(&self) -> Vec<u8> {
        let digest_size = self.proof.hash_factory.digest_size();
        let mut result = vec![0u8; digest_size * self.proof.tree_depth as usize];
        for i in 0..self.proof.tree_depth as usize {
            if i < self.proof.path.len() && !self.proof.path[i].is_empty() {
                let start = i * digest_size;
                result[start..start + digest_size].copy_from_slice(&self.proof.path[i]);
            }
        }
        result
    }
}

/// Reconstruct a `SingleLeafProof` from a hash-type name and a concatenated
/// proof buffer (as produced by [`SingleLeafProof::get_concatenated_proof`]).
///
/// Matches go-algorand's `crypto/merklearray/proof.go`'s
/// `ProofDataToSingleLeafProof`. Returns
/// `MerkleError::ProofLengthDigestSizeMismatch` if `proof_bytes`'s length is
/// not a multiple of the hash type's digest size.
pub fn proof_data_to_single_leaf_proof(
    hash_type_name: &str,
    mut proof_bytes: &[u8],
) -> Result<SingleLeafProof, MerkleError> {
    let hash_type = HashType::from_name(hash_type_name)?;
    let hash_factory = HashFactory::new(hash_type);
    let digest_size = hash_factory.digest_size();

    if !proof_bytes.len().is_multiple_of(digest_size) {
        return Err(MerkleError::ProofLengthDigestSizeMismatch);
    }

    let mut path = Vec::new();
    let mut tree_depth: u8 = 0;
    while !proof_bytes.is_empty() {
        let (chunk, rest) = proof_bytes.split_at(digest_size);
        path.push(chunk.to_vec());
        proof_bytes = rest;
        // Matches Go's `proof.TreeDepth++` on a uint8: wraps rather than
        // panics if somehow handed more than 255 digest-sized chunks.
        tree_depth = tree_depth.wrapping_add(1);
    }

    Ok(SingleLeafProof {
        proof: Proof {
            path,
            hash_factory,
            tree_depth,
        },
    })
}

/// Maximum msgp-encoded size of a `GenericDigest`, matching go-algorand's
/// `crypto.GenericDigestMaxSize()`.
pub fn generic_digest_max_size() -> usize {
    MSGP_BYTES_PREFIX_SIZE + MAX_HASH_DIGEST_SIZE
}

/// Maximum msgp-encoded size of a `HashFactory`, matching go-algorand's
/// `crypto.HashFactoryMaxSize()`.
pub fn hash_factory_max_size() -> usize {
    1 + 2 + MSGP_UINT16_SIZE
}

/// Maximum msgp-encoded size of a `Proof` struct whose `path` contains `n`
/// digests, matching go-algorand's `crypto/merklearray/proof.go`'s
/// `ProofMaxSizeByElements`. This is necessary because the struct's
/// allocbounds are theoretical bounds, but individual message types (e.g.
/// state-proof signature parts) have smaller valid bounds.
pub fn proof_max_size_by_elements(n: usize) -> usize {
    let mut s = 1 + 4;
    // Calculating size of slice: Proof.path
    s += MSGP_ARRAY_HEADER_SIZE + n * generic_digest_max_size();
    s += 4 + hash_factory_max_size() + 3 + MSGP_UINT8_SIZE;
    s
}

/// Maximum msgp-encoded size of a `Proof`, matching go-algorand's
/// auto-generated `ProofMaxSize()` (`crypto/merklearray/msgp_gen.go`), which
/// bounds `Proof.path` at `MaxNumLeavesOnEncodedTree/2` elements.
pub fn proof_max_size() -> usize {
    proof_max_size_by_elements(MAX_PROOF_PATH_LEN)
}

// ── Tree ─────────────────────────────────────────────────────────────

/// A Merkle tree, stored as layers of digests bottom-up.
///
/// Serialized with msgpack field ordering: `hsh`, `lvls`, `nl`, `vc` (alphabetical).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    /// Layers of the tree. `levels[0]` = leaves, `levels[len-1]` = root.
    pub levels: Vec<Layer>,
    /// Number of elements in the original array (before VC padding).
    pub num_of_elements: u64,
    /// Hash factory used for this tree.
    pub hash: HashFactory,
    /// Whether this tree was built as a vector commitment.
    pub is_vector_commitment: bool,
}

impl Tree {
    /// Return the root hash. Empty tree returns an empty digest.
    pub fn root(&self) -> GenericDigest {
        if self.levels.is_empty() {
            return Vec::new();
        }
        self.levels.last().unwrap()[0].clone()
    }

    /// Generate a proof for a single leaf at `idx`.
    pub fn prove_single_leaf(&self, idx: u64) -> Result<SingleLeafProof, MerkleError> {
        let proof = self.prove(&[idx])?;
        Ok(SingleLeafProof { proof })
    }

    /// Generate a proof for a set of leaf positions.
    pub fn prove(&self, idxs: &[u64]) -> Result<Proof, MerkleError> {
        if idxs.is_empty() {
            return self.create_empty_proof();
        }

        if self.num_of_elements == 0 {
            return Err(MerkleError::ProvingZeroCommitment);
        }

        // Verify all positions are in range.
        for &idx in idxs {
            if idx >= self.num_of_elements {
                return Err(MerkleError::PosOutOfBound {
                    pos: idx,
                    bound: self.num_of_elements,
                });
            }
        }

        let mut sorted_idxs: Vec<u64> = if self.is_vector_commitment {
            self.convert_leaves_indexes(idxs)?
        } else {
            idxs.to_vec()
        };

        sorted_idxs.sort_unstable();
        self.create_proof(&sorted_idxs)
    }

    fn convert_leaves_indexes(&self, idxs: &[u64]) -> Result<Vec<u64>, MerkleError> {
        let depth = (self.levels.len() - 1) as u8;
        let mut vc_idxs = Vec::with_capacity(idxs.len());
        for &idx in idxs {
            vc_idxs.push(merkle_tree_to_vector_commitment_index(idx, depth)?);
        }
        Ok(vc_idxs)
    }

    fn create_empty_proof(&self) -> Result<Proof, MerkleError> {
        let tree_depth = if self.levels.is_empty() {
            0
        } else {
            (self.levels.len() - 1) as u8
        };
        Ok(Proof {
            path: Vec::new(),
            hash_factory: self.hash,
            tree_depth,
        })
    }

    fn create_proof(&self, idxs: &[u64]) -> Result<Proof, MerkleError> {
        // Build initial partial layer from sorted, deduplicated indices.
        let mut pl: Vec<LayerItem> = Vec::with_capacity(idxs.len());
        for &pos in idxs {
            if !pl.is_empty() && pl.last().unwrap().pos == pos {
                continue; // skip duplicates
            }
            pl.push(LayerItem {
                pos,
                hash: self.levels[0][pos as usize].clone(),
            });
        }

        let mut hints: Vec<GenericDigest> = Vec::new();
        let digest_size = self.hash.digest_size();

        for l in 0..(self.levels.len() - 1) as u64 {
            pl = partial_layer_up(
                pl,
                &mut SiblingsProve {
                    tree: self,
                    hints: &mut hints,
                },
                l,
                false, // doHash=false during proof generation (Go: validateProof=false)
                &self.hash,
                digest_size,
            )?;
        }

        if pl.len() != 1 {
            return Err(MerkleError::InternalError(format!(
                "partial layer produced {} hashes",
                pl.len()
            )));
        }

        Ok(Proof {
            path: hints,
            hash_factory: self.hash,
            tree_depth: (self.levels.len() - 1) as u8,
        })
    }

    fn build_layers(&mut self, leaves: Layer) {
        if leaves.is_empty() {
            return;
        }
        self.levels = vec![leaves];
        while self.levels.last().unwrap().len() > 1 {
            self.build_next_layer();
        }
    }

    fn build_next_layer(&mut self) {
        let top = self.levels.last().unwrap();
        let n = top.len();
        let new_len = n.div_ceil(2);
        let mut new_layer = Vec::with_capacity(new_len);
        let digest_size = self.hash.digest_size();

        let mut i = 0;
        while i < n {
            let left = &top[i];
            let right = if i + 1 < n {
                &top[i + 1]
            } else {
                // Missing child: zero bytes of digest_size length
                &vec![0u8; 0] // placeholder, handled below
            };

            // Build the pair hash: H("MA" || left_padded || right_padded)
            let mut buf = Vec::with_capacity(2 * digest_size);
            // Left child, padded to digest_size
            buf.extend_from_slice(left);
            if left.len() < digest_size {
                buf.resize(digest_size, 0);
            }
            // Right child, padded to digest_size
            if i + 1 < n {
                buf.extend_from_slice(right);
                if right.len() < digest_size {
                    buf.resize(2 * digest_size, 0);
                }
            } else {
                buf.resize(2 * digest_size, 0);
            }

            let hash = self.hash.hash_bytes(&[MA_PREFIX, &buf]);
            new_layer.push(hash);

            i += 2;
        }

        self.levels.push(new_layer);
    }
}

/// Build a Merkle tree from an array of hashable elements.
pub fn build(array: &dyn Array, factory: HashFactory) -> Result<Tree, MerkleError> {
    let array_len = array.length();
    let mut leaves = Vec::with_capacity(array_len as usize);

    for i in 0..array_len {
        let elem = array
            .marshal(i)
            .map_err(|e| MerkleError::ArrayError(e.to_string()))?;
        let hash = generic_hash_obj(&factory, elem.as_ref());
        leaves.push(hash);
    }

    let mut tree = Tree {
        levels: Vec::new(),
        num_of_elements: array_len,
        hash: factory,
        is_vector_commitment: false,
    };

    tree.build_layers(leaves);
    Ok(tree)
}

/// Build a vector commitment tree from an array.
///
/// The tree is padded to the next power of 2, and leaves are placed at
/// bit-reversed indices. This provides position binding.
pub fn build_vector_commitment_tree(
    array: &dyn Array,
    factory: HashFactory,
) -> Result<Tree, MerkleError> {
    let vc_array = VectorCommitmentArray::new(array);
    let mut tree = build(&vc_array, factory)?;
    tree.is_vector_commitment = true;
    tree.num_of_elements = array.length();
    Ok(tree)
}

// ── Vector commitment array ──────────────────────────────────────────

/// Bottom element for padding in vector commitment trees.
/// Hashes to `H("MB")`.
struct BottomElement;

impl Hashable for BottomElement {
    fn to_be_hashed(&self) -> (&[u8], Vec<u8>) {
        (MB_PREFIX, Vec::new())
    }
}

/// Wrapper that pads an array to the next power of 2 and applies
/// bit-reversal permutation to indices.
struct VectorCommitmentArray<'a> {
    inner: &'a dyn Array,
    path_len: u8,
    padded_len: u64,
}

impl<'a> VectorCommitmentArray<'a> {
    fn new(inner: &'a dyn Array) -> Self {
        let array_len = inner.length();
        if array_len <= 1 {
            return Self {
                inner,
                path_len: 1,
                padded_len: 1,
            };
        }

        let path = 64 - (array_len - 1).leading_zeros(); // bits.Len64(arrayLen-1)
        let full_size = 1u64 << path;
        Self {
            inner,
            path_len: path as u8,
            padded_len: full_size,
        }
    }
}

impl<'a> Array for VectorCommitmentArray<'a> {
    fn length(&self) -> u64 {
        self.padded_len
    }

    fn marshal(&self, pos: u64) -> Result<Box<dyn Hashable>, MerkleError> {
        let lsb_index = merkle_tree_to_vector_commitment_index(pos, self.path_len)?;
        if lsb_index >= self.padded_len {
            return Err(MerkleError::PosOutOfBound {
                pos,
                bound: self.padded_len,
            });
        }

        if lsb_index < self.inner.length() {
            self.inner.marshal(lsb_index)
        } else {
            Ok(Box::new(BottomElement))
        }
    }
}

/// Translate a Merkle tree index to a vector commitment index via bit reversal.
///
/// `path_len` is the depth of the tree.
pub fn merkle_tree_to_vector_commitment_index(
    msb_index: u64,
    path_len: u8,
) -> Result<u64, MerkleError> {
    if path_len == 0 {
        // Tree depth 0 means only index 0 is valid.
        if msb_index != 0 {
            return Err(MerkleError::MsbIndexOutOfBound {
                msb_index,
                bound: 1,
            });
        }
        return Ok(0);
    }
    if msb_index >= (1u64 << path_len) {
        return Err(MerkleError::MsbIndexOutOfBound {
            msb_index,
            bound: 1u64 << path_len,
        });
    }
    Ok(msb_index.reverse_bits() >> (64 - path_len))
}

// ── Verification ─────────────────────────────────────────────────────

/// Verify a Merkle proof against a root hash.
pub fn verify(
    root: &GenericDigest,
    elems: &[(u64, &dyn Hashable)],
    proof: &Proof,
) -> Result<(), MerkleError> {
    if elems.is_empty() {
        if !proof.path.is_empty() {
            return Err(MerkleError::NonEmptyProofForEmptyElements);
        }
        return Ok(());
    }

    let digest_size = proof.hash_factory.digest_size();

    // Hash all leaf elements.
    let mut hashed_leaves: Vec<(u64, GenericDigest)> = Vec::with_capacity(elems.len());
    for &(pos, elem) in elems {
        if pos >= (1u64 << proof.tree_depth) {
            return Err(MerkleError::PosOutOfBound {
                pos,
                bound: 1u64 << proof.tree_depth,
            });
        }
        let hash = generic_hash_obj(&proof.hash_factory, elem);
        hashed_leaves.push((pos, hash));
    }

    // Build sorted partial layer.
    hashed_leaves.sort_by_key(|(pos, _)| *pos);
    let pl: Vec<LayerItem> = hashed_leaves
        .into_iter()
        .map(|(pos, hash)| LayerItem { pos, hash })
        .collect();

    verify_path(root, proof, pl, digest_size)
}

/// Verify a vector commitment proof against a root hash.
pub fn verify_vector_commitment(
    root: &GenericDigest,
    elems: &[(u64, &dyn Hashable)],
    proof: &Proof,
) -> Result<(), MerkleError> {
    // Convert indices using bit reversal.
    let mut converted: Vec<(u64, &dyn Hashable)> = Vec::with_capacity(elems.len());
    for &(idx, elem) in elems {
        let vc_idx = merkle_tree_to_vector_commitment_index(idx, proof.tree_depth)?;
        converted.push((vc_idx, elem));
    }
    verify(root, &converted, proof)
}

fn verify_path(
    root: &GenericDigest,
    proof: &Proof,
    mut pl: Vec<LayerItem>,
    digest_size: usize,
) -> Result<(), MerkleError> {
    // Empty elements represent missing siblings; every present sibling must
    // be exactly one complete digest of the proof's own hash algorithm.
    // Matches go-algorand's `v5.0.1-stable` `verifyPath` fix
    // (`crypto/merklearray/merkle.go`, `ErrPathElementSizeMismatch`): before
    // this check existed, a wrong-sized hint was silently zero-padded or
    // truncated by `partial_layer_up` instead of being rejected, letting a
    // proof substitute a differently-sized (and differently-algorithmed)
    // hash into the tree without failing verification.
    for (i, hint) in proof.path.iter().enumerate() {
        if !hint.is_empty() && hint.len() != digest_size {
            return Err(MerkleError::PathElementSizeMismatch {
                index: i,
                len: hint.len(),
                digest_size,
            });
        }
    }

    let mut hint_idx = 0;

    let mut l = 0u64;
    while hint_idx < proof.path.len() || pl.len() > 1 {
        pl = partial_layer_up(
            pl,
            &mut SiblingsVerify {
                hints: &proof.path,
                hint_idx: &mut hint_idx,
            },
            l,
            true,
            &proof.hash_factory,
            digest_size,
        )?;
        l += 1;
    }

    inspect_root(root, &pl)
}

fn inspect_root(root: &GenericDigest, pl: &[LayerItem]) -> Result<(), MerkleError> {
    if pl.is_empty() {
        return Err(MerkleError::InternalError(
            "empty partial layer".to_string(),
        ));
    }
    let computed = &pl[0];
    if computed.pos != 0 || computed.hash != *root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

// ── Partial layer / siblings ─────────────────────────────────────────

#[derive(Clone)]
struct LayerItem {
    pos: u64,
    hash: GenericDigest,
}

/// Trait for getting sibling hashes (either from tree during prove, or
/// from proof hints during verify).
trait Siblings {
    fn get(&mut self, level: u64, pos: u64) -> Result<GenericDigest, MerkleError>;
}

/// Siblings implementation that reads from the tree (used during proof generation).
struct SiblingsProve<'a> {
    tree: &'a Tree,
    hints: &'a mut Vec<GenericDigest>,
}

impl<'a> Siblings for SiblingsProve<'a> {
    fn get(&mut self, level: u64, pos: u64) -> Result<GenericDigest, MerkleError> {
        if level >= self.tree.levels.len() as u64 {
            return Err(MerkleError::LevelBeyondTreeHeight {
                level,
                height: self.tree.levels.len(),
            });
        }

        let layer = &self.tree.levels[level as usize];
        let result = if (pos as usize) < layer.len() {
            layer[pos as usize].clone()
        } else {
            Vec::new()
        };

        self.hints.push(result.clone());
        Ok(result)
    }
}

/// Siblings implementation that reads from proof hints (used during verification).
struct SiblingsVerify<'a> {
    hints: &'a [GenericDigest],
    hint_idx: &'a mut usize,
}

impl<'a> Siblings for SiblingsVerify<'a> {
    fn get(&mut self, _level: u64, _pos: u64) -> Result<GenericDigest, MerkleError> {
        if *self.hint_idx >= self.hints.len() {
            return Err(MerkleError::NoMoreSiblingHints);
        }
        let result = self.hints[*self.hint_idx].clone();
        *self.hint_idx += 1;
        Ok(result)
    }
}

/// Move a partial layer one level up in the tree.
fn partial_layer_up(
    pl: Vec<LayerItem>,
    siblings: &mut dyn Siblings,
    level: u64,
    do_hash: bool,
    factory: &HashFactory,
    digest_size: usize,
) -> Result<Vec<LayerItem>, MerkleError> {
    let mut result = Vec::new();
    let mut i = 0;

    while i < pl.len() {
        let pos = pl[i].pos;
        let pos_hash = pl[i].hash.clone();

        let sibling_pos = pos ^ 1;
        let sibling_hash;

        if i + 1 < pl.len() && pl[i + 1].pos == sibling_pos {
            // Sibling is in the partial layer.
            sibling_hash = pl[i + 1].hash.clone();
            i += 1;
        } else {
            // Get sibling from tree or proof.
            sibling_hash = siblings.get(level, sibling_pos)?;
        }

        let next_pos = pos / 2;
        let next_hash = if do_hash {
            let (left, right) = if pos & 1 == 0 {
                (&pos_hash, &sibling_hash)
            } else {
                (&sibling_hash, &pos_hash)
            };

            factory.hash_bytes(&[MA_PREFIX, &pair_to_be_hashed(left, right, digest_size)])
        } else {
            Vec::new()
        };

        result.push(LayerItem {
            pos: next_pos,
            hash: next_hash,
        });

        i += 1;
    }

    Ok(result)
}

/// Build the fixed-width hash input for an internal Merkle node from its two
/// children, matching go-algorand's `crypto/merklearray/layer.go`'s
/// `pair.ToBeHashed()`.
///
/// Each child is copied into its own `digest_size`-wide slot in the output
/// buffer, rather than being appended at a variable offset determined by its
/// own length. Before go-algorand's `v5.0.1-stable` fix
/// (`9d20718f964d7c1ccbd19b01c9a3fe85df5eeaeb`), the buggy version built this
/// buffer as `buf[:len(left)] = left; buf[len(left):] = right`: an
/// oversized/mismatched-length `left` (already supposed to be rejected by
/// the path-element size check in [`verify_path`], but this function must
/// also be safe on its own) would shift or overwrite `right`'s bytes instead
/// of leaving them in the second slot — silently erasing the sibling from
/// the hash input. Using fixed slots here means a wrong-sized child can only
/// ever be truncated or zero-padded within its own slot, never spill into
/// the other child's.
fn pair_to_be_hashed(left: &[u8], right: &[u8], digest_size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; 2 * digest_size];
    let l_len = left.len().min(digest_size);
    buf[..l_len].copy_from_slice(&left[..l_len]);
    let r_len = right.len().min(digest_size);
    buf[digest_size..digest_size + r_len].copy_from_slice(&right[..r_len]);
    buf
}

// ── Canonical msgpack serialization ──────────────────────────────────

impl HashFactory {
    /// Encode to canonical msgpack matching Go's field ordering.
    ///
    /// Go serialization: map with key `"t"` => uint16, omitempty.
    pub fn encode_msgpack(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        if self.is_zero() {
            // Empty map.
            buf.push(0x80);
        } else {
            // 1-element map.
            buf.push(0x81);
            // Key: "t"
            rmp::encode::write_str(&mut buf, "t").unwrap();
            // Value: uint16
            rmp::encode::write_uint(&mut buf, self.hash_type as u64).unwrap();
        }
        buf
    }

    /// Decode from canonical msgpack.
    pub fn decode_msgpack(data: &[u8]) -> Result<(Self, usize), MerkleError> {
        let mut offset = 0;

        let (map_len, bytes_read) = read_map_header(data)
            .map_err(|e| MerkleError::InternalError(format!("HashFactory decode: {e}")))?;
        offset += bytes_read;

        let mut hash_type = HashType::Sha512_256;

        for _ in 0..map_len {
            let (key, bytes_read) = read_str(&data[offset..])
                .map_err(|e| MerkleError::InternalError(format!("HashFactory key: {e}")))?;
            offset += bytes_read;

            match key.as_str() {
                "t" => {
                    let (val, bytes_read) = read_u16(&data[offset..]).map_err(|e| {
                        MerkleError::InternalError(format!("HashFactory value: {e}"))
                    })?;
                    offset += bytes_read;
                    hash_type = HashType::from_u16(val).ok_or_else(|| {
                        MerkleError::InternalError(format!("unknown hash type: {val}"))
                    })?;
                }
                other => {
                    return Err(MerkleError::InternalError(format!(
                        "unknown HashFactory field: {other}"
                    )));
                }
            }
        }

        Ok((Self { hash_type }, offset))
    }
}

impl Proof {
    /// Encode to canonical msgpack matching Go's field ordering.
    ///
    /// Fields (alphabetical, omitempty): `hsh`, `pth`, `td`.
    pub fn encode_msgpack(&self) -> Vec<u8> {
        let mut buf = Vec::new();

        // Count non-empty fields.
        let mut count = 0u8;
        let has_hsh = !self.hash_factory.is_zero();
        let has_pth = !self.path.is_empty();
        let has_td = self.tree_depth != 0;
        if has_hsh {
            count += 1;
        }
        if has_pth {
            count += 1;
        }
        if has_td {
            count += 1;
        }

        // Map header.
        buf.push(0x80 | count);

        if has_hsh {
            rmp::encode::write_str(&mut buf, "hsh").unwrap();
            buf.extend_from_slice(&self.hash_factory.encode_msgpack());
        }

        if has_pth {
            rmp::encode::write_str(&mut buf, "pth").unwrap();
            rmp::encode::write_array_len(&mut buf, self.path.len() as u32).unwrap();
            for digest in &self.path {
                encode_generic_digest(&mut buf, digest);
            }
        }

        if has_td {
            rmp::encode::write_str(&mut buf, "td").unwrap();
            rmp::encode::write_uint(&mut buf, self.tree_depth as u64).unwrap();
        }

        buf
    }
}

impl SingleLeafProof {
    /// Encode to canonical msgpack (same as Proof — Go embeds Proof).
    pub fn encode_msgpack(&self) -> Vec<u8> {
        self.proof.encode_msgpack()
    }
}

impl Tree {
    /// Encode to canonical msgpack matching Go's field ordering.
    ///
    /// Fields (alphabetical, omitempty): `hsh`, `lvls`, `nl`, `vc`.
    pub fn encode_msgpack(&self) -> Vec<u8> {
        let mut buf = Vec::new();

        let has_hsh = !self.hash.is_zero();
        let has_lvls = !self.levels.is_empty();
        let has_nl = self.num_of_elements != 0;
        let has_vc = self.is_vector_commitment;

        let mut count = 0u8;
        if has_hsh {
            count += 1;
        }
        if has_lvls {
            count += 1;
        }
        if has_nl {
            count += 1;
        }
        if has_vc {
            count += 1;
        }

        buf.push(0x80 | count);

        if has_hsh {
            rmp::encode::write_str(&mut buf, "hsh").unwrap();
            buf.extend_from_slice(&self.hash.encode_msgpack());
        }

        if has_lvls {
            rmp::encode::write_str(&mut buf, "lvls").unwrap();
            rmp::encode::write_array_len(&mut buf, self.levels.len() as u32).unwrap();
            for layer in &self.levels {
                rmp::encode::write_array_len(&mut buf, layer.len() as u32).unwrap();
                for digest in layer {
                    encode_generic_digest(&mut buf, digest);
                }
            }
        }

        if has_nl {
            rmp::encode::write_str(&mut buf, "nl").unwrap();
            rmp::encode::write_uint(&mut buf, self.num_of_elements).unwrap();
        }

        if has_vc {
            rmp::encode::write_str(&mut buf, "vc").unwrap();
            rmp::encode::write_bool(&mut buf, self.is_vector_commitment).unwrap();
        }

        buf
    }
}

/// Encode a GenericDigest (byte slice) as msgpack bin.
fn encode_generic_digest(buf: &mut Vec<u8>, digest: &GenericDigest) {
    if digest.is_empty() {
        // Go encodes empty/nil GenericDigest as nil.
        buf.push(0xc0);
    } else {
        rmp::encode::write_bin(buf, digest).unwrap();
    }
}

// ── Msgpack decoding helpers ─────────────────────────────────────────

fn read_map_header(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    if b & 0x80 == 0x80 && b & 0xf0 == 0x80 {
        // fixmap
        Ok(((b & 0x0f) as usize, 1))
    } else {
        Err(format!("expected map header, got 0x{b:02x}"))
    }
}

fn read_str(data: &[u8]) -> Result<(String, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    if b & 0xe0 == 0xa0 {
        // fixstr
        let len = (b & 0x1f) as usize;
        if data.len() < 1 + len {
            return Err("str truncated".into());
        }
        let s = std::str::from_utf8(&data[1..1 + len])
            .map_err(|e| format!("invalid utf8: {e}"))?
            .to_string();
        Ok((s, 1 + len))
    } else {
        Err(format!("expected fixstr, got 0x{b:02x}"))
    }
}

fn read_u16(data: &[u8]) -> Result<(u16, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    match b {
        // positive fixint
        0x00..=0x7f => Ok((b as u16, 1)),
        // uint8
        0xcc => {
            if data.len() < 2 {
                return Err("u8 truncated".into());
            }
            Ok((data[1] as u16, 2))
        }
        // uint16
        0xcd => {
            if data.len() < 3 {
                return Err("u16 truncated".into());
            }
            Ok((u16::from_be_bytes([data[1], data[2]]), 3))
        }
        _ => Err(format!("expected uint, got 0x{b:02x}")),
    }
}

impl Proof {
    /// Decode from canonical msgpack.
    ///
    /// Returns (Proof, bytes_consumed).
    pub fn decode_msgpack(data: &[u8]) -> Result<(Self, usize), MerkleError> {
        let mut offset = 0;

        let (map_len, bytes_read) = read_map_header(data)
            .map_err(|e| MerkleError::InternalError(format!("Proof map header: {e}")))?;
        offset += bytes_read;

        let mut proof = Proof::default();

        for _ in 0..map_len {
            let (key, bytes_read) = read_str(&data[offset..])
                .map_err(|e| MerkleError::InternalError(format!("Proof key: {e}")))?;
            offset += bytes_read;

            match key.as_str() {
                "hsh" => {
                    let (hf, bytes_read) = HashFactory::decode_msgpack(&data[offset..])?;
                    proof.hash_factory = hf;
                    offset += bytes_read;
                }
                "pth" => {
                    let (arr_len, bytes_read) = read_array_header(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Proof pth: {e}")))?;
                    offset += bytes_read;
                    if arr_len > MAX_PROOF_PATH_LEN {
                        return Err(MerkleError::DecodeBoundExceeded {
                            field: "Proof.path",
                            len: arr_len,
                            max: MAX_PROOF_PATH_LEN,
                        });
                    }
                    let mut path = Vec::with_capacity(arr_len);
                    for _ in 0..arr_len {
                        let (digest, bytes_read) =
                            read_bin_or_nil(&data[offset..]).map_err(|e| {
                                MerkleError::InternalError(format!("Proof pth elem: {e}"))
                            })?;
                        offset += bytes_read;
                        path.push(digest);
                    }
                    proof.path = path;
                }
                "td" => {
                    let (val, bytes_read) = read_u8(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Proof td: {e}")))?;
                    proof.tree_depth = val;
                    offset += bytes_read;
                }
                _ => {
                    let bytes_read = skip_msgpack_value(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Proof skip: {e}")))?;
                    offset += bytes_read;
                }
            }
        }

        Ok((proof, offset))
    }
}

impl SingleLeafProof {
    /// Decode from canonical msgpack (same layout as Proof — Go embeds Proof).
    pub fn decode_msgpack(data: &[u8]) -> Result<(Self, usize), MerkleError> {
        let (proof, consumed) = Proof::decode_msgpack(data)?;
        Ok((SingleLeafProof { proof }, consumed))
    }
}

impl Tree {
    /// Decode from canonical msgpack.
    ///
    /// Returns (Tree, bytes_consumed).
    pub fn decode_msgpack(data: &[u8]) -> Result<(Self, usize), MerkleError> {
        let mut offset = 0;

        let (map_len, bytes_read) = read_map_header(data)
            .map_err(|e| MerkleError::InternalError(format!("Tree map header: {e}")))?;
        offset += bytes_read;

        let mut tree = Tree::default();

        for _ in 0..map_len {
            let (key, bytes_read) = read_str(&data[offset..])
                .map_err(|e| MerkleError::InternalError(format!("Tree key: {e}")))?;
            offset += bytes_read;

            match key.as_str() {
                "hsh" => {
                    let (hf, bytes_read) = HashFactory::decode_msgpack(&data[offset..])?;
                    tree.hash = hf;
                    offset += bytes_read;
                }
                "lvls" => {
                    let (arr_len, bytes_read) = read_array_header(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Tree lvls: {e}")))?;
                    offset += bytes_read;
                    if arr_len > MAX_TREE_LEVELS {
                        return Err(MerkleError::DecodeBoundExceeded {
                            field: "Tree.levels",
                            len: arr_len,
                            max: MAX_TREE_LEVELS,
                        });
                    }
                    let mut levels = Vec::with_capacity(arr_len);
                    for _ in 0..arr_len {
                        let (inner_len, bytes_read) = read_array_header(&data[offset..])
                            .map_err(|e| MerkleError::InternalError(format!("Tree layer: {e}")))?;
                        offset += bytes_read;
                        if inner_len > MAX_LAYER_LEN {
                            return Err(MerkleError::DecodeBoundExceeded {
                                field: "Tree.levels[].layer",
                                len: inner_len,
                                max: MAX_LAYER_LEN,
                            });
                        }
                        let mut layer = Vec::with_capacity(inner_len);
                        for _ in 0..inner_len {
                            let (digest, bytes_read) =
                                read_bin_or_nil(&data[offset..]).map_err(|e| {
                                    MerkleError::InternalError(format!("Tree digest: {e}"))
                                })?;
                            offset += bytes_read;
                            layer.push(digest);
                        }
                        levels.push(layer);
                    }
                    tree.levels = levels;
                }
                "nl" => {
                    let (val, bytes_read) = read_u64(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Tree nl: {e}")))?;
                    tree.num_of_elements = val;
                    offset += bytes_read;
                }
                "vc" => {
                    let (val, bytes_read) = read_bool(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Tree vc: {e}")))?;
                    tree.is_vector_commitment = val;
                    offset += bytes_read;
                }
                _ => {
                    let bytes_read = skip_msgpack_value(&data[offset..])
                        .map_err(|e| MerkleError::InternalError(format!("Tree skip: {e}")))?;
                    offset += bytes_read;
                }
            }
        }

        Ok((tree, offset))
    }
}

// ── Additional msgpack reading helpers ───────────────────────────────

fn read_array_header(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    if b & 0xf0 == 0x90 {
        // fixarray
        Ok(((b & 0x0f) as usize, 1))
    } else if b == 0xdc {
        // array16
        if data.len() < 3 {
            return Err("array16 truncated".into());
        }
        Ok((u16::from_be_bytes([data[1], data[2]]) as usize, 3))
    } else if b == 0xdd {
        // array32
        if data.len() < 5 {
            return Err("array32 truncated".into());
        }
        Ok((
            u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize,
            5,
        ))
    } else if b == 0xc0 {
        // nil => empty array
        Ok((0, 1))
    } else {
        Err(format!("expected array header, got 0x{b:02x}"))
    }
}

fn read_bin_or_nil(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    if b == 0xc0 {
        // nil => empty digest
        return Ok((Vec::new(), 1));
    }
    let (len, hdr_size) = match b {
        0xc4 => {
            if data.len() < 2 {
                return Err("bin8 truncated".into());
            }
            (data[1] as usize, 2)
        }
        0xc5 => {
            if data.len() < 3 {
                return Err("bin16 truncated".into());
            }
            (u16::from_be_bytes([data[1], data[2]]) as usize, 3)
        }
        0xc6 => {
            if data.len() < 5 {
                return Err("bin32 truncated".into());
            }
            (
                u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize,
                5,
            )
        }
        _ => return Err(format!("expected bin or nil, got 0x{b:02x}")),
    };
    if len > MAX_HASH_DIGEST_SIZE {
        return Err(format!(
            "digest length {len} exceeds allocation bound {MAX_HASH_DIGEST_SIZE}"
        ));
    }
    if data.len() < hdr_size + len {
        return Err("bin truncated".into());
    }
    Ok((data[hdr_size..hdr_size + len].to_vec(), hdr_size + len))
}

fn read_u8(data: &[u8]) -> Result<(u8, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    match b {
        0x00..=0x7f => Ok((b, 1)),
        0xcc => {
            if data.len() < 2 {
                return Err("u8 truncated".into());
            }
            Ok((data[1], 2))
        }
        _ => Err(format!("expected uint8, got 0x{b:02x}")),
    }
}

fn read_u64(data: &[u8]) -> Result<(u64, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    match b {
        0x00..=0x7f => Ok((b as u64, 1)),
        0xcc => {
            if data.len() < 2 {
                return Err("u8 truncated".into());
            }
            Ok((data[1] as u64, 2))
        }
        0xcd => {
            if data.len() < 3 {
                return Err("u16 truncated".into());
            }
            Ok((u16::from_be_bytes([data[1], data[2]]) as u64, 3))
        }
        0xce => {
            if data.len() < 5 {
                return Err("u32 truncated".into());
            }
            Ok((
                u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as u64,
                5,
            ))
        }
        0xcf => {
            if data.len() < 9 {
                return Err("u64 truncated".into());
            }
            Ok((
                u64::from_be_bytes([
                    data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
                ]),
                9,
            ))
        }
        _ => Err(format!("expected uint64, got 0x{b:02x}")),
    }
}

fn read_bool(data: &[u8]) -> Result<(bool, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    match data[0] {
        0xc2 => Ok((false, 1)),
        0xc3 => Ok((true, 1)),
        b => Err(format!("expected bool, got 0x{b:02x}")),
    }
}

/// Skip a single msgpack value, returning the number of bytes consumed.
fn skip_msgpack_value(data: &[u8]) -> Result<usize, String> {
    if data.is_empty() {
        return Err("empty data".into());
    }
    let b = data[0];
    // positive fixint
    if b <= 0x7f {
        return Ok(1);
    }
    // negative fixint
    if b >= 0xe0 {
        return Ok(1);
    }
    // fixmap
    if b & 0xf0 == 0x80 {
        let count = (b & 0x0f) as usize;
        let mut off = 1;
        for _ in 0..count * 2 {
            off += skip_msgpack_value(&data[off..])?;
        }
        return Ok(off);
    }
    // fixarray
    if b & 0xf0 == 0x90 {
        let count = (b & 0x0f) as usize;
        let mut off = 1;
        for _ in 0..count {
            off += skip_msgpack_value(&data[off..])?;
        }
        return Ok(off);
    }
    // fixstr
    if b & 0xe0 == 0xa0 {
        let len = (b & 0x1f) as usize;
        return Ok(1 + len);
    }
    match b {
        0xc0 | 0xc2 | 0xc3 => Ok(1),
        0xc4 => {
            if data.len() < 2 {
                return Err("truncated".into());
            }
            Ok(2 + data[1] as usize)
        }
        0xc5 => {
            if data.len() < 3 {
                return Err("truncated".into());
            }
            Ok(3 + u16::from_be_bytes([data[1], data[2]]) as usize)
        }
        0xc6 => {
            if data.len() < 5 {
                return Err("truncated".into());
            }
            Ok(5 + u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize)
        }
        0xca => Ok(5),
        0xcb => Ok(9),
        0xcc => Ok(2),
        0xcd => Ok(3),
        0xce => Ok(5),
        0xcf => Ok(9),
        0xd0 => Ok(2),
        0xd1 => Ok(3),
        0xd2 => Ok(5),
        0xd3 => Ok(9),
        0xd9 => {
            if data.len() < 2 {
                return Err("truncated".into());
            }
            Ok(2 + data[1] as usize)
        }
        0xda => {
            if data.len() < 3 {
                return Err("truncated".into());
            }
            Ok(3 + u16::from_be_bytes([data[1], data[2]]) as usize)
        }
        0xdb => {
            if data.len() < 5 {
                return Err("truncated".into());
            }
            Ok(5 + u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize)
        }
        0xdc => {
            if data.len() < 3 {
                return Err("truncated".into());
            }
            let count = u16::from_be_bytes([data[1], data[2]]) as usize;
            let mut off = 3;
            for _ in 0..count {
                off += skip_msgpack_value(&data[off..])?;
            }
            Ok(off)
        }
        0xdd => {
            if data.len() < 5 {
                return Err("truncated".into());
            }
            let count = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
            let mut off = 5;
            for _ in 0..count {
                off += skip_msgpack_value(&data[off..])?;
            }
            Ok(off)
        }
        0xde => {
            if data.len() < 3 {
                return Err("truncated".into());
            }
            let count = u16::from_be_bytes([data[1], data[2]]) as usize;
            let mut off = 3;
            for _ in 0..count * 2 {
                off += skip_msgpack_value(&data[off..])?;
            }
            Ok(off)
        }
        0xdf => {
            if data.len() < 5 {
                return Err("truncated".into());
            }
            let count = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
            let mut off = 5;
            for _ in 0..count * 2 {
                off += skip_msgpack_value(&data[off..])?;
            }
            Ok(off)
        }
        _ => Err(format!("unknown msgpack type 0x{b:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Test Hashable / Array implementations ────────────────────────

    /// A test message that hashes with the "MX" (Message) prefix,
    /// matching Go's TestMessage type.
    struct TestMessage(Vec<u8>);

    impl Hashable for TestMessage {
        fn to_be_hashed(&self) -> (&[u8], Vec<u8>) {
            (b"MX", self.0.clone())
        }
    }

    /// A test array of byte data.
    struct TestArray(Vec<[u8; 32]>);

    impl Array for TestArray {
        fn length(&self) -> u64 {
            self.0.len() as u64
        }

        fn marshal(&self, pos: u64) -> Result<Box<dyn Hashable>, MerkleError> {
            if pos >= self.0.len() as u64 {
                return Err(MerkleError::PosOutOfBound {
                    pos,
                    bound: self.0.len() as u64,
                });
            }
            Ok(Box::new(TestMessage(self.0[pos as usize].to_vec())))
        }
    }

    // ── Empty tree tests ─────────────────────────────────────────────

    /// Mirrors go's `TestTreeNumOfLeavesField`
    /// (`crypto/merklearray/merkle_test.go:1048`): `num_of_elements` on a
    /// freshly built tree equals the input array length, swept across
    /// sizes 1/2/3 for both the plain `build` tree and the
    /// `build_vector_commitment_tree` tree.
    #[test]
    fn num_of_elements_matches_input_size_for_plain_and_vc_trees() {
        for size in 1..=3usize {
            let arr = TestArray((0..size).map(|i| [i as u8; 32]).collect());
            let factory = HashFactory::new(HashType::Sha512_256);
            let tree = build(&arr, factory).unwrap();
            assert_eq!(
                tree.num_of_elements, size as u64,
                "plain tree num_of_elements for size {size}"
            );

            let factory = HashFactory::new(HashType::Sha512_256);
            let vc_tree = build_vector_commitment_tree(&arr, factory).unwrap();
            assert_eq!(
                vc_tree.num_of_elements, size as u64,
                "VC tree num_of_elements for size {size}"
            );
        }
    }

    #[test]
    fn empty_tree_has_empty_root() {
        let arr = TestArray(vec![]);
        let tree = build(&arr, HashFactory::new(HashType::Sha512_256)).unwrap();
        assert!(tree.root().is_empty());
        assert!(tree.levels.is_empty());
        assert_eq!(tree.num_of_elements, 0);
    }

    // ── Single leaf tests ────────────────────────────────────────────

    #[test]
    fn single_leaf_root_is_leaf_hash() {
        let data = [0x42u8; 32];
        let arr = TestArray(vec![data]);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        assert_eq!(tree.levels.len(), 1);
        assert_eq!(tree.num_of_elements, 1);

        // Root should be H("MX" || data).
        let expected = factory.hash_bytes(&[b"MX", &data[..]]);
        assert_eq!(tree.root(), expected);
    }

    // ── Two-leaf tree ────────────────────────────────────────────────

    #[test]
    fn two_leaf_tree() {
        let data = [[1u8; 32], [2u8; 32]];
        let arr = TestArray(data.to_vec());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        assert_eq!(tree.levels.len(), 2); // leaves + root
        assert_eq!(tree.levels[0].len(), 2);
        assert_eq!(tree.levels[1].len(), 1);

        let leaf0 = factory.hash_bytes(&[b"MX", &data[0][..]]);
        let leaf1 = factory.hash_bytes(&[b"MX", &data[1][..]]);

        // Internal node: H("MA" || leaf0 || leaf1)
        let mut internal_buf = Vec::new();
        internal_buf.extend_from_slice(&leaf0);
        internal_buf.extend_from_slice(&leaf1);
        let expected_root = factory.hash_bytes(&[MA_PREFIX, &internal_buf]);
        assert_eq!(tree.root(), expected_root);
    }

    // ── Three-leaf tree (odd) ────────────────────────────────────────

    #[test]
    fn three_leaf_tree_odd_count() {
        let data = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let arr = TestArray(data.to_vec());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        assert_eq!(tree.levels.len(), 3); // leaves, internal, root
        assert_eq!(tree.levels[0].len(), 3);
        assert_eq!(tree.levels[1].len(), 2);
        assert_eq!(tree.levels[2].len(), 1);

        let leaf0 = factory.hash_bytes(&[b"MX", &data[0][..]]);
        let leaf1 = factory.hash_bytes(&[b"MX", &data[1][..]]);
        let leaf2 = factory.hash_bytes(&[b"MX", &data[2][..]]);

        let digest_size = factory.digest_size();

        // n0 = H("MA" || leaf0 || leaf1)
        let mut buf01 = Vec::new();
        buf01.extend_from_slice(&leaf0);
        buf01.extend_from_slice(&leaf1);
        let n0 = factory.hash_bytes(&[MA_PREFIX, &buf01]);

        // n1 = H("MA" || leaf2 || zeros) — missing child gets zeros
        let mut buf2z = Vec::new();
        buf2z.extend_from_slice(&leaf2);
        buf2z.resize(2 * digest_size, 0);
        let n1 = factory.hash_bytes(&[MA_PREFIX, &buf2z]);

        // root = H("MA" || n0 || n1)
        let mut buf_root = Vec::new();
        buf_root.extend_from_slice(&n0);
        buf_root.extend_from_slice(&n1);
        let expected_root = factory.hash_bytes(&[MA_PREFIX, &buf_root]);

        assert_eq!(tree.root(), expected_root);
    }

    // ── Prove and verify single leaf ─────────────────────────────────

    #[test]
    fn prove_and_verify_single_leaf() {
        let data: Vec<[u8; 32]> = (0..8u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();
        let root = tree.root();

        for idx in 0..8u64 {
            let slp = tree.prove_single_leaf(idx).unwrap();
            assert_eq!(slp.proof.tree_depth, 3); // 8 leaves = depth 3

            // Verify the proof.
            let elem = TestMessage(data[idx as usize].to_vec());
            let result = verify(&root, &[(idx, &elem)], &slp.proof);
            assert!(result.is_ok(), "verification failed for idx {idx}");
        }
    }

    #[test]
    fn prove_and_verify_power_of_two() {
        for &n in &[1, 2, 4, 8, 16] {
            let data: Vec<[u8; 32]> = (0..n as u8).map(|i| [i; 32]).collect();
            let arr = TestArray(data.clone());
            let factory = HashFactory::new(HashType::Sha512_256);
            let tree = build(&arr, factory).unwrap();
            let root = tree.root();

            for idx in 0..n as u64 {
                let slp = tree.prove_single_leaf(idx).unwrap();
                let elem = TestMessage(data[idx as usize].to_vec());
                let result = verify(&root, &[(idx, &elem)], &slp.proof);
                assert!(result.is_ok(), "failed n={n} idx={idx}: {:?}", result.err());
            }
        }
    }

    #[test]
    fn prove_and_verify_non_power_of_two() {
        for &n in &[3, 5, 7, 9, 15] {
            let data: Vec<[u8; 32]> = (0..n as u8).map(|i| [i; 32]).collect();
            let arr = TestArray(data.clone());
            let factory = HashFactory::new(HashType::Sha512_256);
            let tree = build(&arr, factory).unwrap();
            let root = tree.root();

            for idx in 0..n as u64 {
                let slp = tree.prove_single_leaf(idx).unwrap();
                let elem = TestMessage(data[idx as usize].to_vec());
                let result = verify(&root, &[(idx, &elem)], &slp.proof);
                assert!(result.is_ok(), "failed n={n} idx={idx}: {:?}", result.err());
            }
        }
    }

    // ── Vector commitment tests ──────────────────────────────────────

    #[test]
    fn vector_commitment_build_and_verify() {
        let data: Vec<[u8; 32]> = (0..5u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();

        assert!(tree.is_vector_commitment);
        assert_eq!(tree.num_of_elements, 5);

        let root = tree.root();

        for idx in 0..5u64 {
            let slp = tree.prove_single_leaf(idx).unwrap();
            let elem = TestMessage(data[idx as usize].to_vec());
            let result = verify_vector_commitment(&root, &[(idx, &elem)], &slp.proof);
            assert!(
                result.is_ok(),
                "VC verify failed for idx {idx}: {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn vector_commitment_empty() {
        let arr = TestArray(vec![]);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();

        assert!(tree.is_vector_commitment);
        assert_eq!(tree.num_of_elements, 0);
        // Root should be H("MX" prefix applied to BottomElement, which has prefix "MB")
        // Actually for VC empty: the VC array has paddedLen=1, with one BottomElement.
        // BottomElement hashes to H("MB"), where H is SHA-512/256.
        // The tree has 1 leaf, root = that leaf hash.
        let expected = factory.hash_bytes(&[MB_PREFIX]);
        assert_eq!(tree.root(), expected);
    }

    #[test]
    fn vector_commitment_single() {
        let data = [[42u8; 32]];
        let arr = TestArray(data.to_vec());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();

        assert!(tree.is_vector_commitment);
        assert_eq!(tree.num_of_elements, 1);

        let root = tree.root();
        let slp = tree.prove_single_leaf(0).unwrap();
        let elem = TestMessage(data[0].to_vec());
        let result = verify_vector_commitment(&root, &[(0, &elem)], &slp.proof);
        assert!(result.is_ok());
    }

    // ── Bit reversal tests ───────────────────────────────────────────

    #[test]
    fn bit_reversal_depth_one() {
        assert_eq!(merkle_tree_to_vector_commitment_index(0, 1).unwrap(), 0);
        assert_eq!(merkle_tree_to_vector_commitment_index(1, 1).unwrap(), 1);
    }

    #[test]
    fn bit_reversal_depth_three() {
        // 0(000) -> 0(000), 1(001) -> 4(100), 2(010) -> 2(010), 3(011) -> 6(110)
        assert_eq!(merkle_tree_to_vector_commitment_index(0, 3).unwrap(), 0);
        assert_eq!(merkle_tree_to_vector_commitment_index(1, 3).unwrap(), 4);
        assert_eq!(merkle_tree_to_vector_commitment_index(2, 3).unwrap(), 2);
        assert_eq!(merkle_tree_to_vector_commitment_index(3, 3).unwrap(), 6);
        assert_eq!(merkle_tree_to_vector_commitment_index(4, 3).unwrap(), 1);
        assert_eq!(merkle_tree_to_vector_commitment_index(5, 3).unwrap(), 5);
        assert_eq!(merkle_tree_to_vector_commitment_index(6, 3).unwrap(), 3);
        assert_eq!(merkle_tree_to_vector_commitment_index(7, 3).unwrap(), 7);
    }

    /// Mirrors the pathLen=2 table from go's `TestIndexing`
    /// (`crypto/merklearray/vectorCommitmentArray_test.go:35`).
    #[test]
    fn bit_reversal_depth_two() {
        assert_eq!(merkle_tree_to_vector_commitment_index(0, 2).unwrap(), 0);
        assert_eq!(merkle_tree_to_vector_commitment_index(1, 2).unwrap(), 2);
        assert_eq!(merkle_tree_to_vector_commitment_index(2, 2).unwrap(), 1);
        assert_eq!(merkle_tree_to_vector_commitment_index(3, 2).unwrap(), 3);
    }

    /// Mirrors the pathLen=4 table from go's `TestIndexing`.
    #[test]
    fn bit_reversal_depth_four() {
        let expected: [(u64, u64); 16] = [
            (0, 0),
            (1, 8),
            (2, 4),
            (3, 12),
            (4, 2),
            (5, 10),
            (6, 6),
            (7, 14),
            (8, 1),
            (9, 9),
            (10, 5),
            (11, 13),
            (12, 3),
            (13, 11),
            (14, 7),
            (15, 15),
        ];
        for (from, to) in expected {
            assert_eq!(
                merkle_tree_to_vector_commitment_index(from, 4).unwrap(),
                to,
                "pathLen=4, from={from}"
            );
        }
    }

    /// Mirrors the pathLen=63 (near-u64-max) boundary cases from go's
    /// `TestIndexing`.
    #[test]
    fn bit_reversal_depth_sixty_three_boundary_cases() {
        let path_len = 63u8;
        assert_eq!(
            merkle_tree_to_vector_commitment_index(0, path_len).unwrap(),
            0
        );
        assert_eq!(
            merkle_tree_to_vector_commitment_index((1u64 << 63) / 2, path_len).unwrap(),
            1
        );
        assert_eq!(
            merkle_tree_to_vector_commitment_index(1, path_len).unwrap(),
            (1u64 << 63) / 2
        );
        assert_eq!(
            merkle_tree_to_vector_commitment_index((1u64 << 63) - 1, path_len).unwrap(),
            (1u64 << 63) - 1
        );
    }

    #[test]
    fn bit_reversal_is_involution() {
        for depth in 1..6u8 {
            let size = 1u64 << depth;
            for i in 0..size {
                let reversed = merkle_tree_to_vector_commitment_index(i, depth).unwrap();
                let back = merkle_tree_to_vector_commitment_index(reversed, depth).unwrap();
                assert_eq!(back, i, "involution failed for i={i}, depth={depth}");
            }
        }
    }

    #[test]
    fn bit_reversal_out_of_bounds() {
        assert!(merkle_tree_to_vector_commitment_index(8, 3).is_err());
        assert!(merkle_tree_to_vector_commitment_index(2, 1).is_err());
    }

    // ── Verification failure tests ───────────────────────────────────

    #[test]
    fn verify_wrong_element_fails() {
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();
        let root = tree.root();

        let slp = tree.prove_single_leaf(0).unwrap();
        // Verify with wrong data.
        let wrong_elem = TestMessage(vec![0xFF; 32]);
        let result = verify(&root, &[(0, &wrong_elem)], &slp.proof);
        assert!(result.is_err());
    }

    #[test]
    fn verify_wrong_root_fails() {
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        let slp = tree.prove_single_leaf(0).unwrap();
        let elem = TestMessage(data[0].to_vec());
        let wrong_root = vec![0xFFu8; 32];
        let result = verify(&wrong_root, &[(0, &elem)], &slp.proof);
        assert!(result.is_err());
    }

    #[test]
    fn verify_empty_proof_empty_elems_ok() {
        let proof = Proof {
            path: Vec::new(),
            hash_factory: HashFactory::new(HashType::Sha512_256),
            tree_depth: 3,
        };
        let root = vec![0u8; 32];
        let result = verify(&root, &[], &proof);
        assert!(result.is_ok());
    }

    #[test]
    fn verify_non_empty_proof_empty_elems_fails() {
        let proof = Proof {
            path: vec![vec![0u8; 32]],
            hash_factory: HashFactory::new(HashType::Sha512_256),
            tree_depth: 3,
        };
        let root = vec![0u8; 32];
        let result = verify(&root, &[], &proof);
        assert_eq!(result, Err(MerkleError::NonEmptyProofForEmptyElements));
    }

    /// Mirrors part of go's `TestMerkleVerifyEdgeCases`
    /// (`crypto/merklearray/merkle_test.go:299`): a proof for one valid
    /// position, verified against a map that also contains an extra
    /// out-of-bounds position, must fail with `PosOutOfBound` rather than
    /// silently ignoring the extra entry.
    #[test]
    fn verify_extra_out_of_bounds_position_in_map_fails() {
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();
        let root = tree.root();

        let proof = tree.prove(&[3]).unwrap();
        let elem3 = TestMessage(data[3].to_vec());

        // Out-of-bounds alone.
        let result = verify(&root, &[(4, &elem3)], &proof);
        assert!(matches!(result, Err(MerkleError::PosOutOfBound { .. })));

        // Valid position plus an extra out-of-bounds position.
        let result = verify(&root, &[(3, &elem3), (4, &elem3)], &proof);
        assert!(matches!(result, Err(MerkleError::PosOutOfBound { .. })));
    }

    /// Mirrors go's `TestVerifyRejectsOversizedPathElement`
    /// (`crypto/merklearray/merkle_test.go`, `v5.0.1-stable`): a valid proof
    /// is accepted, but tampering one non-empty path element to twice the
    /// hash algorithm's digest size must be rejected with
    /// `PathElementSizeMismatch` rather than silently truncated/zero-padded.
    #[test]
    fn verify_rejects_oversized_path_element() {
        let data: Vec<[u8; 32]> = (0..8u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha256);
        let tree = build(&arr, factory).unwrap();
        let root = tree.root();

        let mut proof = tree.prove(&[0]).unwrap();
        let elem0 = TestMessage(data[0].to_vec());

        // A valid proof is accepted.
        verify(&root, &[(0, &elem0)], &proof).expect("valid proof must verify");

        // Tamper a present (non-empty) path element to double the digest size.
        let digest_size = proof.hash_factory.digest_size();
        let tampered_index = proof
            .path
            .iter()
            .position(|p| !p.is_empty())
            .expect("expected at least one non-empty path element");
        let mut oversized = proof.path[tampered_index].clone();
        oversized.resize(2 * digest_size, 0xAA);
        proof.path[tampered_index] = oversized;

        let result = verify(&root, &[(0, &elem0)], &proof);
        assert!(
            matches!(
                result,
                Err(MerkleError::PathElementSizeMismatch { index, digest_size: ds, .. })
                    if index == tampered_index && ds == digest_size
            ),
            "got: {result:?}"
        );
    }

    /// Mirrors go's `TestToBeHashedDoesNotEraseSibling`
    /// (`crypto/merklearray/merkle_test.go`, `v5.0.1-stable`): an oversized
    /// left child must be truncated within its own digest-sized slot, never
    /// spill into (and overwrite) the right child's slot.
    #[test]
    fn pair_to_be_hashed_does_not_erase_sibling() {
        const DIGEST_SIZE: usize = 32;

        let mut right = vec![0u8; DIGEST_SIZE];
        right[0] = 0xAA;

        let oversized_left = vec![0xFFu8; 2 * DIGEST_SIZE];

        let buf = pair_to_be_hashed(&oversized_left, &right, DIGEST_SIZE);

        assert_eq!(buf.len(), 2 * DIGEST_SIZE);
        // Left occupies exactly the first slot, truncated to digest_size.
        assert_eq!(&buf[..DIGEST_SIZE], &oversized_left[..DIGEST_SIZE]);
        // Right is untouched in the second slot.
        assert_eq!(&buf[DIGEST_SIZE..], right.as_slice());
    }

    /// VC-tree counterpart of `verify_extra_out_of_bounds_position_in_map_fails`,
    /// mirroring go's `TestMerkleVCVerifyEdgeCases`
    /// (`crypto/merklearray/merkle_test.go:379`).
    #[test]
    fn verify_vector_commitment_extra_out_of_bounds_position_in_map_fails() {
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();
        let root = tree.root();

        let proof = tree.prove(&[3]).unwrap();
        let elem3 = TestMessage(data[3].to_vec());

        let result = verify_vector_commitment(&root, &[(4, &elem3)], &proof);
        assert!(matches!(
            result,
            Err(MerkleError::MsbIndexOutOfBound { .. })
        ));

        let result = verify_vector_commitment(&root, &[(3, &elem3), (4, &elem3)], &proof);
        assert!(matches!(
            result,
            Err(MerkleError::MsbIndexOutOfBound { .. })
        ));
    }

    // ── Sumhash tree tests ───────────────────────────────────────────

    #[test]
    fn sumhash_tree_build_and_verify() {
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sumhash);
        let tree = build(&arr, factory).unwrap();

        assert_eq!(tree.root().len(), 64); // Sumhash produces 64-byte digests.

        let root = tree.root();
        for idx in 0..4u64 {
            let slp = tree.prove_single_leaf(idx).unwrap();
            let elem = TestMessage(data[idx as usize].to_vec());
            let result = verify(&root, &[(idx, &elem)], &slp.proof);
            assert!(
                result.is_ok(),
                "Sumhash verify failed for idx {idx}: {:?}",
                result.err()
            );
        }
    }

    // ── Serialization tests ──────────────────────────────────────────

    #[test]
    fn hash_factory_encode_default_is_empty_map() {
        let hf = HashFactory::default(); // Sha512_256 = 0
        let encoded = hf.encode_msgpack();
        // Empty map: 0x80
        assert_eq!(encoded, vec![0x80]);
    }

    #[test]
    fn hash_factory_encode_sumhash() {
        let hf = HashFactory::new(HashType::Sumhash);
        let encoded = hf.encode_msgpack();
        let (decoded, _) = HashFactory::decode_msgpack(&encoded).unwrap();
        assert_eq!(decoded.hash_type, HashType::Sumhash);
    }

    #[test]
    fn hash_factory_roundtrip() {
        for ht in &[
            HashType::Sha512_256,
            HashType::Sumhash,
            HashType::Sha256,
            HashType::Sha512,
        ] {
            let hf = HashFactory::new(*ht);
            let encoded = hf.encode_msgpack();
            let (decoded, _) = HashFactory::decode_msgpack(&encoded).unwrap();
            assert_eq!(decoded, hf);
        }
    }

    #[test]
    fn proof_encode_empty() {
        let proof = Proof::default();
        let encoded = proof.encode_msgpack();
        // All fields empty -> empty map.
        assert_eq!(encoded, vec![0x80]);
    }

    #[test]
    fn tree_encode_empty() {
        let tree = Tree::default();
        let encoded = tree.encode_msgpack();
        assert_eq!(encoded, vec![0x80]);
    }

    #[test]
    fn tree_encode_has_correct_field_order() {
        // Build a small tree and encode it.
        let data = [[1u8; 32]];
        let arr = TestArray(data.to_vec());
        let factory = HashFactory::new(HashType::Sumhash); // non-zero so hsh is present
        let tree = build(&arr, factory).unwrap();
        let encoded = tree.encode_msgpack();

        // The encoded map should have fields in alphabetical order: hsh, lvls, nl.
        // (vc is false, so omitted.)
        // Verify by finding field name positions.
        let encoded_str = String::from_utf8_lossy(&encoded);
        let hsh_pos = encoded.windows(3).position(|w| w == b"hsh");
        let lvls_pos = encoded.windows(4).position(|w| w == b"lvls");
        let nl_pos = encoded.windows(2).position(|w| w == b"nl");

        assert!(hsh_pos.is_some(), "hsh not found in encoding");
        assert!(
            lvls_pos.is_some(),
            "lvls not found in encoding: {encoded_str}"
        );
        assert!(nl_pos.is_some(), "nl not found in encoding");

        assert!(
            hsh_pos.unwrap() < lvls_pos.unwrap(),
            "hsh should come before lvls"
        );
        assert!(
            lvls_pos.unwrap() < nl_pos.unwrap(),
            "lvls should come before nl"
        );
    }

    // ── SingleLeafProof fixed-length representation ──────────────────

    #[test]
    fn single_leaf_proof_fixed_length_representation() {
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        let slp = tree.prove_single_leaf(0).unwrap();
        let repr = slp.get_fixed_length_hashable_representation();

        // Expected size: 1 + MAX_ENCODED_TREE_DEPTH * 32
        let expected_len = 1 + MAX_ENCODED_TREE_DEPTH * 32;
        assert_eq!(repr.len(), expected_len);
        assert_eq!(repr[0], slp.proof.tree_depth);
    }

    /// Mirrors go's `TestProofSerialization` (`crypto/merklearray/proof_test.go:28`):
    /// asserts the exact zero-padding layout of
    /// `GetFixedLengthHashableRepresentation`, not just its overall length —
    /// leading `MAX_ENCODED_TREE_DEPTH - tree_depth` digest-sized slots are
    /// all zero, and each real slot exactly matches (or, for a nil/empty
    /// path entry, is itself zero-filled) the corresponding `proof.path`
    /// element — for both a plain tree and a vector-commitment tree.
    #[test]
    fn single_leaf_proof_fixed_length_representation_zero_padding_layout() {
        const DIGEST_SIZE: usize = 32;
        let zero_digest = vec![0u8; DIGEST_SIZE];

        // ── Plain tree, 3 leaves, prove leaf 2 (missing child) ──────────
        let data: Vec<[u8; 32]> = (0..3u8).map(|i| [i + 1; 32]).collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();
        let slp = tree.prove_single_leaf(2).unwrap();

        let repr = slp.get_fixed_length_hashable_representation();
        assert_eq!(repr.len(), 1 + MAX_ENCODED_TREE_DEPTH * DIGEST_SIZE);
        let proof_data = &repr[1..];

        let mut i = 0;
        while i < MAX_ENCODED_TREE_DEPTH - 2 {
            assert_eq!(
                &proof_data[DIGEST_SIZE * i..DIGEST_SIZE * (i + 1)],
                zero_digest.as_slice(),
                "leading pad slot {i} must be zero"
            );
            i += 1;
        }

        // First proof digest is nil -> its slot is zero-filled too.
        assert!(
            slp.proof.path[0].is_empty(),
            "expected path[0] to be the nil/missing-child sentinel"
        );
        assert_eq!(
            &proof_data[DIGEST_SIZE * i..DIGEST_SIZE * (i + 1)],
            zero_digest.as_slice()
        );
        i += 1;

        assert_eq!(
            &proof_data[DIGEST_SIZE * i..DIGEST_SIZE * (i + 1)],
            slp.proof.path[1].as_slice()
        );

        // ── Vector-commitment tree, 3 leaves, prove leaf 2 ───────────────
        let data_vc: Vec<[u8; 32]> = (0..3u8).map(|i| [i + 1; 32]).collect();
        let arr_vc = TestArray(data_vc);
        let tree_vc =
            build_vector_commitment_tree(&arr_vc, HashFactory::new(HashType::Sha512_256)).unwrap();
        let slp_vc = tree_vc.prove_single_leaf(2).unwrap();

        let repr_vc = slp_vc.get_fixed_length_hashable_representation();
        assert_eq!(repr_vc.len(), 1 + MAX_ENCODED_TREE_DEPTH * DIGEST_SIZE);
        let proof_data_vc = &repr_vc[1..];

        let mut j = 0;
        while j < MAX_ENCODED_TREE_DEPTH - 2 {
            assert_eq!(
                &proof_data_vc[DIGEST_SIZE * j..DIGEST_SIZE * (j + 1)],
                zero_digest.as_slice(),
                "VC leading pad slot {j} must be zero"
            );
            j += 1;
        }
        assert_eq!(
            &proof_data_vc[DIGEST_SIZE * j..DIGEST_SIZE * (j + 1)],
            slp_vc.proof.path[0].as_slice()
        );
        j += 1;
        assert_eq!(
            &proof_data_vc[DIGEST_SIZE * j..DIGEST_SIZE * (j + 1)],
            slp_vc.proof.path[1].as_slice()
        );
    }

    /// Mirrors go's `TestProofSerializationOneLeafTree`
    /// (`crypto/merklearray/proof_test.go:111`): a single-leaf
    /// vector-commitment tree's proof (`tree_depth == 0`, empty `path`)
    /// serializes to a representation that is entirely zero-padded (no real
    /// path elements at all), distinct from `single_leaf_proof_fixed_length_representation`'s
    /// 4-leaf case.
    #[test]
    fn single_leaf_proof_fixed_length_representation_one_leaf_tree_is_fully_zero() {
        const DIGEST_SIZE: usize = 32;
        let zero_digest = vec![0u8; DIGEST_SIZE];

        let arr = TestArray(vec![[7u8; 32]]);
        let tree =
            build_vector_commitment_tree(&arr, HashFactory::new(HashType::Sha512_256)).unwrap();
        let slp = tree.prove_single_leaf(0).unwrap();

        let repr = slp.get_fixed_length_hashable_representation();
        assert_eq!(repr.len(), 1 + MAX_ENCODED_TREE_DEPTH * DIGEST_SIZE);
        let proof_data = &repr[1..];

        for i in 0..MAX_ENCODED_TREE_DEPTH {
            assert_eq!(
                &proof_data[DIGEST_SIZE * i..DIGEST_SIZE * (i + 1)],
                zero_digest.as_slice(),
                "one-leaf-tree proof slot {i} must be zero"
            );
        }
    }

    // ── Prove out-of-bounds ──────────────────────────────────────────

    #[test]
    fn prove_out_of_bounds() {
        let data = [[1u8; 32]];
        let arr = TestArray(data.to_vec());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        let result = tree.prove_single_leaf(1);
        assert!(result.is_err());
    }

    #[test]
    fn prove_empty_tree() {
        let arr = TestArray(vec![]);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        let result = tree.prove_single_leaf(0);
        assert!(matches!(result, Err(MerkleError::ProvingZeroCommitment)));
    }

    /// Mirrors go's `TestMerkleVCProveEdgeCases`
    /// (`crypto/merklearray/merkle_test.go:260`): a 5-element VC tree
    /// (padded to 8 leaves, depth 3) rejects both an in-padded-array but
    /// past-the-real-elements position and a past-the-padded-array
    /// position, and `prove(&[])` on a non-empty vs. empty tree returns an
    /// empty-path proof with the tree's real depth (3) vs. 0 respectively.
    #[test]
    fn vc_prove_edge_cases() {
        let data: Vec<[u8; 32]> = (0..5u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();

        // Position 5 is outside the 5 real elements (but inside the
        // padded-to-8 array).
        assert!(matches!(
            tree.prove(&[5]),
            Err(MerkleError::PosOutOfBound { .. })
        ));

        // Position 8 is outside even the padded array.
        assert!(matches!(
            tree.prove(&[8]),
            Err(MerkleError::PosOutOfBound { .. })
        ));

        // Proving nothing on a non-empty tree yields an empty-path proof
        // at the tree's real depth.
        let proof = tree.prove(&[]).unwrap();
        assert!(proof.path.is_empty());
        assert_eq!(proof.tree_depth, 3);

        // An empty tree also accepts an empty proof request, at depth 0.
        let empty_arr = TestArray(vec![]);
        let factory = HashFactory::new(HashType::Sha512_256);
        let empty_tree = build_vector_commitment_tree(&empty_arr, factory).unwrap();
        assert!(matches!(
            empty_tree.prove(&[0]),
            Err(MerkleError::ProvingZeroCommitment)
        ));
        let proof = empty_tree.prove(&[]).unwrap();
        assert!(proof.path.is_empty());
        assert_eq!(proof.tree_depth, 0);
    }

    // ── Empty proof ──────────────────────────────────────────────────

    #[test]
    fn prove_empty_indices() {
        let data = [[1u8; 32]];
        let arr = TestArray(data.to_vec());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        let proof = tree.prove(&[]).unwrap();
        assert!(proof.path.is_empty());
    }

    // ── VC with Sumhash ──────────────────────────────────────────────

    #[test]
    fn vector_commitment_sumhash() {
        let data: Vec<[u8; 32]> = (0..3u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sumhash);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();

        assert!(tree.is_vector_commitment);
        assert_eq!(tree.root().len(), 64);

        let root = tree.root();
        for idx in 0..3u64 {
            let slp = tree.prove_single_leaf(idx).unwrap();
            let elem = TestMessage(data[idx as usize].to_vec());
            let result = verify_vector_commitment(&root, &[(idx, &elem)], &slp.proof);
            assert!(
                result.is_ok(),
                "Sumhash VC verify failed for idx {idx}: {:?}",
                result.err()
            );
        }
    }

    // ── Determinism ──────────────────────────────────────────────────

    #[test]
    fn tree_build_is_deterministic() {
        let data: Vec<[u8; 32]> = (0..10u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree1 = build(&arr, factory).unwrap();
        let tree2 = build(&arr, factory).unwrap();
        assert_eq!(tree1.root(), tree2.root());
        assert_eq!(tree1.levels.len(), tree2.levels.len());
    }

    // ── Larger tree tests ────────────────────────────────────────────

    #[test]
    fn prove_verify_large_tree() {
        let n = 100;
        let data: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                let mut d = [0u8; 32];
                d[0] = (i & 0xFF) as u8;
                d[1] = ((i >> 8) & 0xFF) as u8;
                d
            })
            .collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();
        let root = tree.root();

        // Verify every 10th element.
        for idx in (0..n as u64).step_by(10) {
            let slp = tree.prove_single_leaf(idx).unwrap();
            let elem = TestMessage(data[idx as usize].to_vec());
            let result = verify(&root, &[(idx, &elem)], &slp.proof);
            assert!(result.is_ok(), "failed at idx {idx}: {:?}", result.err());
        }
    }

    // ── Decode-time allocation-bound enforcement ─────────────────────
    //
    // A malicious/corrupted proof (e.g. arriving over gossip or in a
    // catchpoint file) must be rejected before the decoder attempts to
    // allocate space for a claimed element count, not after.

    #[test]
    fn test_proof_path_decode_rejects_oversized_length_prefix() {
        // msgpack: map{"pth": array32(u32::MAX)} — a length prefix claiming
        // far more elements than any tree bounded by MAX_ENCODED_TREE_DEPTH
        // could ever produce, with no actual element bytes following (if the
        // bound check didn't fire first, this would need gigabytes of
        // "digest" bytes that aren't present).
        let mut data = vec![0x81u8]; // fixmap, 1 entry
        data.push(0xa3); // fixstr, len 3
        data.extend_from_slice(b"pth");
        data.push(0xdd); // array32
        data.extend_from_slice(&u32::MAX.to_be_bytes());

        let result = Proof::decode_msgpack(&data);
        assert!(
            matches!(
                result,
                Err(MerkleError::DecodeBoundExceeded {
                    field: "Proof.path",
                    ..
                })
            ),
            "expected DecodeBoundExceeded for Proof.path, got {result:?}"
        );
    }

    #[test]
    fn test_tree_levels_decode_rejects_oversized_length_prefix() {
        // msgpack: map{"lvls": array32(u32::MAX)}
        let mut data = vec![0x81u8]; // fixmap, 1 entry
        data.push(0xa4); // fixstr, len 4
        data.extend_from_slice(b"lvls");
        data.push(0xdd); // array32
        data.extend_from_slice(&u32::MAX.to_be_bytes());

        let result = Tree::decode_msgpack(&data);
        assert!(
            matches!(
                result,
                Err(MerkleError::DecodeBoundExceeded {
                    field: "Tree.levels",
                    ..
                })
            ),
            "expected DecodeBoundExceeded for Tree.levels, got {result:?}"
        );
    }

    #[test]
    fn test_tree_layer_decode_rejects_oversized_length_prefix() {
        // msgpack: map{"lvls": array(1)[ array32(u32::MAX) ]} — one level
        // whose inner layer claims far more digests than MAX_LAYER_LEN.
        let mut data = vec![0x81u8]; // fixmap, 1 entry
        data.push(0xa4); // fixstr, len 4
        data.extend_from_slice(b"lvls");
        data.push(0x91); // fixarray, 1 entry (one level)
        data.push(0xdd); // array32 (the layer itself)
        data.extend_from_slice(&u32::MAX.to_be_bytes());

        let result = Tree::decode_msgpack(&data);
        assert!(
            matches!(
                result,
                Err(MerkleError::DecodeBoundExceeded {
                    field: "Tree.levels[].layer",
                    ..
                })
            ),
            "expected DecodeBoundExceeded for Tree.levels[].layer, got {result:?}"
        );
    }

    #[test]
    fn test_digest_decode_rejects_oversized_length_prefix() {
        // A "bin" field whose length prefix exceeds MAX_HASH_DIGEST_SIZE
        // must be rejected before allocating, via read_bin_or_nil.
        let mut data = vec![0xc6u8]; // bin32
        data.extend_from_slice(&u32::MAX.to_be_bytes());

        let result = read_bin_or_nil(&data);
        assert!(result.is_err());
        let msg = result.unwrap_err();
        assert!(
            msg.contains("exceeds allocation bound"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn test_proof_path_decode_accepts_in_bound_length() {
        // A small, valid proof (empty path, tree depth 0) still round-trips
        // through the new bound check without being rejected.
        let mut data = vec![0x81u8]; // fixmap, 1 entry
        data.push(0xa3); // fixstr, len 3
        data.extend_from_slice(b"pth");
        data.push(0x90); // fixarray, 0 entries

        let (proof, _) = Proof::decode_msgpack(&data).expect("in-bound empty path must decode");
        assert!(proof.path.is_empty());
    }

    // ── Phase 17 missing-test sweep (batch 6, docs/phase17/parity_crypto.md) ──

    #[test]
    fn test_hash_factory_new_hash_digest_sizes_match_go_hash_types() {
        // TestHashFactoryCreatingNewHashes (crypto/hashes_test.go): each
        // HashFactory hash type must produce digests of its documented size.
        for (hash_type, expected_size) in [
            (HashType::Sha512_256, 32usize),
            (HashType::Sumhash, 64),
            (HashType::Sha256, 32),
        ] {
            let factory = HashFactory::new(hash_type);
            assert_eq!(factory.digest_size(), expected_size);
            let digest = factory.hash_bytes(&[b""]);
            assert_eq!(digest.len(), expected_size);
        }
    }

    /// A minimal `Hashable` whose byte length is caller-chosen, mirroring
    /// go's `testToBeHashed` (`crypto/util_test.go`).
    struct SizedMessage(usize);
    impl Hashable for SizedMessage {
        fn to_be_hashed(&self) -> (&[u8], Vec<u8>) {
            (b"MX", vec![self.0 as u8; self.0])
        }
    }

    /// Concatenate a `Hashable`'s domain prefix and data, matching go's
    /// `crypto.HashRep`.
    fn hash_rep(h: &dyn Hashable) -> Vec<u8> {
        let (prefix, data) = h.to_be_hashed();
        let mut out = Vec::with_capacity(prefix.len() + data.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn test_hash_rep_concatenation_matches_individual_encodings() {
        // TestHashRepToBuff (crypto/util_test.go): appending several
        // HashRep-style encodings into one shared growing buffer must
        // produce exactly the same bytes as concatenating each one computed
        // individually.
        let sizes = [32usize, 64, 512, 1024];
        let mut buffer = Vec::new();
        for &size in &sizes {
            buffer.extend_from_slice(&hash_rep(&SizedMessage(size)));
        }

        let mut pos = 0;
        for &size in &sizes {
            let data = hash_rep(&SizedMessage(size));
            assert_eq!(&buffer[pos..pos + data.len()], data.as_slice());
            pos += data.len();
        }
        assert_eq!(pos, buffer.len());
    }

    #[test]
    fn test_hash_sum_matches_direct_sha512_256() {
        // TestHashSum (crypto/hashes_test.go): go's `HashFactory{Sha512_256}.NewHash()`
        // (a streaming `hash.Hash`) fed the same bytes as `crypto.HashObj`
        // must produce the identical digest — i.e.
        // `HashObj(h) == GenericHashObj(factory.NewHash(), h)`. algod-rust's
        // `HashFactory` has no separate streaming-hash-object abstraction
        // (see `TestHashFactoryCreatingNewHashes` row), but `hash_bytes`
        // dispatch IS the code path every merkle-tree/vector-commitment leaf
        // hash goes through for a given `HashType` — so the equivalent,
        // non-vacuous cross-check is: does that dispatch path, for
        // `Sha512_256`, produce byte-identical output to hashing the same
        // `HashRep` bytes directly with the `Sha512_256` primitive?
        let msg = SizedMessage(37);
        let (prefix, data) = msg.to_be_hashed();

        let direct = {
            let mut hasher = Sha512_256::new();
            hasher.update(prefix);
            hasher.update(&data);
            hasher.finalize().to_vec()
        };

        let via_factory = HashFactory::new(HashType::Sha512_256).hash_bytes(&[prefix, &data]);

        assert_eq!(via_factory, direct);
    }

    #[test]
    fn test_build_propagates_array_marshal_error() {
        // TestErrorInMarshal (crypto/merklearray/merkle_test.go): `build()`
        // must propagate the underlying `Array::marshal` error rather than
        // panicking or silently dropping it.
        struct Nonmarshalable(usize);
        impl Array for Nonmarshalable {
            fn length(&self) -> u64 {
                self.0 as u64
            }
            fn marshal(&self, _pos: u64) -> Result<Box<dyn Hashable>, MerkleError> {
                Err(MerkleError::ArrayError("can't be marshaled".to_string()))
            }
        }

        let arr = Nonmarshalable(1);
        let result = build(&arr, HashFactory::new(HashType::Sha512_256));
        match result {
            Err(MerkleError::ArrayError(msg)) => assert!(msg.contains("can't be marshaled")),
            other => panic!("expected ArrayError, got {other:?}"),
        }
    }

    #[test]
    fn test_prove_duplicate_indices_dedups_and_still_verifies() {
        // TestProveDuplicateLeaves (crypto/merklearray/merkle_test.go):
        // `prove(&[i, i])` with a duplicated index must not error, and the
        // resulting proof must still verify, for both plain and VC trees.
        let data: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);

        let tree = build(&arr, factory).unwrap();
        let proof = tree.prove(&[3, 3]).unwrap();
        let root = tree.root();
        let elem = TestMessage(data[3].to_vec());
        verify(&root, &[(3, &elem)], &proof).expect("plain tree verify with duplicate-index proof");

        let vc_tree = build_vector_commitment_tree(&arr, factory).unwrap();
        let vc_proof = vc_tree.prove(&[3, 3]).unwrap();
        let vc_root = vc_tree.root();
        let vc_elem = TestMessage(data[3].to_vec());
        verify_vector_commitment(&vc_root, &[(3, &vc_elem)], &vc_proof)
            .expect("VC tree verify with duplicate-index proof");
    }

    #[test]
    fn test_tree_depth_field_matches_go_expected_depths_across_sizes() {
        // TestTreeDepthField (crypto/merklearray/merkle_test.go):
        // `prove(&[])`'s `tree_depth` for empty/1/2/3-element arrays, for
        // both plain and VC trees.
        let sizes_and_depths: [(usize, u8); 4] = [(0, 0), (1, 0), (2, 1), (3, 2)];
        for (size, expected_depth) in sizes_and_depths {
            let data: Vec<[u8; 32]> = (0..size as u8).map(|i| [i; 32]).collect();
            let arr = TestArray(data);
            let factory = HashFactory::new(HashType::Sha512_256);

            let vc_tree = build_vector_commitment_tree(&arr, factory).unwrap();
            let p = vc_tree.prove(&[]).unwrap();
            assert_eq!(p.tree_depth, expected_depth, "VC tree size {size}");

            let tree = build(&arr, factory).unwrap();
            let p = tree.prove(&[]).unwrap();
            assert_eq!(p.tree_depth, expected_depth, "plain tree size {size}");
        }
    }

    #[test]
    fn test_single_leaf_proof_msgpack_roundtrip_nonempty() {
        // TestMarshalUnmarshalSingleLeafProof (crypto/merklearray/
        // msgp_gen_test.go): encode -> decode round trip for a real
        // (non-empty-path) SingleLeafProof, not just the empty-shape check
        // `proof_encode_empty` covers.
        let data: Vec<[u8; 32]> = (0..8u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();
        let slp = tree.prove_single_leaf(3).unwrap();

        let encoded = slp.encode_msgpack();
        let (decoded, consumed) = SingleLeafProof::decode_msgpack(&encoded).expect("decode");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, slp);
    }

    #[test]
    fn test_single_leaf_proof_fixed_length_representation_fully_populated_at_max_depth() {
        // TestProofSerializationMaxTree (crypto/merklearray/proof_test.go):
        // at the maximum encodable tree depth, the fixed-length proof
        // representation is fully populated -- every MAX_ENCODED_TREE_DEPTH
        // path slot holds a real sibling digest, none of the zero-padding
        // shorter trees produce.
        let n = 1usize << MAX_ENCODED_TREE_DEPTH; // 65536 leaves
        let data: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                let mut d = [0u8; 32];
                d[0] = (i & 0xFF) as u8;
                d[1] = ((i >> 8) & 0xFF) as u8;
                d
            })
            .collect();
        let arr = TestArray(data);
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build_vector_commitment_tree(&arr, factory).unwrap();

        let slp = tree.prove_single_leaf(0).unwrap();
        assert_eq!(slp.proof.tree_depth as usize, MAX_ENCODED_TREE_DEPTH);
        assert_eq!(slp.proof.path.len(), MAX_ENCODED_TREE_DEPTH);

        let repr = slp.get_fixed_length_hashable_representation();
        let digest_size = factory.digest_size();
        let expected_len = 1 + MAX_ENCODED_TREE_DEPTH * digest_size;
        assert_eq!(repr.len(), expected_len);
        assert_eq!(repr[0], MAX_ENCODED_TREE_DEPTH as u8);

        for i in 0..MAX_ENCODED_TREE_DEPTH {
            let start = 1 + i * digest_size;
            let slot = &repr[start..start + digest_size];
            assert!(
                slot.iter().any(|&b| b != 0),
                "path slot {i} unexpectedly all-zero at max tree depth"
            );
        }
    }

    #[test]
    fn test_vc_array_sizes_match_go_expected_path_len_and_padded_len() {
        // TestVcSizes (crypto/merklearray/vectorCommitmentArray_test.go):
        // `pathLen`/`paddedLen`/`Length()` for a spread of array sizes.
        let cases: &[(usize, u8, u64)] = &[
            (0, 1, 1),
            (1, 1, 1),
            (2, 1, 2),
            (3, 2, 4),
            (4, 2, 4),
            (5, 3, 8),
            (9, 4, 16),
            (15, 4, 16),
            (16, 4, 16),
            (17, 5, 32),
        ];
        for &(size, expected_path_len, expected_padded_len) in cases {
            let data: Vec<[u8; 32]> = (0..size as u8).map(|i| [i; 32]).collect();
            let arr = TestArray(data);
            let vc = VectorCommitmentArray::new(&arr);
            assert_eq!(vc.path_len, expected_path_len, "size {size}");
            assert_eq!(vc.padded_len, expected_padded_len, "size {size}");
            assert_eq!(vc.length(), expected_padded_len, "size {size}");
        }
    }

    #[test]
    fn test_vc_array_padded_leaf_hash_matches_direct_element_hash() {
        // TestVcArrayPadding (crypto/merklearray/vectorCommitmentArray_test.go):
        // hashing a VC-array's marshaled leaf at the bit-reversed index for
        // a real element must equal directly hashing that element with the
        // "MX" (protocol.Message) prefix.
        let data: Vec<[u8; 32]> = (0..11u8).map(|i| [i; 32]).collect();
        let arr = TestArray(data.clone());
        let vc = VectorCommitmentArray::new(&arr);

        let factory = HashFactory::new(HashType::Sha512_256);
        let expected = factory.hash_bytes(&[b"MX", &data[1][..]]);

        let idx = merkle_tree_to_vector_commitment_index(1, 4).unwrap();
        let leaf = vc.marshal(idx).unwrap();
        let (prefix, leaf_data) = leaf.to_be_hashed();
        let actual = factory.hash_bytes(&[prefix, &leaf_data]);

        assert_eq!(actual, expected);
    }

    #[test]
    fn test_sig_part_proof_max_size_matches_go_constant() {
        // TestSigPartProofMaxSize (crypto/stateproof/weights_test.go): go's
        // hardcoded `SigPartProofMaxSize = 35353` constant
        // (crypto/stateproof/structs.go) must equal
        // `ProofMaxSizeByElements(StateProofTopVoters/2)`, where
        // `StateProofTopVoters` is bounded at 1024 (config.Consensus's
        // allocbound, config/consensus.go). algod-rust doesn't define a
        // named `SigPartProofMaxSize` constant of its own (proof-size DoS
        // protection is enforced structurally via the decode-time bound
        // checks tested above), but the underlying element-count-to-max-size
        // function is byte-exact with go's, so this pins the same
        // cross-check go's test does.
        const STATE_PROOF_TOP_VOTERS: usize = 1024;
        const SIG_PART_PROOF_MAX_SIZE: usize = 35353;
        assert_eq!(
            proof_max_size_by_elements(STATE_PROOF_TOP_VOTERS / 2),
            SIG_PART_PROOF_MAX_SIZE
        );
    }

    // ── Known-answer tests (KATs) ─────────────────────────────────────
    //
    // These vectors are copied verbatim from go-algorand's
    // `crypto/merklearray/merkle_test.go` (`KATsSHA256`, `KATsSUMHASH`,
    // `KATsSHA512_256`, `VCKATs`, pinned at v5.0.0-stable). Each entry's
    // `elements` are hex-encoded 32-byte `crypto.Digest` values wrapped
    // with the `protocol.Message` ("MX") HashID exactly like the Go
    // `TestData`/`TestArray` helper types this file's own `TestMessage`/
    // `TestArray` mirror, so these are genuine byte-exact go-algorand
    // known-answer vectors, not internally-derived round-trip checks.

    struct Kat {
        expected_root: &'static str,
        elements: &'static [&'static str],
    }

    fn kat_array(elements: &[&str]) -> TestArray {
        TestArray(
            elements
                .iter()
                .map(|hex_str| {
                    let bytes = hex::decode(hex_str).expect("valid hex in KAT vector");
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&bytes);
                    out
                })
                .collect(),
        )
    }

    const KATS_SHA256: &[Kat] = &[
        Kat {
            expected_root: "5a7fb9d3fb8976d942feac36d762b8d0530476c022c297582123eca18ad8c7b8",
            elements: &["d43c6748520a76f81fb8250aa9e1a656f073fff1e551562fad43e9fffb1ab88b"],
        },
        Kat {
            expected_root: "c9bc24bd5fc8961a8721458fd93044871c9009fe4c66b9614744dd6e9216d93f",
            elements: &[
                "27a9011335fc96dc095f348a6c9347d3c7cdd56c57c650297d87df95d13f770b",
                "5878453e4d5bce024b4ee07f6c57186868f3410348f5a7d601c0d9ce1efed239",
            ],
        },
        Kat {
            expected_root: "ad1828b8460ec541fdbeee2eb4f9d37cfad9da54c0c3a98b1eb20d24de9af6ce",
            elements: &[
                "44b5606ae49d81bc7f3451c4ff803998a8fe0057e22d6367080e5a155b661008",
                "70ce7df8bda42920f5e75ae788ee7b9809826a92701a4e0e490138380ea60f44",
                "77b439e99f764a1f6749e669b1361fe3bb5ce41beac4b5cd55fe51aa9efe3c67",
            ],
        },
        Kat {
            expected_root: "d78b0c411d1360bd6d49c755a60f9ada519942911411269637287bd0b5c19bab",
            elements: &[
                "faae213dd72151728a24c36f9aa3e07efbe326c058f85f6822c1dc2175e09d99",
                "29e90fcc4b1c9513bc155c018db796d07e97c7a5009bd7a5eed4281e93de9413",
                "f93c340847344999651c1bd71949cb974c7cad7bd421ccc677670f686ae520cc",
                "76a8ebfe26a3353c2702937191dd766215689e5a07bda60fffd48ecfc22084d4",
            ],
        },
        Kat {
            expected_root: "f8744f4648d1974c38fca858873006126d93f1a150f0eb7da1072fef83e66341",
            elements: &[
                "fc2d600b2e43457221e35fcf4275221f66d6ce250b8696879d7ce7a4974f975d",
                "a3fa0c2e13151fd3c3d002a5450819ae7150a1172decad45e2aa93056ab245b6",
                "eb0e437994a16b1c3b8dfee99b6e8630c7bbb12f88759eb774b4e3935c551106",
                "3a44dce2fba3f26f0e0ae2c47483e8cb1d815f9d9981f030edc380d4efac4f57",
                "52c4079055e96c3ef3114ca93188410e8a8a08aa7e53dfb2bb18c301756faf9e",
            ],
        },
    ];

    const KATS_SUMHASH: &[Kat] = &[
        Kat {
            expected_root: "a1951e9ec9d630a975fbbdf5fa290f66bf2c55fbf5ec5ad5de08d281a971d97a64a0475d6d93ddda4480b1dbaaf33f7d72f79f9076da029e148fca0ba354b58c",
            elements: &["d43c6748520a76f81fb8250aa9e1a656f073fff1e551562fad43e9fffb1ab88b"],
        },
        Kat {
            expected_root: "8b60182211195e366021236b8bd26b004f0773f41de837dff8c483357d26aff1c06c8692b96df11fe30b2c87e6400a005d7f6e71e9b3b1f39207fe4525719cd2",
            elements: &[
                "27a9011335fc96dc095f348a6c9347d3c7cdd56c57c650297d87df95d13f770b",
                "5878453e4d5bce024b4ee07f6c57186868f3410348f5a7d601c0d9ce1efed239",
            ],
        },
        Kat {
            expected_root: "8c427bfa1723d733b20ac58e2ce6c9791a25e9bdd57e1dc252e98b6b909a089e1c9077cea3852df6495cacbe750f41a777c593e5ce5d132d49b354b2790ae9a8",
            elements: &[
                "44b5606ae49d81bc7f3451c4ff803998a8fe0057e22d6367080e5a155b661008",
                "70ce7df8bda42920f5e75ae788ee7b9809826a92701a4e0e490138380ea60f44",
                "77b439e99f764a1f6749e669b1361fe3bb5ce41beac4b5cd55fe51aa9efe3c67",
            ],
        },
        Kat {
            expected_root: "09b34fb15d43b16a22e7830ede8df4f84f4b63f46af2f6843aaf36a08c5652bcdf033162e2002c658265f4395058af1b4cef13dee70ebef4ca2cd8e870bd50c6",
            elements: &[
                "faae213dd72151728a24c36f9aa3e07efbe326c058f85f6822c1dc2175e09d99",
                "29e90fcc4b1c9513bc155c018db796d07e97c7a5009bd7a5eed4281e93de9413",
                "f93c340847344999651c1bd71949cb974c7cad7bd421ccc677670f686ae520cc",
                "76a8ebfe26a3353c2702937191dd766215689e5a07bda60fffd48ecfc22084d4",
            ],
        },
        Kat {
            expected_root: "6a55c0f451c211e1c961871cc0bb640c103768f0d25ddfa0b1c1d054e92adcd1480cdca21af805da887540d343fe78a3a515c761becc7e66371b740f6ff13b6b",
            elements: &[
                "fc2d600b2e43457221e35fcf4275221f66d6ce250b8696879d7ce7a4974f975d",
                "a3fa0c2e13151fd3c3d002a5450819ae7150a1172decad45e2aa93056ab245b6",
                "eb0e437994a16b1c3b8dfee99b6e8630c7bbb12f88759eb774b4e3935c551106",
                "3a44dce2fba3f26f0e0ae2c47483e8cb1d815f9d9981f030edc380d4efac4f57",
                "52c4079055e96c3ef3114ca93188410e8a8a08aa7e53dfb2bb18c301756faf9e",
            ],
        },
    ];

    const KATS_SHA512_256: &[Kat] = &[
        Kat {
            expected_root: "dfa54c2b7683cd5397b032bbec11ec1b77b9fbec5a56c9e9420f6b9980784034",
            elements: &["d43c6748520a76f81fb8250aa9e1a656f073fff1e551562fad43e9fffb1ab88b"],
        },
        Kat {
            expected_root: "75cf3a3659502f9326dffa72da5166ebde1d13f6529c922324874644f4b7616e",
            elements: &[
                "27a9011335fc96dc095f348a6c9347d3c7cdd56c57c650297d87df95d13f770b",
                "5878453e4d5bce024b4ee07f6c57186868f3410348f5a7d601c0d9ce1efed239",
            ],
        },
        Kat {
            expected_root: "07b13353277a9ccb6b424f573ab4fc9e268a0127cebc4996529240b5e29b6de9",
            elements: &[
                "44b5606ae49d81bc7f3451c4ff803998a8fe0057e22d6367080e5a155b661008",
                "70ce7df8bda42920f5e75ae788ee7b9809826a92701a4e0e490138380ea60f44",
                "77b439e99f764a1f6749e669b1361fe3bb5ce41beac4b5cd55fe51aa9efe3c67",
            ],
        },
        Kat {
            expected_root: "32fb55ce4b38bef49a608ab2e2750cff16321af6222be11497e91af9fc92a53f",
            elements: &[
                "faae213dd72151728a24c36f9aa3e07efbe326c058f85f6822c1dc2175e09d99",
                "29e90fcc4b1c9513bc155c018db796d07e97c7a5009bd7a5eed4281e93de9413",
                "f93c340847344999651c1bd71949cb974c7cad7bd421ccc677670f686ae520cc",
                "76a8ebfe26a3353c2702937191dd766215689e5a07bda60fffd48ecfc22084d4",
            ],
        },
        Kat {
            expected_root: "1758e2c625df2b3c6285b78b667bdd7b0056cd351cf5e4b67834ce941b0154c2",
            elements: &[
                "fc2d600b2e43457221e35fcf4275221f66d6ce250b8696879d7ce7a4974f975d",
                "a3fa0c2e13151fd3c3d002a5450819ae7150a1172decad45e2aa93056ab245b6",
                "eb0e437994a16b1c3b8dfee99b6e8630c7bbb12f88759eb774b4e3935c551106",
                "3a44dce2fba3f26f0e0ae2c47483e8cb1d815f9d9981f030edc380d4efac4f57",
                "52c4079055e96c3ef3114ca93188410e8a8a08aa7e53dfb2bb18c301756faf9e",
            ],
        },
    ];

    const VC_KATS: &[Kat] = &[
        Kat {
            expected_root: "dfa54c2b7683cd5397b032bbec11ec1b77b9fbec5a56c9e9420f6b9980784034",
            elements: &["d43c6748520a76f81fb8250aa9e1a656f073fff1e551562fad43e9fffb1ab88b"],
        },
        Kat {
            expected_root: "75cf3a3659502f9326dffa72da5166ebde1d13f6529c922324874644f4b7616e",
            elements: &[
                "27a9011335fc96dc095f348a6c9347d3c7cdd56c57c650297d87df95d13f770b",
                "5878453e4d5bce024b4ee07f6c57186868f3410348f5a7d601c0d9ce1efed239",
            ],
        },
        Kat {
            expected_root: "38f50a41de0aec7fe0e4f4f78f1f540d5dc611d190a0cece6f0128ea2a027f5e",
            elements: &[
                "44b5606ae49d81bc7f3451c4ff803998a8fe0057e22d6367080e5a155b661008",
                "70ce7df8bda42920f5e75ae788ee7b9809826a92701a4e0e490138380ea60f44",
                "77b439e99f764a1f6749e669b1361fe3bb5ce41beac4b5cd55fe51aa9efe3c67",
            ],
        },
        Kat {
            expected_root: "95b34f1dfc41fed48115ca31bd43225dff93f540387c230acfa643e267f88d78",
            elements: &[
                "faae213dd72151728a24c36f9aa3e07efbe326c058f85f6822c1dc2175e09d99",
                "29e90fcc4b1c9513bc155c018db796d07e97c7a5009bd7a5eed4281e93de9413",
                "f93c340847344999651c1bd71949cb974c7cad7bd421ccc677670f686ae520cc",
                "76a8ebfe26a3353c2702937191dd766215689e5a07bda60fffd48ecfc22084d4",
            ],
        },
        Kat {
            expected_root: "97772675fdec70b3010ef08b57f3cbf1e6f7b23f41115076bcc34add8d8c0a1b",
            elements: &[
                "fc2d600b2e43457221e35fcf4275221f66d6ce250b8696879d7ce7a4974f975d",
                "a3fa0c2e13151fd3c3d002a5450819ae7150a1172decad45e2aa93056ab245b6",
                "eb0e437994a16b1c3b8dfee99b6e8630c7bbb12f88759eb774b4e3935c551106",
                "3a44dce2fba3f26f0e0ae2c47483e8cb1d815f9d9981f030edc380d4efac4f57",
                "52c4079055e96c3ef3114ca93188410e8a8a08aa7e53dfb2bb18c301756faf9e",
            ],
        },
    ];

    fn run_merkle_tree_kats(kats: &[Kat], hash_type: HashType) {
        for (idx, kat) in kats.iter().enumerate() {
            let arr = kat_array(kat.elements);
            let tree = build(&arr, HashFactory::new(hash_type))
                .unwrap_or_else(|e| panic!("KAT {idx} ({hash_type:?}) failed to build: {e:?}"));
            let root_hex = hex::encode(tree.root());
            assert_eq!(
                root_hex, kat.expected_root,
                "mismatched root on KAT {idx} for {hash_type:?}"
            );
        }
    }

    #[test]
    fn test_merkle_tree_kats() {
        // Mirrors go-algorand's TestMerkleTreeKATs (merkle_test.go).
        run_merkle_tree_kats(KATS_SHA512_256, HashType::Sha512_256);
        run_merkle_tree_kats(KATS_SUMHASH, HashType::Sumhash);
        run_merkle_tree_kats(KATS_SHA256, HashType::Sha256);
    }

    #[test]
    fn test_vc_kats() {
        // Mirrors go-algorand's TestVCKATs (merkle_test.go).
        for (idx, kat) in VC_KATS.iter().enumerate() {
            let arr = kat_array(kat.elements);
            let tree = build_vector_commitment_tree(&arr, HashFactory::new(HashType::Sha512_256))
                .unwrap_or_else(|e| panic!("VC KAT {idx} failed to build: {e:?}"));
            let root_hex = hex::encode(tree.root());
            assert_eq!(
                root_hex, kat.expected_root,
                "mismatched root on VC KAT {idx}"
            );
        }
    }

    // ── Concatenated proof round-trip tests ───────────────────────────
    // Mirrors go-algorand's crypto/merklearray/proof_test.go:
    // TestConcatenatedProofsMissingChild / TestConcatenatedProofsFullTree /
    // TestConcatenatedProofsOneLeaf / TestProofDeserializationError /
    // TestMaxSizeCalculation.

    /// Reconstruct a proof path from a flat concatenated buffer, mirroring
    /// go's `proof_test.go`'s local `recomputePath` helper (used to sanity
    /// check `GetConcatenatedProof`'s output independently of
    /// `proof_data_to_single_leaf_proof`).
    fn recompute_path(mut p: &[u8], digest_size: usize) -> Vec<GenericDigest> {
        let mut path = Vec::new();
        while !p.is_empty() {
            let (chunk, rest) = p.split_at(digest_size);
            path.push(chunk.to_vec());
            p = rest;
        }
        path
    }

    fn run_concatenated_proof_round_trip(num_leaves: usize, prove_idx: u64) {
        let data: Vec<[u8; 32]> = (0..num_leaves)
            .map(|i| {
                let mut buf = [0u8; 32];
                buf[0] = i as u8;
                buf[1] = 0xAB;
                buf
            })
            .collect();
        let arr = TestArray(data.clone());
        let factory = HashFactory::new(HashType::Sha512_256);
        let tree = build(&arr, factory).unwrap();

        let p = tree.prove_single_leaf(prove_idx).unwrap();
        let concatenated = p.get_concatenated_proof();
        let computed_path = recompute_path(&concatenated, factory.digest_size());

        // The concatenated proof, reassembled by hand, verifies correctly.
        let hand_reassembled = Proof {
            tree_depth: p.proof.tree_depth,
            path: computed_path,
            hash_factory: p.proof.hash_factory,
        };
        let elem = TestMessage(data[prove_idx as usize].to_vec());
        verify(&tree.root(), &[(prove_idx, &elem)], &hand_reassembled)
            .expect("hand-reassembled concatenated proof should verify");

        // `proof_data_to_single_leaf_proof` reconstructs the same proof from
        // the concatenated bytes plus the hash-type name alone.
        let recomputed =
            proof_data_to_single_leaf_proof(p.proof.hash_factory.hash_type.as_str(), &concatenated)
                .expect("valid concatenated proof should decode");
        assert_eq!(recomputed.proof.tree_depth, p.proof.tree_depth);

        verify(&tree.root(), &[(prove_idx, &elem)], &recomputed.proof)
            .expect("proof reconstructed from concatenated bytes should verify");
    }

    #[test]
    fn test_concatenated_proofs_missing_child() {
        // 7 leaves: proving leaf 6 crosses a level with a missing sibling.
        run_concatenated_proof_round_trip(7, 6);
    }

    #[test]
    fn test_concatenated_proofs_full_tree() {
        // 8 leaves: a perfectly full tree, no missing children anywhere.
        run_concatenated_proof_round_trip(8, 6);
    }

    #[test]
    fn test_concatenated_proofs_one_leaf() {
        run_concatenated_proof_round_trip(1, 0);
    }

    #[test]
    fn test_proof_deserialization_error() {
        // 1 byte is not a multiple of SHA-256's 32-byte digest size.
        let err = proof_data_to_single_leaf_proof(HashType::Sha256.as_str(), &[1u8])
            .expect_err("mismatched-length proof bytes must be rejected");
        assert_eq!(err, MerkleError::ProofLengthDigestSizeMismatch);
    }

    #[test]
    fn test_max_size_calculation() {
        // Ensure the manually specified ProofMaxSizeByElements matches the
        // (here, hand-derived rather than autogenerated) ProofMaxSize --
        // mirrors go's cross-check between the manual and msgp-generated
        // implementations.
        assert_eq!(
            proof_max_size_by_elements(MAX_NUM_LEAVES_ON_ENCODED_TREE / 2),
            proof_max_size()
        );
    }
}
