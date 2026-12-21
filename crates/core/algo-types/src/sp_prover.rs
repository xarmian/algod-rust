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

//! go's `stateproof.spProver` (`stateproof/builder.go:43-53`, v5.1.1) as the
//! state-proof worker serializes it into the `provers` table of
//! `stateproof.sqlite` (`persistProver` / `getProver`, `stateproof/db.go`),
//! issue #2687: the prover's persisted fields
//! (`crypto/stateproof.ProverPersistedFields`), the voters' address map, the
//! voters block header and the state-proof message.
//!
//! The types keep go's nil/empty distinctions that show in the encoding (a
//! nil `*Prover`, a nil `*merklearray.Tree`, a nil `Layer`, a nil
//! `GenericDigest`), and [`SpProver::decode`] reads a blob the way go's
//! generated `UnmarshalMsg` does (map form only, unknown keys rejected,
//! allocation bounds, a repeated key decoded into the value already there).
//! The encoder is `algo_codec::canonical_encode_sp_prover`.

use std::collections::BTreeMap;

use serde_bytes::ByteBuf;

use crate::rmp_decode;
use crate::{Address, BlockHeader, HashFactory, MerkleSignature, Participant, StateProofMessage};

/// go `stateproof.VotersAllocBound` (`crypto/stateproof/prover.go`): the
/// bound of `Participants` and of `spProver.AddrToPos`.
pub const VOTERS_ALLOC_BOUND: usize = 1024;

/// go `merklearray.MaxEncodedTreeDepth`.
pub const MAX_ENCODED_TREE_DEPTH: usize = 16;

/// go `merklearray.MaxNumLeavesOnEncodedTree`.
pub const MAX_NUM_LEAVES_ON_ENCODED_TREE: usize = 1 << MAX_ENCODED_TREE_DEPTH;

type Result<T> = algo_error::Result<T>;

/// go `merklearray.Tree` (`crypto/merklearray/merkle.go`). `levels[i]` is
/// `None` for a nil `Layer`, a digest `None` for a nil `GenericDigest`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MerkleArrayTree {
    /// `lvls`, at most `MaxEncodedTreeDepth + 1` layers.
    pub levels: Vec<Option<Vec<Option<ByteBuf>>>>,
    /// `nl`.
    pub num_of_elements: u64,
    /// `hsh`.
    pub hash: HashFactory,
    /// `vc`.
    pub is_vector_commitment: bool,
}

/// go `stateproof.ProverPersistedFields` (`crypto/stateproof/prover.go`), the
/// serialized part of a `stateproof.Prover`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProverPersistedFields {
    /// `data`: the message hash being signed.
    pub data: [u8; 32],
    /// `rnd`.
    pub round: u64,
    /// `parts`, at most [`VOTERS_ALLOC_BOUND`].
    pub participants: Vec<Participant>,
    /// `parttree`; `None` is go's nil pointer.
    pub parttree: Option<MerkleArrayTree>,
    /// `lnprv`.
    pub ln_proven_weight: u64,
    /// `prv`.
    pub proven_weight: u64,
    /// `str`.
    pub strength_target: u64,
}

/// go `stateproof.spProver` (`stateproof/builder.go:43-53`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SpProver {
    /// `prv`: the embedded `*stateproof.Prover`; `None` is nil (go's
    /// `getProver` reports such a row as corrupted).
    pub prover: Option<ProverPersistedFields>,
    /// `addr`: go's `map[Address]uint64`; a nil and an empty map encode
    /// alike (omitted), so `BTreeMap` (go's sorted key order) is enough.
    pub addr_to_pos: BTreeMap<Address, u64>,
    /// `hdr`: the voters block header.
    pub voters_hdr: BlockHeader,
    /// `msg`: the state-proof message.
    pub message: StateProofMessage,
}

impl SpProver {
    /// go `protocol.Decode(raw, &spProver{})` (`getProver`, `db.go:192-213`):
    /// a map (or nil) only, unknown keys and over-bound containers are
    /// errors, bytes after the value are allowed (`protocol.DecodeMsgp`).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        rmp_decode::check_msgpack_depth(bytes)?;
        let _session = rmp_decode::decode_session();
        let mut s = Self::default();
        let mut rd = bytes;
        Self::decode_into(&mut rd, &mut s)?;
        Ok(s)
    }

    fn decode_into(rd: &mut &[u8], s: &mut Self) -> Result<()> {
        for _ in 0..map_fields(rd, s)? {
            let key = rmp_decode::read_key_bytes(rd)?;
            match key {
                b"prv" => rmp_decode::read_pointer_into(
                    rd,
                    &mut s.prover,
                    ProverPersistedFields::decode_into,
                )?,
                b"addr" => read_addr_to_pos_into(rd, &mut s.addr_to_pos)?,
                b"hdr" => BlockHeader::decode_into(rd, &mut s.voters_hdr)?,
                b"msg" => StateProofMessage::decode_into(rd, &mut s.message)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

/// go `stateproof.sigFromAddr` (`stateproof/signer.go`), the
/// `protocol.StateProofSigTag` gossip message.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SigFromAddrWire {
    /// `a`.
    pub signer_address: Address,
    /// `r`.
    pub round: u64,
    /// `s`; `None` is go's zero signature (the field is not required).
    pub sig: Option<MerkleSignature>,
}

impl SigFromAddrWire {
    /// go `protocol.Decode(bytes, &sigFromAddr)`, with [`SpProver::decode`]'s
    /// rules.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        rmp_decode::check_msgpack_depth(bytes)?;
        let _session = rmp_decode::decode_session();
        let mut s = Self::default();
        let rd = &mut &bytes[..];
        for _ in 0..map_fields(rd, &mut s)? {
            let key = rmp_decode::read_key_bytes(rd)?;
            match key {
                b"a" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.signer_address.0)?,
                b"r" => s.round = rmp_decode::read_u64(rd)?,
                b"s" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.sig, MerkleSignature::decode_into)?
                }
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(s)
    }
}

/// go's `AddrToPos` decode (`stateproof/msgp_gen.go`): `ReadMapHeaderBytes`,
/// more than [`VOTERS_ALLOC_BOUND`] entries is `msgp.ErrOverflow`, nil makes
/// the map nil, otherwise the entries are added to the map already there.
fn read_addr_to_pos_into(rd: &mut &[u8], m: &mut BTreeMap<Address, u64>) -> Result<()> {
    if rmp_decode::try_read_nil(rd) {
        m.clear();
        return Ok(());
    }
    let n = rmp_decode::read_map_len(rd)? as usize;
    if n > VOTERS_ALLOC_BOUND {
        return Err(overflow("AddrToPos", n, VOTERS_ALLOC_BOUND));
    }
    for _ in 0..n {
        let addr = rmp_decode::read_address_go_compat(rd)?;
        let pos = rmp_decode::read_u64(rd)?;
        m.insert(addr, pos);
    }
    Ok(())
}

fn overflow(what: &str, n: usize, bound: usize) -> algo_error::AlgoError {
    algo_error::AlgoError::Codec {
        source: format!("msgp: {what}: {n} exceeds the allocation bound {bound}").into(),
        context: "sp_prover".into(),
    }
}

impl ProverPersistedFields {
    /// go `stateproof.Prover.UnmarshalMsg` (`crypto/stateproof/msgp_gen.go`):
    /// the persisted fields, decoded into the value already there.
    fn decode_into(rd: &mut &[u8], s: &mut Self) -> Result<()> {
        for _ in 0..map_fields(rd, s)? {
            let key = rmp_decode::read_key_bytes(rd)?;
            match key {
                b"data" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.data)?,
                b"rnd" => s.round = rmp_decode::read_u64(rd)?,
                b"parts" => {
                    rmp_decode::read_slice_into(
                        rd,
                        &mut s.participants,
                        VOTERS_ALLOC_BOUND,
                        Participant::default,
                        Participant::decode_into,
                    )?;
                }
                b"parttree" => rmp_decode::read_pointer_into(
                    rd,
                    &mut s.parttree,
                    MerkleArrayTree::decode_into,
                )?,
                b"lnprv" => s.ln_proven_weight = rmp_decode::read_u64(rd)?,
                b"prv" => s.proven_weight = rmp_decode::read_u64(rd)?,
                b"str" => s.strength_target = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl MerkleArrayTree {
    /// go `merklearray.Tree.UnmarshalMsg` (`crypto/merklearray/msgp_gen.go`).
    fn decode_into(rd: &mut &[u8], s: &mut Self) -> Result<()> {
        for _ in 0..map_fields(rd, s)? {
            let key = rmp_decode::read_key_bytes(rd)?;
            match key {
                b"lvls" => {
                    rmp_decode::read_slice_into(
                        rd,
                        &mut s.levels,
                        MAX_ENCODED_TREE_DEPTH + 1,
                        || None,
                        |rd, layer| {
                            rmp_decode::read_slice_into_opt(
                                rd,
                                layer,
                                MAX_NUM_LEAVES_ON_ENCODED_TREE,
                                || None,
                                read_generic_digest_into,
                            )
                        },
                    )?;
                }
                b"nl" => s.num_of_elements = rmp_decode::read_u64(rd)?,
                b"hsh" => HashFactory::decode_into(rd, &mut s.hash)?,
                b"vc" => s.is_vector_commitment = rmp_decode::read_bool(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

/// The field count of a go struct (`msgp.ReadMapHeaderBytes` in a generated
/// `UnmarshalMsg`): nil resets `s` to its zero value and has no fields, a map
/// its entries, anything else (an array included, msgp 1.1.66) is an error.
fn map_fields<T: Default>(rd: &mut &[u8], s: &mut T) -> Result<u32> {
    if rmp_decode::try_read_nil(rd) {
        *s = T::default();
        return Ok(0);
    }
    rmp::decode::read_map_len(rd).map_err(|e| algo_error::AlgoError::Codec {
        source: format!("msgp: read map header: {e}").into(),
        context: "sp_prover".into(),
    })
}

/// go `crypto.GenericDigest.UnmarshalMsg`: at most `MaxHashDigestSize`
/// bytes; nil stays nil.
fn read_generic_digest_into(rd: &mut &[u8], e: &mut Option<ByteBuf>) -> Result<()> {
    *e = if rmp_decode::try_read_nil(rd) {
        None
    } else {
        Some(rmp_decode::read_bounded_bytebuf(
            rd,
            rmp_decode::MAX_HASH_DIGEST_SIZE,
        )?)
    };
    Ok(())
}
