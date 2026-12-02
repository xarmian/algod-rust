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

//! go's msgp encoding of `stateproof.spProver` (`stateproof/msgp_gen.go`,
//! v5.1.1), the blob `persistProver` writes into the `provers` table of
//! `stateproof.sqlite` (issue #2687). The decoder is
//! `algo_types::sp_prover::SpProver::decode`.

use algo_types::canonical::{
    canonical_encode_hash_factory, canonical_encode_participant,
    canonical_encode_state_proof_message, write_uint, CanonicalMap,
};
use algo_types::sp_prover::{MerkleArrayTree, ProverPersistedFields, SpProver};

use crate::canonical::canonical_encode_block_header;

/// go `protocol.Encode(&spProver)`: keys `addr`, `hdr`, `msg`, `prv`, each
/// omitted when empty (`len(AddrToPos) == 0`, `MsgIsZero`, a nil `Prover`);
/// a non-nil `Prover` is written even when all its fields are zero.
pub fn canonical_encode_sp_prover(p: &SpProver) -> Vec<u8> {
    let mut m = CanonicalMap::new();
    if !p.addr_to_pos.is_empty() {
        // go: keys sorted with `SortAddress` (byte order), each an
        // `Address.MarshalMsg` (a 32-byte bin, also for the zero address).
        let mut buf = Vec::new();
        rmp::encode::write_map_len(&mut buf, p.addr_to_pos.len() as u32).unwrap();
        for (addr, pos) in &p.addr_to_pos {
            rmp::encode::write_bin(&mut buf, &addr.0).unwrap();
            write_uint(&mut buf, *pos);
        }
        m.push_encoded("addr", &buf);
    }
    m.add_map("hdr", canonical_encode_block_header(&p.voters_hdr));
    m.add_map("msg", canonical_encode_state_proof_message(&p.message));
    if let Some(prover) = &p.prover {
        m.push_encoded("prv", &canonical_encode_prover_persisted_fields(prover));
    }
    m.encode()
}

/// go `stateproof.Prover.MarshalMsg` (`crypto/stateproof/msgp_gen.go`): the
/// embedded `ProverPersistedFields`, keys `data`, `lnprv`, `parts`,
/// `parttree`, `prv`, `rnd`, `str`, omitempty; `parttree` is omitted only
/// for a nil pointer.
pub fn canonical_encode_prover_persisted_fields(p: &ProverPersistedFields) -> Vec<u8> {
    let mut m = CanonicalMap::new();
    // go: omitted when `Data == MessageHash{}`, otherwise all 32 bytes.
    m.add_bytes("data", &p.data);
    m.add_u64("lnprv", p.ln_proven_weight);
    if !p.participants.is_empty() {
        let mut buf = Vec::new();
        rmp::encode::write_array_len(&mut buf, p.participants.len() as u32).unwrap();
        for part in &p.participants {
            buf.extend_from_slice(&canonical_encode_participant(part));
        }
        m.push_encoded("parts", &buf);
    }
    if let Some(tree) = &p.parttree {
        m.push_encoded("parttree", &canonical_encode_merkle_array_tree(tree));
    }
    m.add_u64("prv", p.proven_weight);
    m.add_u64("rnd", p.round);
    m.add_u64("str", p.strength_target);
    m.encode()
}

/// go `merklearray.Tree.MarshalMsg`: keys `hsh`, `lvls`, `nl`, `vc`,
/// omitempty; a nil `Layer` and a nil `GenericDigest` are msgpack nil, an
/// empty non-nil digest a zero-length bin (`msgp.AppendBytes`).
pub fn canonical_encode_merkle_array_tree(t: &MerkleArrayTree) -> Vec<u8> {
    let mut m = CanonicalMap::new();
    m.add_map("hsh", canonical_encode_hash_factory(&t.hash));
    if !t.levels.is_empty() {
        let mut buf = Vec::new();
        rmp::encode::write_array_len(&mut buf, t.levels.len() as u32).unwrap();
        for layer in &t.levels {
            match layer {
                None => rmp::encode::write_nil(&mut buf).unwrap(),
                Some(digests) => {
                    rmp::encode::write_array_len(&mut buf, digests.len() as u32).unwrap();
                    for d in digests {
                        match d {
                            None => rmp::encode::write_nil(&mut buf).unwrap(),
                            Some(b) => rmp::encode::write_bin(&mut buf, b).unwrap(),
                        }
                    }
                }
            }
        }
        m.push_encoded("lvls", &buf);
    }
    m.add_u64("nl", t.num_of_elements);
    m.add_bool("vc", t.is_vector_commitment);
    m.encode()
}
