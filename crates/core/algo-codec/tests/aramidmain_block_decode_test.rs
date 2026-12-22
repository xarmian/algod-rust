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

//! aramidmain block 23132701 (issue #2439): a payment whose note is 8535
//! bytes, legal under `aramidmain-v1.0/3` (`MaxTxnNoteBytes` 131072). The
//! fixtures are the `GET /v2/blocks/{r}?format=msgpack` bodies served by
//! https://algod.aramidmain.a-wallet.net (go-algorand v4.7.3), byte for byte.
//!
//! go's msgp `allocbound` of `note` is `bounds.MaxTxnNoteBytes`, the maximum
//! of `MaxAbsoluteTxnNoteBytes` over every LOADED consensus protocol
//! (`config.checkSetAllocBounds`, run again by
//! `SetConfigurableConsensusProtocols` for a `consensus.json`). aramidmain's
//! file for go v4.7.3 left that field out (0), so the bound stayed 4096 and
//! go v5 rejects this block, loaded or not (`msgp: length overflow: 8535 >
//! 4096 at Txn at 0 at Payset`, issue #2441). The current file sets it to
//! 131072 and go v5.1.2-stable decodes the block (issue #2599); algod-rust
//! matches go in both cases. The go verdicts are the `Block` entries of
//! `fixtures/aramidmain/go_v5.1.2*.json` in `algo-types`
//! (`tools/custom-consensus-oracle`).
//!
//! `install_consensus_overrides` is a process-global write-once: this test
//! binary holds this one test only.

use algo_codec::{
    canonical_encode_block, compute_block_digest, decode_block, decode_block_response,
};
use algo_types::consensus::{
    built_in_consensus_protocols, install_consensus_overrides,
    preload_consensus_protocols_with_bundle,
};

const BUNDLE: &str = include_str!("../../../../bin/algod-rust/consensus/aramidmain-consensus.json");
const BUNDLE_V4: &str =
    include_str!("../../algo-types/tests/fixtures/aramidmain/consensus_v4.7.3.json");
const GO: &str = include_str!("../../algo-types/tests/fixtures/aramidmain/go_v5.1.2.json");
const GO_V4: &str =
    include_str!("../../algo-types/tests/fixtures/aramidmain/go_v5.1.2_consensus_v4.7.3.json");
const BLOCK_23132701: &[u8] = include_bytes!("fixtures/aramidmain/block_23132701.msgpack");
const BLOCK_23132702: &[u8] = include_bytes!("fixtures/aramidmain/block_23132702.msgpack");

/// The `block` value of a `{"block", "cert"}` response, as the served bytes.
fn block_bytes(body: &[u8]) -> &[u8] {
    let mut rd = body;
    let n = rmp::decode::read_map_len(&mut rd).expect("response map");
    for _ in 0..n {
        let klen = rmp::decode::read_str_len(&mut rd).expect("key") as usize;
        let (key, after) = rd.split_at(klen);
        let vlen = algo_types::msgpack_value_len(after).expect("value");
        if key == b"block" {
            return &after[..vlen];
        }
        rd = &after[vlen..];
    }
    panic!("no block key");
}

#[test]
fn aramidmain_block_with_a_large_note_decodes_once_the_file_sets_the_absolute_note_cap() {
    // Built-in table only: go's verdict (bounds.MaxTxnNoteBytes = 4096).
    let err = decode_block_response(BLOCK_23132701).expect_err("4096-byte note bound");
    assert!(
        format!("{err:?}").contains("8535"),
        "the note's length header is what is refused: {err:?}"
    );

    // The v4.7.3 file: `MaxAbsoluteTxnNoteBytes` is unset (0), no bound is
    // raised.
    let v4 = preload_consensus_protocols_with_bundle(
        None,
        built_in_consensus_protocols(),
        Some(BUNDLE_V4),
    )
    .unwrap();
    for p in v4.values() {
        algo_types::consensus::check_set_alloc_bounds(p);
    }
    assert_eq!(algo_types::go_msgp::bounds::MAX_TXN_NOTE_BYTES.get(), 4096);
    let go_v4: serde_json::Value = serde_json::from_str(GO_V4).unwrap();
    assert_eq!(
        go_v4["Block"]["Err"],
        "msgp: length overflow: 8535 > 4096 at Txn at 0 at Payset"
    );
    let err = decode_block_response(BLOCK_23132701).expect_err("still the 4096-byte bound");
    assert!(
        format!("{err:?}").contains("8535"),
        "the note's length header is what is refused: {err:?}"
    );

    // The current file, installed as `--network aramidmain` does.
    let merged =
        preload_consensus_protocols_with_bundle(None, built_in_consensus_protocols(), Some(BUNDLE))
            .unwrap();
    install_consensus_overrides(&merged);
    let go: serde_json::Value = serde_json::from_str(GO).unwrap();
    assert_eq!(go["Block"]["Err"], "");
    assert_eq!(go["Block"]["NoteLen"], 8535);
    let resp = decode_block_response(BLOCK_23132701).expect("aramidmain block decodes");
    assert_eq!(resp.block.round.0, 23_132_701);
    assert_eq!(resp.block.payset.len(), 1);
    assert_eq!(resp.block.payset[0].txn.note.len(), 8535);
    assert!(resp.cert.is_some());
    let raw = block_bytes(BLOCK_23132701);
    let blk = decode_block(raw).unwrap();
    assert!(canonical_encode_block(&blk) == raw, "canonical re-encode");
    let next = decode_block_response(BLOCK_23132702).unwrap().block;
    assert_eq!(compute_block_digest(&blk).0, next.branch);
}
