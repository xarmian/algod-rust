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

//! Light block headers and their vector commitment against go-algorand
//! (`tools/light-header-oracle`), also for a header whose SHA-256 commitment is
//! all zeros: go still writes it, because the field is a slice there and only an
//! empty slice is left out.

use algo_consensus_crypto::light_block_header::{LightBlockHeader, LightBlockHeaderArray};
use algo_consensus_crypto::merklearray::{
    build_vector_commitment_tree, HashFactory, HashType, Hashable,
};
use algo_ledger::stateproof_message::to_light_block_header;
use algo_types::{BlockHeader, Round};
use serde_json::Value;

fn light(proto: &str, round: u64, gh: u8, seed: u8, tc: u8) -> LightBlockHeader {
    let header = BlockHeader {
        round: Round(round),
        current_protocol: proto.to_string(),
        genesis_hash: [gh; 32],
        seed: [seed; 32],
        txn256: [tc; 32],
        ..BlockHeader::default()
    };
    to_light_block_header(&header)
}

fn rows(kind: &str) -> Vec<Value> {
    include_str!("fixtures/light_headers_go.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["kind"] == kind)
        .collect()
}

fn byte(row: &Value, key: &str) -> u8 {
    u8::try_from(row[key].as_u64().unwrap()).unwrap()
}

#[test]
fn the_commitment_of_a_block_without_transactions_is_not_zero() {
    let rows = rows("empty_block");
    assert_eq!(rows.len(), 1);
    let commitments = algo_validate::merkle::compute_payset_commitments(
        &algo_types::Block::default(),
        false,
        true,
        false,
        None,
    );
    assert_eq!(rows[0]["txn256"], hex::encode(commitments.txn256.unwrap()));
}

#[test]
fn light_headers_encode_as_in_go() {
    let rows = rows("header");
    assert_eq!(rows.len(), 200);
    let mut wrong = Vec::new();
    for row in &rows {
        let header = light(
            row["proto"].as_str().unwrap(),
            row["round"].as_u64().unwrap(),
            byte(row, "gh"),
            byte(row, "seed"),
            byte(row, "tc"),
        );
        let (prefix, data) = header.to_be_hashed();
        assert_eq!(prefix, row["prefix"].as_str().unwrap().as_bytes());
        if hex::encode(&data) != row["encoded"].as_str().unwrap() {
            wrong.push(format!("{row}\n  rust: {}", hex::encode(&data)));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn commitments_and_proofs_over_light_headers_match_go() {
    let rows = rows("commitment");
    assert_eq!(rows.len(), 45);
    for row in &rows {
        let proto = row["proto"].as_str().unwrap();
        let headers = (1..=row["count"].as_u64().unwrap())
            .map(|r| {
                let tc = if r % 3 == 0 { 0 } else { (r % 255 + 1) as u8 };
                light(proto, r, 7, (r % 251) as u8, tc)
            })
            .collect();
        let tree = build_vector_commitment_tree(
            &LightBlockHeaderArray(headers),
            HashFactory::new(HashType::Sha256),
        )
        .unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            row["root"].as_str().unwrap(),
            "{row}"
        );
        let proof = tree
            .prove_single_leaf(row["index"].as_u64().unwrap())
            .unwrap();
        assert_eq!(
            hex::encode(proof.get_concatenated_proof()),
            row["proof"].as_str().unwrap(),
            "{row}"
        );
        assert_eq!(
            u64::from(proof.proof.tree_depth),
            row["tree_depth"],
            "{row}"
        );
    }
}
