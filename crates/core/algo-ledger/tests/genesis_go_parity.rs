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

//! What go-algorand makes of a genesis.json, and what we make of it: the texts
//! it refuses and why, the genesis id and hash, the genesis block, and the
//! accounts and totals of the ledger that is opened from it. The rows were
//! recorded with `tools/genesis-oracle/main.go`.

use algo_ledger::genesis::{
    genesis_hash, make_genesis_block, parse_genesis_json, populate_store, read_genesis_text,
    seed_account_totals_from_genesis,
};
use algo_ledger::{LedgerStore, SqliteLedger};
use algo_types::{raw_text, Address};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};

/// What `body` gives, in the shape of a recorded row.
fn ours(body: &[u8], accounts: &Value) -> Value {
    let genesis = match parse_genesis_json(&raw_text::encode(body)) {
        Ok(g) => g,
        Err(e) => return json!({ "decode": String::from_utf8_lossy(&e.to_bytes()) }),
    };
    let id = format!("{}-{}", genesis.network, genesis.id);
    let mut row = json!({
        "id": STANDARD.encode(raw_text::decode(&id)),
        "hash": STANDARD.encode(genesis_hash(&genesis)),
    });
    let mut ledger = SqliteLedger::open_in_memory().unwrap();
    let block = make_genesis_block(&genesis).and_then(|block| {
        ledger.begin_block()?;
        populate_store(&mut ledger, &genesis)?;
        seed_account_totals_from_genesis(&mut ledger, &genesis)?;
        ledger.commit_block()?;
        Ok(block)
    });
    let block = match block {
        Ok(b) => b,
        Err(e) => {
            row["refused"] = e.to_string().into();
            return row;
        }
    };
    row["block"] = STANDARD
        .encode(algo_codec::canonical_encode_block(&block))
        .into();
    let read = |a: &Value| {
        let addr = a["addr"].as_str().unwrap();
        let acct = ledger
            .get_account(&Address::from_algorand_string(addr).unwrap())
            .unwrap_or_default();
        let key = |k: &[u8]| STANDARD.encode(k);
        let data = json!({
            "Vote": key(&acct.vote_id.unwrap_or([0; 32])),
            "Sel": key(&acct.selection_id.unwrap_or([0; 32])),
            "StPrf": key(&acct.state_proof_id.unwrap_or([0; 64])),
            "Fst": acct.vote_first_valid,
            "Lst": acct.vote_last_valid,
            "KD": acct.vote_key_dilution,
            "Base": acct.rewards_base,
        });
        json!({
            "addr": addr, "status": acct.status as u8, "algos": acct.micro_algos, "data": data,
        })
    };
    row["accounts"] = accounts
        .as_array()
        .into_iter()
        .flatten()
        .map(read)
        .collect();
    let t = ledger.account_totals();
    row["totals"] = [t.online, t.offline, t.not_participating]
        .iter()
        .flat_map(|c| [c.money, c.reward_units])
        .collect();
    row
}

#[test]
fn a_genesis_file_is_read_as_go_reads_it() {
    let text = include_str!("fixtures/genesis_go.jsonl");
    let mut wrong = Vec::new();
    let mut rows = 0;
    for line in text.lines() {
        let mut go: Value = serde_json::from_str(line).unwrap();
        rows += 1;
        let row = go.as_object_mut().unwrap();
        let name = row.remove("name").unwrap();
        let body = STANDARD
            .decode(row.remove("body").unwrap().as_str().unwrap())
            .unwrap();
        for a in row
            .get_mut("accounts")
            .into_iter()
            .flat_map(|a| a.as_array_mut().unwrap())
        {
            a["data"] = serde_json::from_str(a["data"].as_str().unwrap()).unwrap();
        }
        let mut got = ours(&body, &go["accounts"]);
        // go's text of a refusal is part of ours; a panic has none
        if let (Some(why), Some(text)) = (go["refused"].as_str(), got["refused"].as_str()) {
            if why == "panic" || text.contains(why) {
                got["refused"] = why.into();
            }
        }
        if got != go {
            wrong.push(format!("{name}:\n  go   {go}\n  ours {got}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {rows} rows differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(rows, 144);
}

/// go's `goal` made or can read all of them, so no field may be unknown.
#[test]
fn the_genesis_files_of_this_repository_are_read() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for file in [
        "benchmarks/corpus/small/genesis.json",
        "benchmarks/corpus/small-catchpoint/genesis.json",
        "benchmarks/corpus/testnet-prefix50/genesis.json",
        "bin/algod-rust/genesis/aramidmain-genesis.json",
        "bin/algod-rust/genesis/voimain-genesis.json",
        "docker/algod/genesis/alphanet/genesis.json",
        "docker/algod/genesis/betanet/genesis.json",
        "docker/algod/genesis/devnet/genesis.json",
        "docker/algod/genesis/fnet/genesis.json",
        "docker/algod/genesis/mainnet/genesis.json",
        "docker/algod/genesis/testnet/genesis.json",
        "docker/localnet-rust/data/genesis.json",
    ] {
        let text = read_genesis_text(&root.join(file)).unwrap();
        let genesis = parse_genesis_json(&text).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(!genesis.alloc.is_empty(), "{file}");
    }
}
