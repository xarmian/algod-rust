// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What go's `apply.Heartbeat` answers to some thousand heartbeats
//! (`tools/heartbeat-oracle`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};

use algo_ledger::apply::apply_heartbeat;
use algo_ledger::{LedgerState, LedgerStore};
use algo_types::consensus::consensus_params_for_version;
use algo_types::{AccountData, AccountStatus};
use flate2::read::GzDecoder;
use serde::Deserialize;

#[derive(Deserialize)]
struct Headers {
    proto: String,
    headers: BTreeMap<u64, String>,
}

#[derive(Deserialize)]
struct Row {
    round: u64,
    txn: String,
    status: u8,
    eligible: bool,
    vote_id: String,
    key_dilution: u64,
    last_proposed: u64,
    last_heartbeat: u64,
    #[serde(default)]
    failure: String,
    #[serde(default)]
    after: u64,
}

#[test]
fn heartbeats_are_answered_as_in_go() {
    let rows = GzDecoder::new(&include_bytes!("fixtures/heartbeat_go.jsonl.gz")[..]);
    let mut store = LedgerState::new();
    let mut consensus = None;
    let mut n = 0;
    for line in BufReader::new(rows).lines().map(Result::unwrap) {
        if line.starts_with(r#"{"proto""#) {
            let go: Headers = serde_json::from_str(&line).unwrap();
            store = LedgerState::new();
            for (round, header) in &go.headers {
                let header = hex::decode(header).unwrap();
                store.put_block(*round, &go.proto, &header, &[]).unwrap();
            }
            consensus = consensus_params_for_version(&go.proto);
            continue;
        }
        let go: Row = serde_json::from_str(&line).unwrap();
        let txn = hex::decode(&go.txn).unwrap();
        let txn = algo_codec::decode_signed_txn_stream(&txn)
            .unwrap()
            .remove(0)
            .txn;
        let voter = txn.heartbeat.as_ref().unwrap().address;
        let account = AccountData {
            status: match go.status {
                0 => AccountStatus::Offline,
                1 => AccountStatus::Online,
                _ => AccountStatus::NotParticipating,
            },
            incentive_eligible: go.eligible,
            vote_id: Some(hex::decode(&go.vote_id).unwrap().try_into().unwrap()),
            vote_key_dilution: go.key_dilution,
            last_proposed: go.last_proposed,
            last_heartbeat: go.last_heartbeat,
            ..Default::default()
        };
        store.set_account(&voter, account);
        let answer = match apply_heartbeat(&mut store, &txn, go.round, consensus.as_ref().unwrap())
        {
            Ok(_) => (
                String::new(),
                store.get_account(&voter).unwrap().last_heartbeat,
            ),
            Err(e) => (e.to_string(), 0),
        };
        assert_eq!(answer, (go.failure, go.after), "{line}");
        n += 1;
    }
    assert_eq!(n, 6000);
}
