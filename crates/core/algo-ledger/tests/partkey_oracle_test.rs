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

//! Participation key files are read, migrated and refused as go does
//! (issue #2906). Fixture: `tools/partkey-oracle/run.sh`.

use std::collections::HashMap;
use std::io::Read;

use algo_consensus_crypto::merklesig::index_to_round;
use algo_ledger::erasable_db::ErasableDb;
use algo_ledger::participation::restore_participation;
use serde_json::{json, Value};
use sha2::{Digest, Sha512_256};

/// Every schema object and version row of the file, as the oracle lists them.
fn after(db: &ErasableDb) -> Vec<String> {
    let mut out = Vec::new();
    for sql in [
        "SELECT 'table ' || m.name || ' ' || (SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_table_info(m.name) ORDER BY cid)) FROM sqlite_master m WHERE m.type='table' ORDER BY m.name",
        "SELECT 'index ' || name FROM sqlite_master WHERE type='index' ORDER BY name",
        "SELECT 'version ' || quote(tablename) || ' ' || quote(version) FROM schema ORDER BY tablename",
    ] {
        let Ok(mut stmt) = db.conn().prepare(sql) else {
            continue; // no schema table
        };
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
        out.extend(rows.map(Result::unwrap));
    }
    out
}

fn read(db: &ErasableDb) -> Value {
    let part = match restore_participation(db) {
        Ok(part) => part,
        Err(e) => return json!({"err": e.to_string()}),
    };
    let mut got = json!({
        "parent": hex::encode(part.parent.0),
        "first": part.first_valid.0,
        "last": part.last_valid.0,
        "dilution": part.key_dilution,
        "vrf": hex::encode([&part.vrf.pk.0[..], part.vrf.sk.as_bytes()].concat()),
        "voting": hex::encode(part.voting.to_msgpack()),
    });
    if let Some(secrets) = part.state_proof_secrets {
        let context = &secrets.signer_context;
        got["has_state_proof"] = json!(true);
        got["state_proof"] = json!(hex::encode(context.to_msgpack()));
        // go divides by the lifetime, so without one it has no list
        if context.key_lifetime != 0 && !secrets.ephemeral_keys.is_empty() {
            let keys = secrets.ephemeral_keys.iter().zip(0..);
            got["state_proof_keys"] = keys
                .map(|(key, i)| {
                    let round = index_to_round(context.first_valid, context.key_lifetime, i);
                    let hash = Sha512_256::digest(key.to_msgpack());
                    format!("{round} {}", hex::encode(hash))
                })
                .collect();
        }
    }
    // the oracle leaves out what is zero
    got.as_object_mut().unwrap().retain(|_, v| *v != json!(0));
    got
}

/// A damaged secret is refused by msgp in both; the wording inside msgp is not
/// go's (`Codec` errors name the reader), what is written around it is.
fn without_msgp_wording(row: &mut Value, go: &Value) {
    let Some(text) = go["err"].as_str() else {
        return;
    };
    let Some(at) = ["msgp: ", "Unknown field: "]
        .iter()
        .find_map(|p| text.find(p))
    else {
        return;
    };
    let ours = row["err"].as_str().unwrap_or("<no error>");
    if ours.starts_with(&text[..at]) && !ours.starts_with("sql: ") && ours != "<no error>" {
        row["err"] = go["err"].clone();
    }
}

#[test]
fn partkey_files_are_read_as_in_go() {
    let mut text = String::new();
    flate2::read::GzDecoder::new(&include_bytes!("fixtures/partkey_go.jsonl.gz")[..])
        .read_to_string(&mut text)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sql = |v: &Value| -> Vec<String> {
        let list = v["sql"].as_array().unwrap();
        list.iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let mut bases = HashMap::new();
    let (mut rows, mut wrong) = (0, Vec::new());
    for line in text.lines() {
        let mut row: Value = serde_json::from_str(line).unwrap();
        if let Some(name) = row["define"].as_str() {
            bases.insert(name.to_string(), sql(&row));
            continue;
        }
        rows += 1;
        let db = ErasableDb::open(dir.path().join(format!("{rows}"))).unwrap();
        for stmt in bases[row["base"].as_str().unwrap()]
            .iter()
            .chain(&sql(&row))
        {
            db.conn().execute_batch(stmt).unwrap();
        }
        let mut got = read(&db);
        got["after"] = json!(after(&db));

        let row = row.as_object_mut().unwrap();
        row.remove("sql");
        without_msgp_wording(&mut got, &Value::Object(row.clone()));
        let (name, base) = (row.remove("name").unwrap(), row.remove("base").unwrap());
        if got != Value::Object(row.clone()) {
            let (mut go, mut us) = (Vec::new(), Vec::new());
            for key in [
                "err", "parent", "first", "last", "dilution", "vrf", "voting",
            ]
            .into_iter()
            .chain([
                "has_state_proof",
                "state_proof",
                "state_proof_keys",
                "after",
            ]) {
                let (g, u) = (row.get(key), got.get(key));
                if g != u {
                    go.push(format!("{key}: {g:?}"));
                    us.push(format!("{key}: {u:?}"));
                }
            }
            wrong.push(format!("{base} {name}\n  go {go:?}\n  us {us:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {rows} rows differ:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(25)].join("\n")
    );
    assert_eq!(rows, 362);
}
