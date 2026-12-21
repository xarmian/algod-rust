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

//! Issue #2687: `stateproof.sqlite` interchange with go-algorand v5.1.1.
//!
//! The fixtures under `tests/fixtures/stateproof_db/` come from
//! `tools/stateproof-db-oracle` (go's own `stateproof` package code, rebuilt
//! and diffed by `.github/workflows/stateproof-db-oracle.yml`):
//!
//! - `go_written.sqlite`: the file go's `makeStateProofDB`, `addPendingSig`
//!   and `persistProver` write for fixed inputs;
//! - `go_written.dump.json`: go's reading of it (schema, rows, `getProver`
//!   and `loadSignaturesIntoProver` of each prover row, the proof it builds);
//! - `prover_decode_go.jsonl`: go's `protocol.Decode` verdict and re-encoding
//!   of hand-built `spProver` blobs;
//! - `sig_decode_go.jsonl`: the same for hand-built signatures (a `sigs` row)
//!   and `sigFromAddr` gossip messages (issue #2801);
//! - `rust_written.dump.json`: go's reading of the file
//!   [`write_the_rust_written_file`] writes (the workflow runs this test with
//!   `STATEPROOF_DB_RUST_OUT` and dumps the result with go).

use std::path::{Path, PathBuf};

use algo_consensus_crypto::{merklesig, stateproof as crypto_sp};
use algo_ledger::stateproof_worker::{
    db, prover_entry_of, sp_prover_of, state_proof_body_from_crypto, ProverEntry, SigCollector,
    SigFromAddr,
};
use algo_types::sp_prover::SpProver;
use serde_json::Value;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/stateproof_db")
}

fn read_json(name: &str) -> Value {
    let text = std::fs::read_to_string(fixture_dir().join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A copy of the committed go-written file, opened the way algod-rust's
/// worker opens it (`open_state_proof_db`: no migration at `user_version` 2).
fn open_go_written() -> (tempfile::TempDir, rusqlite::Connection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
    std::fs::copy(fixture_dir().join("go_written.sqlite"), &path).unwrap();
    let conn = db::open_state_proof_db(Some(&path)).unwrap();
    (dir, conn)
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

/// The schema rows go dumps (`sqlite_master` ordered by type, name).
fn schema_of(conn: &rusqlite::Connection) -> Vec<Value> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name",
        )
        .unwrap();
    stmt.query_map([], |r| {
        Ok(serde_json::json!({
            "type": r.get::<_, String>(0)?,
            "name": r.get::<_, String>(1)?,
            "tbl_name": r.get::<_, String>(2)?,
            "sql": r.get::<_, String>(3)?,
        }))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

/// What go's `OracleDump` reports for one prover row, computed by
/// algod-rust: decode, re-encode, `getProver`, the loaded signatures (without
/// and with verification) and the proof.
fn check_prover_row(conn: &rusqlite::Connection, want: &Value) {
    let round = u(&want["round"]);
    let raw: Vec<u8> = conn
        .query_row(
            "SELECT prover FROM provers WHERE round = ?1",
            [round as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        hex::encode(&raw),
        s(&want["prover"]),
        "round {round}: row bytes"
    );

    let decoded = SpProver::decode(&raw);
    if !s(&want["decode_error"]).is_empty() {
        assert!(decoded.is_err(), "round {round}: go fails to decode");
        return;
    }
    let decoded = decoded.unwrap_or_else(|e| panic!("round {round}: {e}"));
    let reencoded = algo_codec::canonical_encode_sp_prover(&decoded);
    assert_eq!(
        hex::encode(&reencoded),
        s(&want["reencode"]),
        "round {round}: re-encode"
    );
    assert_eq!(want["reencode_equal"], Value::Bool(reencoded == raw));
    assert_eq!(decoded.voters_hdr.round.0, u(&want["voters_hdr_round"]));
    assert_eq!(
        hex::encode(algo_codec::canonical_encode_block_header(
            &decoded.voters_hdr
        )),
        s(&want["voters_hdr"]),
        "round {round}: voters header"
    );
    assert_eq!(
        hex::encode(algo_codec::compute_block_header_digest(&decoded.voters_hdr).0),
        s(&want["voters_hdr_hash"]),
        "round {round}: voters header hash"
    );
    assert_eq!(
        hex::encode(algo_codec::canonical_encode_state_proof_message(
            &decoded.message
        )),
        s(&want["message"])
    );
    assert_eq!(
        hex::encode(algo_ledger::apply_stateproof::state_proof_message_hash(
            &decoded.message
        )),
        s(&want["message_hash"])
    );
    let addr_to_pos: Vec<Value> = decoded
        .addr_to_pos
        .iter()
        .map(|(a, p)| serde_json::json!({"addr": hex::encode(a.0), "pos": p}))
        .collect();
    assert_eq!(Value::Array(addr_to_pos), want["addr_to_pos"]);

    // go getProver
    let got = db::get_prover(conn, round);
    if !s(&want["get_prover"]).is_empty() {
        let err = got.unwrap_err();
        assert_eq!(err.to_string(), s(&want["get_prover"]), "round {round}");
        return;
    }
    let got = got.unwrap();
    assert_eq!(got, decoded);
    let fields = got.prover.as_ref().unwrap();
    assert_eq!(hex::encode(fields.data), s(&want["data"]));
    assert_eq!(fields.round, u(&want["prover_round"]));
    assert_eq!(fields.proven_weight, u(&want["proven_weight"]));
    assert_eq!(fields.ln_proven_weight, u(&want["ln_proven_weight"]));
    assert_eq!(fields.strength_target, u(&want["strength_target"]));
    let parts: Vec<Value> = fields
        .participants
        .iter()
        .map(|p| {
            let pk = p.pk.clone().unwrap_or_default();
            serde_json::json!({
                "commitment": hex::encode(pk.commitment),
                "key_lifetime": pk.key_lifetime,
                "weight": p.weight,
            })
        })
        .collect();
    assert_eq!(Value::Array(parts), want["participants"]);
    assert_eq!(
        fields.parttree.is_none(),
        want["parttree_nil"].as_bool().unwrap()
    );
    if let Some(tree) = &fields.parttree {
        assert_eq!(
            hex::encode(algo_codec::canonical_encode_merkle_array_tree(tree)),
            s(&want["parttree"])
        );
    }

    // go loadSignaturesIntoProver (insertSig without verification), then the
    // same signatures verified into a fresh prover.
    let mut sigs = db::get_pending_sigs_for_round(conn, fields.round).unwrap();
    sigs.sort_by_key(|p| p.signer.0);
    let mut loaded = prover_entry_of(got.clone()).unwrap();
    let mut load_errors = Vec::new();
    for p in &sigs {
        if let Err(e) = loaded.collector.insert_sig(p.signer, p.sig.clone(), false) {
            load_errors.push(e.to_string());
        }
    }
    assert_eq!(
        load_errors.len(),
        want["load_errors"].as_array().unwrap().len(),
        "round {round}: {load_errors:?}"
    );
    assert_eq!(
        loaded.collector.prover.signed_weight(),
        u(&want["signed_weight"])
    );
    let mut verified = prover_entry_of(got.clone()).unwrap();
    let mut verify_errors = 0;
    for p in &sigs {
        if verified
            .collector
            .insert_sig(p.signer, p.sig.clone(), true)
            .is_err()
        {
            verify_errors += 1;
        }
    }
    assert_eq!(
        verify_errors,
        want["verify_errors"].as_array().unwrap().len()
    );
    assert_eq!(
        verified.collector.prover.signed_weight(),
        u(&want["verified_weight"])
    );
    assert_eq!(
        loaded.collector.prover.ready(),
        want["ready"].as_bool().unwrap()
    );
    if !s(&want["proof"]).is_empty() {
        let proof = loaded.collector.prover.create_proof().unwrap();
        let body = state_proof_body_from_crypto(&proof);
        assert_eq!(
            hex::encode(algo_codec::canonical_encode_state_proof_body(&body)),
            s(&want["proof"]),
            "round {round}: the proof built from the loaded prover"
        );
    }

    // The runtime prover written back is the same row.
    assert_eq!(
        algo_codec::canonical_encode_sp_prover(&sp_prover_of(&loaded)),
        algo_codec::canonical_encode_sp_prover(&normalized(&got)),
    );
}

/// `got` as a runtime prover represents it (a nil tree, layer or digest has
/// no runtime counterpart); identical for every prover go's `createProver`
/// makes.
fn normalized(got: &SpProver) -> SpProver {
    sp_prover_of(&prover_entry_of(got.clone()).unwrap())
}

/// A `sigs` row: sprnd, signer, sig, from_this_node, the column types.
type SigRow = (i64, Vec<u8>, Vec<u8>, i64, String);

/// Issue #2687 criterion (a): algod-rust opens the go-written file and reads
/// the same schema, signatures and provers go does.
#[test]
fn go_written_file_reads_back_like_go() {
    let want = read_json("go_written.dump.json");
    let (_dir, conn) = open_go_written();

    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(user_version, want["user_version"].as_i64().unwrap());
    assert_eq!(Value::Array(schema_of(&conn)), want["schema"]);

    let mut stmt = conn
        .prepare(
            "SELECT sprnd, signer, sig, from_this_node,
             typeof(sprnd) || ',' || typeof(signer) || ',' || typeof(sig) || ',' || typeof(from_this_node)
             FROM sigs ORDER BY sprnd, signer",
        )
        .unwrap();
    let rows: Vec<SigRow> = stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let want_sigs = want["sigs"].as_array().unwrap();
    assert_eq!(rows.len(), want_sigs.len());
    for ((sprnd, signer, sig, from_this_node, types), w) in rows.iter().zip(want_sigs) {
        assert_eq!(*sprnd, w["sprnd"].as_i64().unwrap());
        assert_eq!(hex::encode(signer), s(&w["signer"]));
        assert_eq!(hex::encode(sig), s(&w["sig"]));
        assert_eq!(*from_this_node, w["from_this_node"].as_i64().unwrap());
        assert_eq!(types, s(&w["types"]));
        let (decoded, _) = algo_consensus_crypto::merklesig::Signature::from_msgpack(sig).unwrap();
        assert_eq!(
            decoded.to_msgpack(),
            *sig,
            "the signature re-encodes as stored"
        );
    }
    // algod-rust's own reader of the table sees the same signatures.
    let pending = db::get_pending_sigs_for_round(&conn, 512).unwrap();
    assert_eq!(pending.len(), want_sigs.len());

    let want_provers = want["provers"].as_array().unwrap();
    let rounds: Vec<i64> = conn
        .prepare("SELECT round FROM provers ORDER BY round")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rounds,
        want_provers
            .iter()
            .map(|p| p["round"].as_i64().unwrap())
            .collect::<Vec<_>>()
    );
    for p in want_provers {
        check_prover_row(&conn, p);
    }
}

/// go's `protocol.Decode` verdict on each hand-built `spProver` blob: the
/// same accept/reject, the same nil prover, the same re-encoding.
#[test]
fn prover_decode_matches_go() {
    let text = std::fs::read_to_string(fixture_dir().join("prover_decode_go.jsonl")).unwrap();
    let mut n = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Value = serde_json::from_str(line).unwrap();
        let name = s(&case["name"]);
        let raw = hex::decode(s(&case["hex"])).unwrap();
        let got = SpProver::decode(&raw);
        assert_eq!(
            got.is_ok(),
            case["decode_ok"].as_bool().unwrap(),
            "{name}: {got:?} (go: {})",
            case["error"]
        );
        if let Ok(sp) = got {
            assert_eq!(
                sp.prover.is_none(),
                case["prover_nil"].as_bool().unwrap(),
                "{name}"
            );
            assert_eq!(
                hex::encode(algo_codec::canonical_encode_sp_prover(&sp)),
                s(&case["reencode"]),
                "{name}: re-encode"
            );
        }
        n += 1;
    }
    assert!(n >= 30, "{n} cases");
}

/// go's `protocol.Decode` on hand-built `sigs` rows and `sigFromAddr` gossip
/// messages (issue #2801, `vkey` required since go v5.1.2): the same
/// accept/reject, the same re-encoding.
#[test]
fn signature_decode_matches_go() {
    let text = std::fs::read_to_string(fixture_dir().join("sig_decode_go.jsonl")).unwrap();
    let mut wrong = Vec::new();
    let (mut n, mut missing_vkey) = (0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Value = serde_json::from_str(line).unwrap();
        let raw = hex::decode(s(&case["hex"])).unwrap();
        let got = match s(&case["kind"]) {
            "sig" => merklesig::Signature::from_msgpack(&raw).map(|(sig, _)| sig.to_msgpack()),
            _ => SigFromAddr::from_msgpack(&raw).map(|sfa| sfa.to_msgpack()),
        };
        let go_error = s(&case["error"]);
        let same = match &got {
            Ok(enc) => go_error.is_empty() && hex::encode(enc) == s(&case["reencode"]),
            Err(_) => !go_error.is_empty(),
        };
        if !same {
            wrong.push(format!("{} {}: {got:?}", case["kind"], case["name"]));
        }
        missing_vkey += go_error.contains("missing required field: vkey") as usize;
        n += 1;
    }
    assert!(n >= 50 && missing_vkey >= 14, "{n} cases, {missing_vkey}");
    assert!(wrong.is_empty(), "differ from go:\n{}", wrong.join("\n"));
}

/// Issue #2687 criterion (b): algod-rust writes `stateproof.sqlite` with its
/// own code -- `open_state_proof_db` (schema), `add_pending_sig` and
/// `persist_prover` -- for go's fixed inputs, the round-512 prover rebuilt
/// from its parts (`Prover::make_prover` over the participants' commitment
/// tree, the message hash), and gets go's bytes in every row. The workflow
/// sets `STATEPROOF_DB_RUST_OUT` and lets go dump the file
/// (`rust_written.dump.json`, equal to go's dump of its own file).
#[test]
fn write_the_rust_written_file() {
    let (_go_dir, go_conn) = open_go_written();
    let out_dir = tempfile::tempdir().unwrap();
    let out = match std::env::var_os("STATEPROOF_DB_RUST_OUT") {
        Some(p) => PathBuf::from(p),
        None => out_dir.path().join(db::STATE_PROOF_FILE_NAME),
    };
    let _ = std::fs::remove_file(&out);

    {
        let conn = db::open_state_proof_db(Some(&out)).unwrap();
        for p in db::get_pending_sigs_for_round(&go_conn, 512).unwrap() {
            db::add_pending_sig(&conn, 512, &p).unwrap();
        }

        let rounds: Vec<i64> = go_conn
            .prepare("SELECT round FROM provers ORDER BY round")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for round in rounds {
            let round = round as u64;
            let raw: Vec<u8> = go_conn
                .query_row(
                    "SELECT prover FROM provers WHERE round = ?1",
                    [round as i64],
                    |r| r.get(0),
                )
                .unwrap();
            let decoded = SpProver::decode(&raw).unwrap();
            let sp = if round == 512 {
                rebuild_prover(&decoded)
            } else {
                decoded
            };
            db::persist_prover(&conn, round, &sp).unwrap();
        }
    }

    // Every row algod-rust wrote is go's, byte for byte.
    let conn = rusqlite::Connection::open(&out).unwrap();
    for table in ["sigs", "provers"] {
        let q = if table == "sigs" {
            "SELECT sprnd, signer, sig, from_this_node FROM sigs ORDER BY sprnd, signer"
        } else {
            "SELECT round, prover, 0, 0 FROM provers ORDER BY round"
        };
        let read = |c: &rusqlite::Connection| -> Vec<(i64, Vec<u8>, Value)> {
            c.prepare(q)
                .unwrap()
                .query_map([], |r| {
                    let third = match r.get_ref(2)? {
                        rusqlite::types::ValueRef::Blob(b) => Value::String(hex::encode(b)),
                        other => Value::from(other.as_i64().unwrap_or(-1)),
                    };
                    Ok((r.get(0)?, r.get(1)?, third))
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(read(&conn), read(&go_conn), "table {table}");
    }
    assert_eq!(schema_of(&conn), schema_of(&go_conn));
    drop(conn);
    assert!(
        !Path::new(&format!("{}-wal", out.display())).exists(),
        "closing the last connection checkpoints the WAL"
    );
}

/// The round-512 prover built the way `create_prover_entry` builds one:
/// `make_prover(message hash, round, proven weight, participants, commitment
/// tree of the participants, strength target)`.
fn rebuild_prover(go: &SpProver) -> SpProver {
    let fields = go.prover.as_ref().unwrap();
    let participants: Vec<crypto_sp::Participant> = fields
        .participants
        .iter()
        .map(|p| {
            let pk = p.pk.clone().unwrap();
            crypto_sp::Participant {
                pk: algo_consensus_crypto::merklesig::Verifier {
                    commitment: pk.commitment,
                    key_lifetime: pk.key_lifetime,
                },
                weight: p.weight,
            }
        })
        .collect();
    let tree = algo_ledger::voters::commit_participants(&participants).unwrap();
    let msg_hash = algo_ledger::apply_stateproof::state_proof_message_hash(&go.message);
    let prover = crypto_sp::Prover::make_prover(
        msg_hash,
        fields.round,
        fields.proven_weight,
        participants,
        tree,
        fields.strength_target,
    )
    .unwrap();
    let entry = ProverEntry {
        collector: SigCollector::new(prover, go.addr_to_pos.clone()),
        message: go.message.clone(),
        voters_hdr: go.voters_hdr.clone(),
    };
    sp_prover_of(&entry)
}

/// The committed dump go made of the algod-rust-written file is go's dump of
/// its own file: the two files hold the same data for go.
#[test]
fn go_reads_the_rust_written_file_as_its_own() {
    assert_eq!(
        read_json("rust_written.dump.json"),
        read_json("go_written.dump.json")
    );
}
