// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The catchpoint msgpack decoders against go-algorand's generated ones on a
//! mutated corpus: every struct key with a value of every msgpack shape, every
//! shape of key, repeated keys, every truncation, the allocbound limits
//! (`tools/catchpoint-decode-oracle/main.go`, which documents the row format).

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::Read;

use algo_ledger::catchpoint::msgp_compat::{
    decode_base_account_data, decode_base_online_account_data, decode_catchpoint_file_header,
    decode_catchpoint_snapshot_chunk, decode_resources_data,
};
use algo_ledger::catchpoint::types::CatchpointResourcesData;
use algo_ledger::catchpoint::CatchpointError;

/// The bytes of a go `string` in any shape go reads one from.
fn string(v: &rmpv::Value) -> Vec<u8> {
    match v {
        rmpv::Value::Nil => Vec::new(),
        rmpv::Value::Array(a) => a.iter().map(|e| e.as_u64().unwrap_or(0) as u8).collect(),
        v => v.as_slice().expect("a string").to_vec(),
    }
}

/// A `TealKeyValue` kept as raw msgpack, as the entries it stands for.
fn teal_key_value(raw: &[u8]) -> Vec<u8> {
    let mut entries = BTreeMap::new();
    if !raw.is_empty() {
        let kv = rmpv::decode::read_value(&mut &raw[..]).unwrap();
        for (key, value) in kv.as_map().unwrap() {
            let (mut kind, mut bytes, mut uint) = (0, Vec::new(), 0);
            for (field, v) in value.as_map().map_or(&[][..], Vec::as_slice) {
                match &string(field)[..] {
                    b"tt" => kind = v.as_u64().unwrap_or(0),
                    b"tb" => bytes = string(v),
                    _ => uint = v.as_u64().unwrap_or(0),
                }
            }
            entries.insert(string(key), (kind, bytes, uint));
        }
    }
    format!("{entries:?}").into_bytes()
}

fn resource(raw: &[u8]) -> Result<CatchpointResourcesData, CatchpointError> {
    let mut r = decode_resources_data(raw)?;
    r.key_value = teal_key_value(&r.key_value);
    r.global_state = teal_key_value(&r.global_state);
    Ok(r)
}

/// `None` when Rust answers `raw` as go does.
fn difference<T: Debug + PartialEq>(
    decode: impl Fn(&[u8]) -> Result<T, CatchpointError>,
    raw: &[u8],
    go: &str,
) -> Option<String> {
    let rust = decode(raw);
    let canonical = match go {
        "-" => return rust.ok().map(|v| format!("go rejects, rust: {v:?}")),
        "=" => raw.to_vec(),
        reencoded => hex::decode(reencoded).unwrap(),
    };
    let expected = decode(&canonical).expect("go's own encoding");
    match rust {
        Err(e) => Some(format!("go accepts, rust: {e}")),
        Ok(v) if v != expected => Some(format!("rust: {v:?}\n  go: {expected:?}")),
        Ok(_) => None,
    }
}

#[test]
fn mutated_sections_decode_as_in_go() {
    let mut rows = String::new();
    flate2::read::GzDecoder::new(&include_bytes!("fixtures/catchpoint_decode_go.txt.gz")[..])
        .read_to_string(&mut rows)
        .unwrap();
    let (mut accepted, mut rejected, mut wrong) = (0, 0, Vec::new());
    for row in rows.lines() {
        let [kind, input, go] = row.split(' ').collect::<Vec<_>>()[..] else {
            panic!("bad row {row}");
        };
        let raw = hex::decode(input).unwrap();
        *(if go == "-" {
            &mut rejected
        } else {
            &mut accepted
        }) += 1;
        let diff = match kind {
            "account" => difference(decode_base_account_data, &raw, go),
            "resource" => difference(resource, &raw, go),
            "online" => difference(decode_base_online_account_data, &raw, go),
            "header" => difference(decode_catchpoint_file_header, &raw, go),
            "chunk" => difference(decode_catchpoint_snapshot_chunk, &raw, go),
            _ => panic!("bad row {row}"),
        };
        if let Some(d) = diff {
            wrong.push(format!("{kind} {input}\n  {d}"));
        }
    }
    assert!(accepted > 1500 && rejected > 8000, "{accepted} {rejected}");
    assert!(
        wrong.is_empty(),
        "{} rows differ:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(40)].join("\n")
    );
}
