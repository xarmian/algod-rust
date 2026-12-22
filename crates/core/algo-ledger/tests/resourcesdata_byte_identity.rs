// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rows of the `resources` table are go's, byte for byte.
//!
//! The fixture is what go's own setters (`ResourcesData.SetAssetData`,
//! `SetAppData`) leave for every pair of a holding (local state) and
//! parameters, coming from every other pair: `tools/apply-oracle`, `rows`.

use std::io::{BufRead, BufReader};

use algo_ledger::sqlite::{build_app_resource_data, build_asset_resource_data};
use algo_types::{
    Address, AppLocalState, AppParams, AssetHolding, AssetParams, StateSchema, TealValue,
};
use flate2::read::GzDecoder;

#[derive(serde::Deserialize)]
struct GoRow {
    app: bool,
    from: String,
    holds: String,
    params: String,
    row: String,
}

/// The holding, local state and parameters by the names of rows.go.
fn row(go: &GoRow) -> algo_codec::ResourcesData {
    let someone = Address([0xa1; 32]);
    let key = || [(b"k".to_vec(), TealValue::Uint(0))].into();
    let is = |name: &str, of: &str| name == of;
    if go.app {
        let local = (!go.holds.is_empty()).then(|| AppLocalState {
            schema: StateSchema {
                num_uint: if is("schema", &go.holds) { 2 } else { 0 },
                num_byte_slice: 0,
            },
            key_value: if is("key", &go.holds) {
                key()
            } else {
                Default::default()
            },
        });
        let mut params = AppParams::default();
        match go.params.as_str() {
            "program" => {
                params.approval_program = vec![6];
                params.clear_state_program = vec![6];
            }
            "version" => params.version = 1,
            "sponsor" => params.size_sponsor = someone,
            "global" => params.global_state = key(),
            _ => {}
        }
        let params = (!go.params.is_empty()).then_some(params);
        return build_app_resource_data(local.as_ref(), params.as_ref(), 7);
    }
    let holding = (!go.holds.is_empty()).then(|| AssetHolding {
        amount: if is("amount", &go.holds) { 5 } else { 0 },
        frozen: is("frozen", &go.holds),
    });
    let mut params = AssetParams::default();
    match go.params.as_str() {
        "total" => {
            params.total = 9;
            params.unit_name = b"u".to_vec();
        }
        "manager" => params.manager = Some(someone),
        _ => {}
    }
    let params = (!go.params.is_empty()).then_some(params);
    build_asset_resource_data(holding.as_ref(), params.as_ref(), 7)
}

#[test]
fn resourcesdata_byte_identity_via_ledger_encoders() {
    let fixture = GzDecoder::new(&include_bytes!("fixtures/resource_rows_go.jsonl.gz")[..]);
    let (mut n, mut wrong) = (0, 0);
    for line in BufReader::new(fixture).lines() {
        let go: GoRow = serde_json::from_str(&line.unwrap()).unwrap();
        let rust = hex::encode(algo_codec::canonical_encode_resources_data(&row(&go)));
        n += 1;
        if rust != go.row {
            wrong += 1;
            println!(
                "app {} from {} to {}/{}: rust {rust} go {}",
                go.app, go.from, go.holds, go.params, go.row
            );
        }
    }
    assert_eq!(wrong, 0, "of {n}");
    assert_eq!(n, 16 * 15 + 24 * 23);
}
