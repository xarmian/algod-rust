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

//! Which protocol version comes next, compared with go's `NextVersionInfo`
//! (issue #2905). Fixture: `tools/next-version-oracle/run.sh`.

use std::io::Read;

use algo_types::{BlockHeader, Round};
use serde_json::Value;

#[test]
fn next_version_info_is_the_same_as_in_go() {
    let mut text = String::new();
    flate2::read::GzDecoder::new(&include_bytes!("fixtures/next_version_go.jsonl.gz")[..])
        .read_to_string(&mut text)
        .unwrap();
    let mut rows = 0;
    for line in text.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let header = BlockHeader {
            round: Round(row["round"].as_u64().unwrap()),
            current_protocol: row["proto"].as_str().unwrap().to_string(),
            next_protocol: row["next_proto"].as_str().unwrap().to_string(),
            next_protocol_vote_before: Round(row["vote_before"].as_u64().unwrap()),
            next_protocol_switch_on: Round(row["switch_on"].as_u64().unwrap()),
            ..BlockHeader::default()
        };
        assert_eq!(
            header.next_version_info(),
            (
                row["next_version"].as_str().unwrap(),
                Round(row["next_round"].as_u64().unwrap()),
                row["next_supported"].as_bool().unwrap()
            ),
            "{line}"
        );
        rows += 1;
    }
    assert_eq!(rows, 1008);
}
