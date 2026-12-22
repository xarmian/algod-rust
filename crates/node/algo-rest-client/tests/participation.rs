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

//! Tests of `GET /v2/participation` against a `wiremock` mock server.

use algo_rest_client::{AlgodClient, ClientConfig};
use base64::Engine;
use std::time::Duration;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client_for(server: &MockServer) -> AlgodClient {
    let cfg = ClientConfig {
        timeout: Duration::from_secs(5),
        long_poll_timeout: Duration::from_secs(5),
        max_retries: 0,
        initial_backoff: Duration::from_millis(1),
    };
    AlgodClient::with_config(server.uri(), "test-token", cfg)
}

fn sample_partkey_json() -> serde_json::Value {
    serde_json::json!({
        "id": "PARTID1",
        "address": "ADDR1",
        "effective-first-valid": 1000,
        "effective-last-valid": 2000,
        "last-vote": 1500,
        "key": {
            "selection-participation-key": base64::engine::general_purpose::STANDARD.encode([1u8; 32]),
            "vote-participation-key": base64::engine::general_purpose::STANDARD.encode([2u8; 32]),
            "vote-first-valid": 1000,
            "vote-last-valid": 2000,
            "vote-key-dilution": 100,
        }
    })
}

#[tokio::test]
async fn list_participation_keys_returns_all() {
    use base64::Engine;
    let _ = base64::engine::general_purpose::STANDARD.encode([0u8; 1]);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/participation"))
        .and(header("X-Algo-API-Token", "test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            sample_partkey_json(),
            {
                "id": "PARTID2",
                "address": "ADDR2",
                "key": {
                    "selection-participation-key": base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
                    "vote-participation-key": base64::engine::general_purpose::STANDARD.encode([4u8; 32]),
                    "vote-first-valid": 100,
                    "vote-last-valid": 200,
                    "vote-key-dilution": 50,
                },
            }
        ])))
        .mount(&server)
        .await;

    let client = client_for(&server);
    let keys = client.list_participation_keys().await.expect("list");
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].id, "PARTID1");
    assert_eq!(keys[0].address, "ADDR1");
    assert_eq!(keys[0].effective_first_valid, Some(1000));
    assert_eq!(keys[0].last_vote, Some(1500));
    assert_eq!(keys[1].id, "PARTID2");
    assert_eq!(keys[1].key.vote_first_valid, 100);
    assert_eq!(keys[1].effective_first_valid, None);
}

#[tokio::test]
async fn list_participation_keys_handles_null_response_as_empty() {
    // Go's GetParticipationKeys appends to a nil slice, which
    // serializes as JSON `null` when no keys are installed. Codex
    // round-1: the prior Vec<ParticipationKey> deserializer failed
    // on that wire shape.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/participation"))
        .respond_with(ResponseTemplate::new(200).set_body_string("null"))
        .mount(&server)
        .await;
    let client = client_for(&server);
    let keys = client.list_participation_keys().await.expect("list");
    assert!(keys.is_empty(), "JSON null must deserialize as empty vec");
}
