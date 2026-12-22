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

//! Replays `fixtures/dnsaddr_go.jsonl.gz`, written by `MultiaddrsFromResolver`
//! of go-algorand v5.1.2-stable (`tools/address-oracle`), against
//! `algo_p2p::resolve_multiaddrs`: the lookups in their order, the addresses
//! and the error, and the peer each address names.

use std::collections::HashMap;
use std::future::Future;
use std::io::{BufRead, BufReader};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use algo_p2p::{resolve_multiaddrs, split_peer_id, DnsaddrResolver, TxtResolver};
use libp2p::Multiaddr;

#[derive(serde::Deserialize)]
struct Row {
    resolvers: Vec<HashMap<String, Vec<String>>>,
    domain: String,
    lookups: Vec<String>,
    addrs: Vec<String>,
    peers: Vec<String>,
    err: String,
}

struct Fixed {
    n: usize,
    records: HashMap<String, Vec<String>>,
    lookups: Arc<Mutex<Vec<String>>>,
}

impl TxtResolver for Fixed {
    fn lookup<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        let n = self.n;
        self.lookups.lock().unwrap().push(format!("{n} {name}"));
        let found = self.records.get(name).cloned();
        Box::pin(async move { found.ok_or_else(|| format!("resolver {n} has no {name}")) })
    }
}

struct Controller(Vec<Fixed>);

impl DnsaddrResolver for Controller {
    fn resolvers(&self) -> Vec<&dyn TxtResolver> {
        self.0.iter().map(|r| r as &dyn TxtResolver).collect()
    }
}

#[tokio::test]
async fn dnsaddr_records_are_followed_as_in_go() {
    let gz = include_bytes!("fixtures/dnsaddr_go.jsonl.gz");
    let lines = BufReader::new(flate2::read::GzDecoder::new(&gz[..])).lines();
    let (mut rows, mut found) = (0, 0);
    for line in lines {
        let row: Row = serde_json::from_str(&line.unwrap()).unwrap();
        let lookups = Arc::new(Mutex::new(Vec::new()));
        let fixed = row.resolvers.into_iter().enumerate();
        let controller = Controller(
            fixed
                .map(|(n, records)| Fixed {
                    n,
                    records,
                    lookups: Arc::clone(&lookups),
                })
                .collect(),
        );
        let (addrs, ended) = resolve_multiaddrs(&row.domain, &controller).await;
        let mut want = Vec::new();
        for (addr, peer) in row.addrs.iter().zip(&row.peers) {
            // go keeps an address it cannot dial either
            let Ok(addr) = Multiaddr::try_from(hex::decode(addr).unwrap()) else {
                continue;
            };
            let named = match split_peer_id(&addr) {
                (dial, Some(peer)) => format!("{peer} {dial}"),
                (_, None) => String::new(),
            };
            assert_eq!(named, *peer, "{addr}");
            want.push(addr);
        }
        assert_eq!(*lookups.lock().unwrap(), row.lookups, "row {rows}");
        assert_eq!(addrs, want, "row {rows}");
        assert_eq!(ended.err().unwrap_or_default(), row.err, "row {rows}");
        rows += 1;
        found += addrs.len();
    }
    assert!(rows > 1500 && found > 1000, "{rows} {found}");
}
