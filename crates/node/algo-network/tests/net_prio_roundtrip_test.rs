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

//! Msgpack self-roundtrip coverage for [`algo_network::net_prio`]'s
//! `NetPrioResponse`/`NetPrioResponseSigned` (Phase 17, issue #961) — the
//! algod-rust analogue of go-algorand's
//! `TestMarshalUnmarshalnetPrioResponse`/`netPrioResponseSigned` and their
//! randomized-encoding variants (`node/msgp_gen_test.go`).
//!
//! A value must decode to itself; the bytes are compared with go's in
//! `bin/algod-rust/src/commands/net_prio_scheme.rs`.

use algo_consensus_crypto::OneTimeSignature;
use algo_network::net_prio::{NetPrioResponse, NetPrioResponseSigned};
use algo_types::{Address, Round};

fn zero_ots() -> OneTimeSignature {
    NetPrioResponseSigned::default().sig
}

fn sample_ots(seed: u8) -> OneTimeSignature {
    OneTimeSignature {
        sig: [seed; 64],
        pk: [seed.wrapping_add(1); 32],
        pk_sig_old: [0u8; 64],
        pk2: [seed.wrapping_add(2); 32],
        pk1_sig: [seed.wrapping_add(3); 64],
        pk2_sig: [seed.wrapping_add(4); 64],
    }
}

// ---------------------------------------------------------------------------
// NetPrioResponse (~ go's netPrioResponse)
// ---------------------------------------------------------------------------

#[test]
fn net_prio_response_zero_value_roundtrips() {
    let v = NetPrioResponse::default();
    assert_eq!(NetPrioResponse::decode(&v.encode()).unwrap(), v);
}

#[test]
fn net_prio_response_populated_roundtrips() {
    let v = NetPrioResponse {
        nonce: "cGFzc3BocmFzZQ==".to_string(),
    };
    assert_eq!(NetPrioResponse::decode(&v.encode()).unwrap(), v);
}

// ---------------------------------------------------------------------------
// NetPrioResponseSigned (~ go's netPrioResponseSigned)
// ---------------------------------------------------------------------------

#[test]
fn net_prio_response_signed_zero_value_roundtrips() {
    let v = NetPrioResponseSigned::default();
    assert_eq!(NetPrioResponseSigned::decode(&v.encode()).unwrap(), v);
}

#[test]
fn net_prio_response_signed_populated_roundtrips() {
    let v = NetPrioResponseSigned {
        response: NetPrioResponse {
            nonce: "Y2hhbGxlbmdlLW5vbmNl".to_string(),
        },
        round: Round(123_456),
        sender: Address([7u8; 32]),
        sig: sample_ots(0x42),
    };
    assert_eq!(NetPrioResponseSigned::decode(&v.encode()).unwrap(), v);
}

#[test]
fn net_prio_response_signed_partial_fields_roundtrip() {
    // Only the round populated, everything else at its zero value —
    // exercises independent omitempty behavior per field.
    let v = NetPrioResponseSigned {
        response: NetPrioResponse::default(),
        round: Round(9),
        sender: Address([0; 32]),
        sig: zero_ots(),
    };
    assert_eq!(NetPrioResponseSigned::decode(&v.encode()).unwrap(), v);
}

// ---------------------------------------------------------------------------
// Randomized field-combination sweep (~ go's TestRandomizedEncoding*)
// ---------------------------------------------------------------------------

#[test]
fn net_prio_response_signed_randomized_field_combinations_roundtrip() {
    // Deterministic pseudo-randomization (LCG) over field presence/values,
    // matching the spirit of go-algorand's protocol.RunEncodingTest fuzz.
    let mut state: u64 = 0xABCD_EF01_2345_6789;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };

    for _ in 0..64 {
        let r = next();
        let v = NetPrioResponseSigned {
            response: if r & 1 == 0 {
                NetPrioResponse::default()
            } else {
                NetPrioResponse {
                    nonce: format!("nonce-{r}"),
                }
            },
            round: Round(r % 1_000_000),
            sender: if r & 2 == 0 {
                Address([0; 32])
            } else {
                Address([(r % 256) as u8; 32])
            },
            sig: if r & 4 == 0 {
                zero_ots()
            } else {
                sample_ots((r % 256) as u8)
            },
        };
        assert_eq!(NetPrioResponseSigned::decode(&v.encode()).unwrap(), v);
    }
}
