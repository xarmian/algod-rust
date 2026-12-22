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

//! go's generated `UnmarshalMsg` against the decoders of this crate, on the
//! bodies of `tools/crypto-msgp-oracle` (issue #2875): verdict, bytes read and
//! re-encoded value. The error texts of the two sides are their own.

use std::io::BufRead;

use algo_consensus_crypto::merklearray::{HashFactory, Proof, Tree};
use algo_consensus_crypto::merklesig::{FalconSigner, Secrets, Signature, SignerContext, Verifier};
use algo_consensus_crypto::OneTimeSignatureSecrets;

#[derive(serde::Deserialize)]
struct Row {
    t: String,
    #[serde(rename = "in")]
    body: String,
    #[serde(default)]
    used: usize,
    #[serde(default)]
    out: String,
    err: Option<String>,
}

/// The re-encoded value and the bytes read, where the decoder tells them.
fn decode(ty: &str, body: &[u8]) -> Result<(Vec<u8>, Option<usize>), String> {
    fn of<T>(
        body: &[u8],
        r: Result<(T, &[u8]), String>,
        encode: impl Fn(&T) -> Vec<u8>,
    ) -> Result<(Vec<u8>, Option<usize>), String> {
        r.map(|(v, rest)| (encode(&v), Some(body.len() - rest.len())))
    }
    fn wire<T>(
        body: &[u8],
        decode: impl Fn(&mut &[u8]) -> algo_error::Result<T>,
        encode: impl Fn(&T) -> Result<Vec<u8>, String>,
    ) -> Result<(Vec<u8>, Option<usize>), String> {
        let mut rd = body;
        let v = decode(&mut rd).map_err(|e| format!("{e:?}"))?;
        Ok((encode(&v)?, Some(body.len() - rd.len())))
    }
    match ty {
        "HashFactory" => wire(body, algo_types::HashFactory::decode_from_reader, |w| {
            Ok(HashFactory::from_wire(Some(w))?.encode_msgpack())
        }),
        "Proof" | "SingleLeafProof" => {
            wire(body, algo_types::MerkleProof::decode_from_reader, |w| {
                Ok(Proof::from_wire(Some(w))?.encode_msgpack())
            })
        }
        "Tree" => of(body, Tree::from_msgpack(body), Tree::encode_msgpack),
        "FalconSigner" => of(
            body,
            FalconSigner::from_msgpack(body),
            FalconSigner::to_msgpack,
        ),
        // decoded only inside a `Signature`, which refuses a zero one
        "FalconVerifier" => wire(body, algo_types::FalconVerifier::decode_from_reader, |w| {
            let sig = algo_types::MerkleSignature {
                verifying_key: Some(w.clone()),
                ..Default::default()
            };
            Ok(Signature::from_wire(Some(&sig))?.verifying_key.to_msgpack())
        }),
        "Verifier" => of(body, Verifier::from_msgpack(body), Verifier::to_msgpack),
        "Signature" => of(body, Signature::from_msgpack(body), Signature::to_msgpack),
        "SignerContext" => of(
            body,
            SignerContext::from_msgpack(body),
            SignerContext::to_msgpack,
        ),
        "Secrets" => of(body, Secrets::from_msgpack(body), Secrets::to_msgpack),
        "OneTimeSignatureSecrets" => {
            OneTimeSignatureSecrets::from_msgpack(body).map(|v| (v.to_msgpack(), None))
        }
        other => panic!("no decoder for {other}"),
    }
}

/// The digests and tree layers of this crate are plain vectors: an empty one
/// that go read as a nil slice or as `bin` 0 / `fixarray` 0 is written back in
/// one form for both. Only locally stored keys pass through these types;
/// transactions keep the two apart (`algo_types`).
fn one_empty_form(encoded: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for b in hex::decode(encoded).unwrap() {
        match b {
            0 if out.last() == Some(&0xc4) => *out.last_mut().unwrap() = 0xc0,
            0x90 => out.push(0xc0),
            _ => out.push(b),
        }
    }
    out
}

#[test]
fn decoders_match_go() {
    check(8_000, |line| {
        !line.contains(r#""t":"OneTimeSignatureSecrets""#)
    });
}

/// (these derive a public key for every subkey they read)
#[test]
fn one_time_secrets_decoder_matches_go() {
    check(2_500, |line| {
        line.contains(r#""t":"OneTimeSignatureSecrets""#)
    });
}

fn check(at_least: usize, wanted: fn(&str) -> bool) {
    let gz = include_bytes!("fixtures/crypto_msgp_decode.jsonl.gz");
    let lines = std::io::BufReader::new(flate2::read::GzDecoder::new(&gz[..])).lines();
    let (mut rows, mut diffs) = (0, Vec::new());
    for line in lines.map(Result::unwrap).filter(|l| wanted(l)) {
        let row: Row = serde_json::from_str(&line).unwrap();
        rows += 1;
        let body = hex::decode(&row.body).unwrap();
        let got = decode(&row.t, &body).map(|(v, used)| (hex::encode(v), used.unwrap_or(row.used)));
        let same = match (&got, &row.err) {
            (Err(_), Some(_)) => true,
            (Ok((v, used)), None) => {
                *used == row.used
                    && (*v == row.out || one_empty_form(v) == one_empty_form(&row.out))
            }
            _ => false,
        };
        if !same {
            diffs.push(format!(
                "{} {:.200}\n  go   {:?} {} {:.200}\n  rust {:.200}",
                row.t,
                row.body,
                row.err,
                row.used,
                row.out,
                format!("{got:?}")
            ));
        }
    }
    assert!(rows > at_least, "{rows} rows");
    assert!(
        diffs.is_empty(),
        "{} of {rows} differ:\n{}",
        diffs.len(),
        diffs[..diffs.len().min(30)].join("\n")
    );
}
