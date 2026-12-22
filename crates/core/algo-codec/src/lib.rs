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

mod canonical;
mod digest;
pub mod go_codec_json;
pub mod go_codec_msgpack;
pub mod hash;
mod json_escape;
mod logicsig_go;
mod sp_prover;
pub use json_escape::escape_json_like_go;
pub use logicsig_go::{
    decode_logic_sig_args, decode_logicsig_go, decode_multisig_go, decode_signed_txn_go,
    decode_simulate_request_go, encode_logic_sig_args, read_signed_txn_go, GoLogicSig,
    LogicSigArgsError,
};
pub use sp_prover::{
    canonical_encode_merkle_array_tree, canonical_encode_prover_persisted_fields,
    canonical_encode_sp_prover,
};

#[cfg(any(test, feature = "test-hooks"))]
pub use canonical::payset_txid_hash_runs;

pub use canonical::{
    block_txids_with_rule, build_txtail_from_block, build_txtail_from_block_with_rule,
    build_txtail_from_block_with_txids, canonical_encode_account_application_model,
    canonical_encode_account_asset_model, canonical_encode_account_data,
    canonical_encode_app_local_state, canonical_encode_app_params, canonical_encode_asset_holding,
    canonical_encode_base_account_data, canonical_encode_base_online_account_data,
    canonical_encode_block, canonical_encode_block_header,
    canonical_encode_block_header_from_block, canonical_encode_block_header_response,
    canonical_encode_ledgercore_account_data, canonical_encode_logicsig, canonical_encode_multisig,
    canonical_encode_multisig_subsig, canonical_encode_online_round_params_data,
    canonical_encode_resources_data, canonical_encode_signed_transaction,
    canonical_encode_signed_txn_in_block, canonical_encode_signed_txn_in_block_into,
    canonical_encode_signed_txn_with_ad, canonical_encode_state_proof_body,
    canonical_encode_state_proof_message, canonical_encode_state_proof_verification_context,
    canonical_encode_state_schema, canonical_encode_teal_key_value, canonical_encode_transaction,
    canonical_encode_transaction_with_genesis_into, canonical_encode_tx_group,
    canonical_encode_txtail_round, canonical_encode_txtail_round_lease,
    canonical_encode_unauthenticated_proposal, decode_state_proof_verification_context,
    payset_txids_with_rule, resource_flags, signed_txn_in_block_encoded_len,
    write_str_marker_and_bytes, write_value_str_preserving, BaseOnlineAccountData,
    OnlineRoundParamsData, ResourcesData, StateProofVerificationContext,
};
pub use digest::{
    compute_block_digest, compute_block_header_digest, compute_block_header_digest_512,
    compute_group_id, compute_group_id_from_hashes, compute_txn_id, compute_txn_id_with_genesis,
    compute_txn_id_without_group,
};

use algo_error::{AlgoError, Result};
use algo_types::{
    check_block_msgpack_depth, check_msgpack_depth, Block, BlockResponse, SignedTransaction,
};

/// Decode a stream of one or more concatenated msgpack `SignedTransaction`s,
/// as produced by `goal`'s txn-file writers (`protocol.Encode(&stx)` appended
/// back to back).
///
/// Mirrors go-algorand's `protocol.NewMsgpDecoderBytes(data)` loop used by
/// `clerk inspect` / `group` / `rawsend` / `split` (`cmd/goal/clerk.go`):
/// decode values until the input is fully consumed. An empty input yields an
/// empty vector. A trailing partial value (or any decode failure) is an error,
/// whose text is go's.
pub fn decode_signed_txn_stream(mut bytes: &[u8]) -> Result<Vec<SignedTransaction>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = decode_signed_txn_go(bytes).map_err(|e| AlgoError::Codec {
            context: e.to_string(),
            source: Box::new(e),
        })?;
        let (elem, rest) = bytes.split_at(len);
        out.push(SignedTransaction::decode_from_bytes(elem)?);
        bytes = rest;
    }
    Ok(out)
}

/// Decode a block response from msgpack bytes (as returned by the REST API).
///
/// This is the catchup / block-fetch decode, go's `protocol.Decode` into
/// `rpcs.EncodedBlockCert`: it uses the hand-written reader, so a key go's
/// structs lack, anywhere in the block or its certificate, drops the response
/// as go's `msgp.ErrNoField` does (the derived-serde decoder this used to be
/// skipped them, issue #2394). [`decode_block_response_serde`] is the old path.
pub fn decode_block_response(bytes: &[u8]) -> Result<BlockResponse> {
    check_block_msgpack_depth(bytes)?;
    BlockResponse::decode_from_bytes(bytes)
}

/// The derived-serde block-response decoder `decode_block_response` used before
/// issue #2394, which ignores unknown keys. Kept as a differential reference;
/// do not use it for new code.
pub fn decode_block_response_serde(bytes: &[u8]) -> Result<BlockResponse> {
    check_msgpack_depth(bytes)?;
    rmp_serde::from_slice(bytes).map_err(|e| AlgoError::Codec {
        source: Box::new(e),
        context: "failed to decode block response from msgpack".into(),
    })
}

/// Decode a raw block from msgpack bytes.
///
/// Uses the hand-written reader ([`Block::decode_from_bytes`]) behind the same
/// depth pre-scan the serde path had, so a hostile nesting is refused with the
/// same bound (issue #2319). The reader is about 1.5x faster than the derived
/// serde decoder and, on every non-canonical input the two treat differently,
/// the one that matches go-algorand's msgp decoder: it keeps a non-UTF-8 `str`
/// as a `str` (serde turned it into a `bin`, which changes the header's
/// canonical re-encode and so the block hash), refuses an integer where a map
/// key belongs (serde used it as a field index), and decodes a nil struct as go
/// does. `tests/decode_block_differential_test.rs` pins every class of
/// difference; its module docs list them. [`decode_block_serde`] is the old path.
pub fn decode_block(bytes: &[u8]) -> Result<Block> {
    check_block_msgpack_depth(bytes)?;
    Block::decode_from_bytes(bytes)
}

/// The derived-serde block decoder `decode_block` used before issue #2319, kept
/// as the reference of the differential tests and benchmarks. Do not use it
/// for new code: see [`decode_block`].
pub fn decode_block_serde(bytes: &[u8]) -> Result<Block> {
    check_msgpack_depth(bytes)?;
    rmp_serde::from_slice(bytes).map_err(|e| AlgoError::Codec {
        source: Box::new(e),
        context: "failed to decode block from msgpack".into(),
    })
}

/// Decode a Block using the fast rmp-direct path (no serde overhead).
///
/// This calls `Block::decode_from_bytes` which uses raw `rmp` decoding
/// instead of going through serde, avoiding the serde derive machinery.
pub fn decode_block_fast(bytes: &[u8]) -> Result<Block> {
    Block::decode_from_bytes(bytes)
}

/// Decode a BlockResponse using the fast rmp-direct path (no serde overhead).
///
/// This calls `BlockResponse::decode_from_bytes` which uses raw `rmp` decoding
/// instead of going through serde, avoiding the serde derive machinery.
pub fn decode_block_response_fast(bytes: &[u8]) -> Result<BlockResponse> {
    BlockResponse::decode_from_bytes(bytes)
}

/// `rmp_serde::to_vec_named` that keeps go's exact msgpack `str` bytes for
/// non-UTF-8 `AssetParams` `un`/`an`/`au` (issue #2042).
///
/// `serde_raw_str::serialize` cannot write such a `str` through the generic
/// serde `Serializer` without `unsafe`, so it emits a placeholder ext and
/// raises a thread-local flag; this rewrites the ext back into a `str`. Use
/// at every serde-msgpack edge whose bytes leave the process or are fed to a
/// hand decoder. Valid-UTF-8 values take the unchanged `to_vec_named` bytes.
pub fn to_vec_named_str_preserving<T: serde::Serialize + ?Sized>(
    value: &T,
) -> std::result::Result<Vec<u8>, rmp_serde::encode::Error> {
    use algo_types::serde_bytes_array::serde_raw_str as raw;
    // Save/restore the flag so an enclosing serialization (or a stale value
    // from a direct serde call) is neither consumed nor relied upon.
    let prev = raw::replace_ext_emitted(false);
    let res = rmp_serde::to_vec_named(value);
    let emitted = raw::replace_ext_emitted(prev);
    let bytes = res?;
    if !emitted {
        return Ok(bytes);
    }
    raw::rewrite_ext_to_str(&bytes).map_err(rmp_serde::encode::Error::Syntax)
}

/// Encode a block to msgpack bytes.
///
/// Note: Phase 0 uses `rmp-serde` named encoding. This does NOT produce
/// Algorand canonical encoding (sorted keys, omitted zero-values).
/// See `canonical.rs` for the roadmap to canonical encoding.
pub fn encode_block(block: &Block) -> Result<Vec<u8>> {
    to_vec_named_str_preserving(block).map_err(|e| AlgoError::Codec {
        source: Box::new(e),
        context: "failed to encode block to msgpack".into(),
    })
}

/// Decode msgpack bytes into a generic Value for debugging and comparison.
pub fn decode_raw(bytes: &[u8]) -> Result<rmpv::Value> {
    check_msgpack_depth(bytes)?;
    rmpv::decode::read_value(&mut &bytes[..]).map_err(|e| AlgoError::Codec {
        source: Box::new(e),
        context: "failed to decode msgpack value".into(),
    })
}

/// Extract the raw msgpack bytes for each SignedTxnInBlock entry from a block
/// response's raw bytes.
///
/// This navigates the msgpack structure to find the `block` map → `txns` array,
/// then captures each array element's raw byte span. The returned blobs are the
/// exact bytes go-algorand produced, preserving any fields our typed Rust structs
/// don't model.
///
/// Returns an empty Vec if the block has no `txns` field.
pub fn extract_raw_payset_blobs(response_bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    check_block_msgpack_depth(response_bytes)?;
    let block = map_value(response_bytes, "block")?.ok_or_else(|| AlgoError::Codec {
        source: "block key not found in response".into(),
        context: "extract_raw_payset_blobs".into(),
    })?;
    payset_blobs(block)
}

/// Extract the raw msgpack bytes for each SignedTxnInBlock entry from raw
/// block bytes (not wrapped in a REST/gossip envelope).
///
/// Unlike [`extract_raw_payset_blobs`] which navigates a `{"block": ..., "cert": ...}`
/// envelope first, this function takes the block map bytes directly and scans
/// for the `txns` array.
///
/// Returns an empty Vec if the block has no `txns` field.
pub fn extract_raw_payset_blobs_from_block(block_bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    check_block_msgpack_depth(block_bytes)?;
    payset_blobs(block_bytes)
}

/// The raw bytes of each element of a block map's `txns` array.
fn payset_blobs(block: &[u8]) -> Result<Vec<Vec<u8>>> {
    let Some(mut txns) = map_value(block, "txns")? else {
        return Ok(Vec::new());
    };
    let n = rmp::decode::read_array_len(&mut txns).map_err(walk_error)?;
    (0..n)
        .map(|_| Ok(next_value(&mut txns)?.to_vec()))
        .collect()
}

/// The raw bytes of the value `key` has in the msgpack map `map` starts with.
fn map_value<'a>(mut map: &'a [u8], key: &str) -> Result<Option<&'a [u8]>> {
    let n = rmp::decode::read_map_len(&mut map).map_err(walk_error)?;
    for _ in 0..n {
        let k = next_value(&mut map)?;
        let v = next_value(&mut map)?;
        if rmp::decode::read_str_from_slice(k).is_ok_and(|(k, _)| k == key) {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

/// Splits the first msgpack value off `rd`.
fn next_value<'a>(rd: &mut &'a [u8]) -> Result<&'a [u8]> {
    let start = *rd;
    rmpv::decode::read_value_ref(rd).map_err(walk_error)?;
    Ok(&start[..start.len() - rd.len()])
}

fn walk_error(e: impl std::error::Error + Send + Sync + 'static) -> AlgoError {
    AlgoError::Codec {
        source: Box::new(e),
        context: "failed to walk the block msgpack".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal block msgpack map with the given round and optional txns array.
    fn make_block_msgpack_with_txns(round: u64, txns: Option<&[rmpv::Value]>) -> Vec<u8> {
        let mut buf = Vec::new();

        // Determine map size: "rnd" + optionally "txns"
        let map_len: u32 = if txns.is_some() { 2 } else { 1 };
        rmp::encode::write_map_len(&mut buf, map_len).unwrap();

        // "rnd" key
        rmp::encode::write_str(&mut buf, "rnd").unwrap();
        rmpv::encode::write_value(&mut buf, &rmpv::Value::from(round)).unwrap();

        // "txns" key (optional)
        if let Some(txn_values) = txns {
            rmp::encode::write_str(&mut buf, "txns").unwrap();
            rmp::encode::write_array_len(&mut buf, txn_values.len() as u32).unwrap();
            for v in txn_values {
                rmpv::encode::write_value(&mut buf, v).unwrap();
            }
        }

        buf
    }

    #[test]
    fn extract_from_block_empty_payset() {
        // Block with no "txns" key at all.
        let block_bytes = make_block_msgpack_with_txns(1, None);
        let blobs = extract_raw_payset_blobs_from_block(&block_bytes).unwrap();
        assert!(blobs.is_empty());
    }

    #[test]
    fn extract_from_block_empty_txns_array() {
        // Block with an empty "txns" array.
        let block_bytes = make_block_msgpack_with_txns(1, Some(&[]));
        let blobs = extract_raw_payset_blobs_from_block(&block_bytes).unwrap();
        assert!(blobs.is_empty());
    }

    #[test]
    fn extract_from_block_single_txn() {
        // Create a single transaction-like map value.
        let txn = rmpv::Value::Map(vec![(
            rmpv::Value::String("type".into()),
            rmpv::Value::String("pay".into()),
        )]);
        let block_bytes = make_block_msgpack_with_txns(5, Some(std::slice::from_ref(&txn)));
        let blobs = extract_raw_payset_blobs_from_block(&block_bytes).unwrap();
        assert_eq!(blobs.len(), 1);

        // The extracted blob should decode back to the same value.
        let decoded = rmpv::decode::read_value(&mut &blobs[0][..]).unwrap();
        assert_eq!(decoded, txn);
    }

    #[test]
    fn extract_from_block_multiple_txns() {
        let txn1 = rmpv::Value::Map(vec![(
            rmpv::Value::String("type".into()),
            rmpv::Value::String("pay".into()),
        )]);
        let txn2 = rmpv::Value::Map(vec![(
            rmpv::Value::String("type".into()),
            rmpv::Value::String("axfer".into()),
        )]);
        let block_bytes = make_block_msgpack_with_txns(10, Some(&[txn1.clone(), txn2.clone()]));
        let blobs = extract_raw_payset_blobs_from_block(&block_bytes).unwrap();
        assert_eq!(blobs.len(), 2);

        let decoded1 = rmpv::decode::read_value(&mut &blobs[0][..]).unwrap();
        let decoded2 = rmpv::decode::read_value(&mut &blobs[1][..]).unwrap();
        assert_eq!(decoded1, txn1);
        assert_eq!(decoded2, txn2);
    }

    #[test]
    fn extract_from_block_matches_envelope_extraction() {
        // Build a block with txns, then wrap it in a REST envelope.
        // Both extraction methods should produce identical blobs.
        let txn = rmpv::Value::Map(vec![
            (
                rmpv::Value::String("type".into()),
                rmpv::Value::String("pay".into()),
            ),
            (
                rmpv::Value::String("amt".into()),
                rmpv::Value::from(1000u64),
            ),
        ]);
        let block_bytes = make_block_msgpack_with_txns(42, Some(&[txn]));

        // Build envelope: {"block": <block_bytes_as_value>, "cert": {}}
        let block_value = rmpv::decode::read_value(&mut &block_bytes[..]).unwrap();
        let mut envelope = Vec::new();
        rmp::encode::write_map_len(&mut envelope, 2).unwrap();
        rmp::encode::write_str(&mut envelope, "block").unwrap();
        rmpv::encode::write_value(&mut envelope, &block_value).unwrap();
        rmp::encode::write_str(&mut envelope, "cert").unwrap();
        rmpv::encode::write_value(&mut envelope, &rmpv::Value::Map(vec![])).unwrap();

        let blobs_from_block = extract_raw_payset_blobs_from_block(&block_bytes).unwrap();
        let blobs_from_envelope = extract_raw_payset_blobs(&envelope).unwrap();

        assert_eq!(blobs_from_block.len(), blobs_from_envelope.len());
        for (a, b) in blobs_from_block.iter().zip(blobs_from_envelope.iter()) {
            assert_eq!(a, b, "blobs should be byte-identical");
        }
    }

    #[test]
    fn extraction_errors() {
        for (response, text) in [
            (&b"\x81\xa5block"[..], "truncated"),
            (b"\x01", "not a map"),
            (b"\x81\xa4cert\x80", "no block"),
            (b"\x82\x05\x00\xa5block\x90", "a block that is no map"),
            (b"\x81\xa5block\x81\xa4txns\x01", "txns that are no array"),
        ] {
            assert!(extract_raw_payset_blobs(response).is_err(), "{text}");
        }
    }

    /// go's `NewMsgpDecoderBytes(..).Decode(&stxn)` fails with the text of the
    /// generated decoder (rows `basic_001`, `basic_003` of
    /// `raw_submit_texts.jsonl`).
    #[test]
    fn signed_txn_stream_errors_read_like_go() {
        for (bytes, text) in [
            (&b"\xc0"[..], "missing required field: txn"),
            (
                b"\x90",
                "msgp: attempted to decode type \"array\" with method for \"map\"",
            ),
        ] {
            let err = decode_signed_txn_stream(bytes).unwrap_err();
            assert!(err.to_string().ends_with(text), "{err}");
        }
    }

    #[test]
    fn extract_from_block_invalid_bytes() {
        let result = extract_raw_payset_blobs_from_block(b"not-valid-msgpack");
        assert!(result.is_err());
    }

    // ── go-algorand v4.7.2-stable msgpack decode nesting depth cap ─────
    //
    // `algo_types::check_msgpack_depth` is unit-tested directly in
    // algo-types; these tests confirm it's actually wired into every
    // decode entry point here, using the same 255-level bound.

    /// 255 nested fixarray(1) wrappers around a scalar: nests to exactly
    /// the allowed depth (256, counting the leaf) so this must decode as
    /// "structurally too deep" once wrapped in a real payload — used as a
    /// generic "too deep" input across every entry point below.
    fn too_deep_payload() -> Vec<u8> {
        let mut buf = vec![0x91u8; 300];
        buf.push(0x00);
        buf
    }

    #[test]
    fn decode_signed_txn_stream_rejects_too_deep_payload() {
        assert!(decode_signed_txn_stream(&too_deep_payload()).is_err());
    }

    fn one_stxn_bytes() -> Vec<u8> {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = algo_types::TxnType::Pay;
        stx.txn.sender = algo_types::Address([0x22u8; 32]);
        canonical_encode_signed_transaction(&stx)
    }

    /// Pins the stream decoder's error behavior (issue #2043): the
    /// single-pass rewrite must reject exactly what the two-pass one did.
    #[test]
    fn decode_signed_txn_stream_error_cases_are_pinned() {
        let one = one_stxn_bytes();

        // Truncated trailing value.
        let mut truncated = one.clone();
        truncated.extend_from_slice(&one[..one.len() - 1]);
        assert!(decode_signed_txn_stream(&truncated).is_err());

        // Trailing garbage (0xc1 is a reserved, never-valid msgpack byte).
        let mut garbage = one.clone();
        garbage.push(0xc1);
        assert!(decode_signed_txn_stream(&garbage).is_err());

        // Too-deep value after a valid one.
        let mut deep = one.clone();
        deep.extend_from_slice(&too_deep_payload());
        assert!(decode_signed_txn_stream(&deep).is_err());

        // A well-formed msgpack value that is not a SignedTransaction.
        let mut wrong_shape = one.clone();
        wrong_shape.push(0x00);
        assert!(decode_signed_txn_stream(&wrong_shape).is_err());

        // Sanity: two valid values still decode, empty input is empty.
        let mut two = one.clone();
        two.extend_from_slice(&one);
        assert_eq!(decode_signed_txn_stream(&two).unwrap().len(), 2);
        assert!(decode_signed_txn_stream(&[]).unwrap().is_empty());
    }

    /// go: `TestMsgpDecode` (`protocol/codec_test.go`) round-trips a stream
    /// of concatenated msgpack-encoded values through go's
    /// `NewMsgpDecoderBytes`, checking (a) every value in the stream decodes
    /// in order and (b) decoding stops cleanly (EOF) once the stream is
    /// exhausted rather than erroring or looping. This exercises
    /// `decode_signed_txn_stream`'s happy path directly — the only existing
    /// test for it (`decode_signed_txn_stream_rejects_too_deep_payload`
    /// above) covers just the depth-limit rejection branch.
    #[test]
    fn decode_signed_txn_stream_decodes_every_concatenated_value_then_stops_cleanly() {
        let sender = algo_types::Address([0x11u8; 32]);
        let mut stx_a = SignedTransaction::default();
        stx_a.txn.txn_type = algo_types::TxnType::Pay;
        stx_a.txn.sender = sender;
        stx_a.txn.note = serde_bytes::ByteBuf::from(b"first".to_vec());
        let mut stx_b = SignedTransaction::default();
        stx_b.txn.txn_type = algo_types::TxnType::Pay;
        stx_b.txn.sender = sender;
        stx_b.txn.note = serde_bytes::ByteBuf::from(b"second".to_vec());
        let mut stx_c = SignedTransaction::default();
        stx_c.txn.txn_type = algo_types::TxnType::Pay;
        stx_c.txn.sender = sender;
        stx_c.txn.note = serde_bytes::ByteBuf::from(b"third".to_vec());

        let mut stream = Vec::new();
        stream.extend_from_slice(&canonical_encode_signed_transaction(&stx_a));
        stream.extend_from_slice(&canonical_encode_signed_transaction(&stx_b));
        stream.extend_from_slice(&canonical_encode_signed_transaction(&stx_c));

        let decoded = decode_signed_txn_stream(&stream).expect("multi-value stream decodes");
        assert_eq!(decoded.len(), 3, "every concatenated value must decode");
        assert_eq!(decoded[0], stx_a);
        assert_eq!(decoded[1], stx_b);
        assert_eq!(decoded[2], stx_c);

        // No trailing/leftover data: the loop must stop cleanly at exactly
        // the end of the stream rather than erroring on a phantom
        // "remaining" value or requiring extra bytes.
        assert_eq!(
            stream.len(),
            canonical_encode_signed_transaction(&stx_a).len()
                + canonical_encode_signed_transaction(&stx_b).len()
                + canonical_encode_signed_transaction(&stx_c).len()
        );
    }

    #[test]
    fn decode_block_response_rejects_too_deep_payload() {
        assert!(decode_block_response(&too_deep_payload()).is_err());
    }

    #[test]
    fn decode_block_rejects_too_deep_payload() {
        assert!(decode_block(&too_deep_payload()).is_err());
    }

    #[test]
    fn decode_raw_rejects_too_deep_payload() {
        assert!(decode_raw(&too_deep_payload()).is_err());
    }

    #[test]
    fn extract_raw_payset_blobs_from_block_rejects_too_deep_payload() {
        assert!(extract_raw_payset_blobs_from_block(&too_deep_payload()).is_err());
    }

    #[test]
    fn extract_raw_payset_blobs_rejects_too_deep_payload() {
        assert!(extract_raw_payset_blobs(&too_deep_payload()).is_err());
    }

    #[test]
    fn decode_block_response_still_accepts_a_normal_fixture() {
        // Guard against over-rejection: real fixtures nest nowhere near
        // 255 levels deep and must keep decoding successfully.
        let bytes = include_bytes!("../tests/fixtures/block_1.msgpack");
        assert!(decode_block_response(bytes).is_ok());
    }
}
