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

//! What go-algorand v5.1.1-stable's `SignedTxn.UnmarshalMsg` does with a byte
//! string (issue #2555): the msgp-generated decoders of `data/transactions/
//! msgp_gen.go` (`SignedTxn`, `Transaction`, `ResourceRef`, `HeartbeatTxnFields`),
//! `data/basics` (`AssetParams`, `StateSchema`, `Participant`), `crypto`
//! (`HeartbeatProof`, `HashFactory`, `Falcon1024*`), `crypto/merklearray`,
//! `crypto/merklesignature`, `crypto/stateproof` and `data/stateproofmsg`, on
//! the read primitives of `logicsig_go.rs`.
//!
//! The REST submit (`decodeTxGroup`) is the caller: it reads one `SignedTxn`
//! after another from the body, and answers a failure with the error's text,
//! context path included (`... at Access at Txn`). This port reports how many
//! bytes the value took, or that text; the value itself is read afterwards by
//! algod-rust's own strict reader, which accepts and rejects the same bytes (the
//! reader is compared with go on every body of `raw_submit_texts.jsonl`).
//!
//! The generated code wraps the error of an *inline* struct (`Boxes` elements,
//! `ResourceRef.h/l/b`, `Reveal.s`) with the whole context path in one
//! `WrapError`, but the error of a struct reached through its own
//! `UnmarshalMsg` once per level; for the errors that carry their context in a
//! text suffix (`Wrapped`) the two differ, so each struct below is read as go's
//! generated code reads it. A byte or string field with an `allocbound` fails
//! with an unwrapped `ErrOverflow` (no field name); an array or map with one
//! fails with the field name.

use algo_types::go_msgp::{
    bounds, ENCODED_MAX_ACCOUNTS, ENCODED_MAX_APPLICATION_ARGS, ENCODED_MAX_BOXES,
    ENCODED_MAX_FOREIGN_APPS, ENCODED_MAX_FOREIGN_ASSETS, FALCON1024_MAX_SIGNATURE_SIZE,
    FALCON1024_PUBLIC_KEY_SIZE, MAX_GENESIS_ID_LEN, MAX_HASH_DIGEST_SIZE, MAX_PROOF_PATH_LEN,
    MAX_REVEALS, SHA256_SIZE, SUMHASH_DIGEST_SIZE, TX_TYPE_MAX_LEN,
};
use algo_types::SignedTransaction;

use super::{
    lead, map_header_strict, overflow, read_array_header, read_bounded_bytes, read_exact,
    read_map_key, read_string, read_u64, read_u8, w, GoMsgpError, LsigState, MsigState, PqState, E,
    R,
};

/// How many bytes of `bytes` go's `SignedTxn.UnmarshalMsg` reads, or its error.
pub fn decode_signed_txn_go(bytes: &[u8]) -> Result<usize, GoMsgpError> {
    let mut b = bytes;
    signed_txn(&mut b).map_err(GoMsgpError)?;
    Ok(bytes.len() - b.len())
}

/// One `SignedTxn` from the front of `bytes` as go's `protocol.Decode` /
/// `MsgpDecoderBytes.Decode` reads it: the generated decoder's verdict
/// ([`decode_signed_txn_go`]), then the value read by algod-rust's strict
/// reader, which takes exactly the bytes go's decoder takes. Returns the value
/// and the number of bytes it took.
pub fn read_signed_txn_go(bytes: &[u8]) -> Result<(SignedTransaction, usize), GoMsgpError> {
    let used = decode_signed_txn_go(bytes)?;
    Ok((read_accepted_signed_txn(&bytes[..used]), used))
}

/// Read one `SignedTxn` that go's generated decoder accepted. go's
/// `ReadMapKeyZC` also takes a key spelled as an array of uint8; the strict
/// reader takes the string spellings (`str`, `bin`, `nil`) only, so a value it
/// refuses is read again with its keys rewritten as strings.
fn read_accepted_signed_txn(bytes: &[u8]) -> SignedTransaction {
    let read = |bytes: &[u8]| {
        let _strict = algo_types::strict_unknown_fields(bytes);
        let mut cursor = bytes;
        SignedTransaction::decode_from_reader(&mut cursor)
    };
    read(bytes).unwrap_or_else(|_| {
        let mut cursor = bytes;
        let value = rmpv::decode::read_value(&mut cursor).expect("go read it as msgpack");
        let mut rewritten = Vec::with_capacity(bytes.len());
        rmpv::encode::write_value(&mut rewritten, &string_keys(value)).expect("a Vec grows");
        read(&rewritten).expect("the strict reader takes what go's decoder takes")
    })
}

/// `value` with every map key that is an array of uint8 spelled as a string.
fn string_keys(value: rmpv::Value) -> rmpv::Value {
    use rmpv::Value;
    match value {
        Value::Map(pairs) => Value::Map(
            pairs
                .into_iter()
                .map(|(k, v)| {
                    let key = match k {
                        Value::Array(items) => {
                            let bytes: Option<Vec<u8>> = items
                                .iter()
                                .map(|i| i.as_u64().and_then(|n| u8::try_from(n).ok()))
                                .collect();
                            match bytes {
                                Some(b) => {
                                    Value::String(String::from_utf8_lossy(&b).into_owned().into())
                                }
                                None => Value::Array(items),
                            }
                        }
                        other => other,
                    };
                    (key, string_keys(v))
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(string_keys).collect()),
        other => other,
    }
}

/// What go v5.1.1's `protocol.Decode(data, &specv2.SimulateRequest)` does with
/// a msgpack simulate request (`daemon/algod/api/spec/v2/msgp_gen.go`, issue
/// #2555): its error, or nothing. Bytes after the value are ignored.
pub fn decode_simulate_request_go(bytes: &[u8]) -> Result<(), GoMsgpError> {
    let mut b = bytes;
    simulate_request(&mut b).map_err(GoMsgpError)
}

/// `ctx` joined with the member name: the context of an inline struct's member.
fn cx(ctx: &str, name: &str) -> String {
    if ctx.is_empty() {
        name.to_string()
    } else {
        format!("{ctx}/{name}")
    }
}

/// Reads the value of a known key; `false` for a key the struct lacks.
type FieldReader<'a> = dyn FnMut(&[u8], &mut &[u8]) -> R<bool> + 'a;

/// One generated map decoder. A failure of the header or of a key, and an
/// unknown key, is wrapped with `ctx` (empty for a struct read through its own
/// `UnmarshalMsg`, the path of an inline struct). `nil` runs for a `nil`
/// header (the struct is zeroed); `field` reads the value of a known key.
fn map_struct(
    b: &mut &[u8],
    ctx: &str,
    nil: &mut dyn FnMut(),
    field: &mut FieldReader<'_>,
) -> R<()> {
    let (n, is_nil) = w(map_header_strict(b), ctx)?;
    if is_nil {
        nil();
    }
    for _ in 0..n {
        let key = w(read_map_key(b), ctx)?;
        if !field(&key, b)? {
            return Err(E::NoField(key).wrap(ctx));
        }
    }
    Ok(())
}

/// A struct whose members are all plain: `table` maps a key to its Go field
/// name and kind.
fn table_struct(b: &mut &[u8], ctx: &str, table: &[(&[u8], &str, Kind)]) -> R<()> {
    map_struct(b, ctx, &mut || {}, &mut |key, b| {
        let Some((_, name, kind)) = table.iter().find(|(k, _, _)| *k == key) else {
            return Ok(false);
        };
        kind.read(b, &cx(ctx, name))?;
        Ok(true)
    })
}

/// The decode of one member, as the generated code does it.
#[derive(Clone, Copy)]
enum Kind {
    /// `msgp.ReadUint64Bytes` (also every `uint64`-based named type).
    U64,
    U32,
    U8,
    Bool,
    /// `msgp.ReadExactBytes` into an array of this size.
    Exact(usize),
    /// A `[]byte` with an `allocbound`; the overflow carries no field name.
    Bytes(fn() -> usize),
    /// A `string` with an `allocbound`.
    Str(fn() -> usize),
}

impl Kind {
    fn read(self, b: &mut &[u8], c: &str) -> R<()> {
        match self {
            Kind::U64 => w(read_u64(b).map(|_| ()), c),
            Kind::U32 => w(read_u32(b), c),
            Kind::U8 => w(read_u8(b).map(|_| ()), c),
            Kind::Bool => w(read_bool(b), c),
            Kind::Exact(n) => w(read_exact_n(b, n).map(|_| ()), c),
            Kind::Bytes(bound) => read_bounded_bytes(b, bound(), c).map(|_| ()),
            Kind::Str(bound) => read_bounded_str(b, bound(), c).map(|_| ()),
        }
    }
}

fn read_u32(b: &mut &[u8]) -> R<()> {
    let v = read_u64(b)?;
    if v > u64::from(u32::MAX) {
        return Err(E::UintOverflow {
            value: v,
            bits: 32,
            ctx: String::new(),
        });
    }
    Ok(())
}

/// `msgp.ReadBoolBytes`.
fn read_bool(b: &mut &[u8]) -> R<()> {
    match lead(b)? {
        0xc2 | 0xc3 | 0xc0 => {
            *b = &b[1..];
            Ok(())
        }
        l => Err(super::bad_prefix(super::Ty::Bool, l)),
    }
}

/// `msgp.ReadExactBytes` into a fresh array of `n` bytes.
fn read_exact_n(b: &mut &[u8], n: usize) -> R<Vec<u8>> {
    let mut v = vec![0u8; n];
    read_exact(b, &mut v)?;
    Ok(v)
}

/// A string whose claimed size is checked against `bound` first (the generated
/// `ReadBytesBytesHeader` check): the header and the read carry `ctx`, the
/// overflow does not.
fn read_bounded_str(b: &mut &[u8], bound: usize, ctx: &str) -> R<Vec<u8>> {
    let n = w(super::bytes_header_size(b), ctx)?;
    if n > bound {
        return Err(overflow(n, bound));
    }
    w(read_string(b), ctx)
}

/// The header of an array with an `allocbound`: both failures carry the name.
fn bounded_array(b: &mut &[u8], bound: usize, name: &str) -> R<usize> {
    let (n, _) = w(read_array_header(b, true), name)?;
    if n > bound {
        return Err(overflow(n, bound).wrap(name));
    }
    Ok(n)
}

/// `Address.UnmarshalMsg`, `crypto.Digest.UnmarshalMsg`, ...: an exact array
/// read through the type's own method (wrapped once with no context).
fn digest(b: &mut &[u8], n: usize) -> R<Vec<u8>> {
    w(read_exact_n(b, n), "")
}

fn addr(b: &mut &[u8]) -> R<Vec<u8>> {
    digest(b, 32)
}

/// A slice of `n` elements, each read by `elem` and wrapped with `name/i`.
fn slice_of(
    b: &mut &[u8],
    name: &str,
    bound: usize,
    elem: &mut dyn FnMut(&mut &[u8]) -> R<()>,
) -> R<()> {
    let n = bounded_array(b, bound, name)?;
    for i in 0..n {
        w(elem(b), &format!("{name}/{i}"))?;
    }
    Ok(())
}

// --- SignedTxn -------------------------------------------------------------

fn signed_txn(b: &mut &[u8]) -> R<()> {
    let sig = std::cell::RefCell::new([0u8; 64]);
    let msig = std::cell::RefCell::new(MsigState::default());
    let lsig = std::cell::RefCell::new(LsigState::default());
    let sksig = std::cell::RefCell::new(PqState::default());
    let txn_read = std::cell::Cell::new(false);
    // a repeated `txn` key decodes into the `Transaction` already there, so its
    // required members (`type`, `snd`) persist across the keys
    let txn_ty = std::cell::RefCell::new(Vec::<u8>::new());
    let txn_snd = std::cell::RefCell::new([0u8; 32]);
    map_struct(
        b,
        "",
        &mut || {
            txn_ty.borrow_mut().clear();
            *txn_snd.borrow_mut() = [0u8; 32];
            *sig.borrow_mut() = [0u8; 64];
            *msig.borrow_mut() = MsigState::default();
            *lsig.borrow_mut() = LsigState::default();
            *sksig.borrow_mut() = PqState::default();
            txn_read.set(false);
        },
        &mut |key, b| {
            match key {
                b"sig" => w(w(read_exact(b, &mut sig.borrow_mut()[..]), ""), "Sig")?,
                b"msig" => w(msig.borrow_mut().decode(b), "Msig")?,
                b"lsig" => w(lsig.borrow_mut().decode(b), "Lsig")?,
                b"pqsig" => w(sksig.borrow_mut().decode(b), "SKsig")?,
                b"txn" => {
                    w(transaction(b, &txn_ty, &txn_snd), "Txn")?;
                    txn_read.set(true);
                }
                b"sgnr" => w(addr(b).map(|_| ()), "AuthAddr")?,
                _ => return Ok(false),
            }
            Ok(true)
        },
    )?;
    // `codec:"txn,required"`: `Txn.MsgIsZero()`. A decoded `Transaction` has a
    // type (its own required check), so it is zero only when never read.
    if !txn_read.get() {
        return Err(E::Required("missing required field: txn").wrap(""));
    }
    Ok(())
}

// --- Transaction -----------------------------------------------------------

fn transaction(
    b: &mut &[u8],
    ty: &std::cell::RefCell<Vec<u8>>,
    snd: &std::cell::RefCell<[u8; 32]>,
) -> R<()> {
    map_struct(
        b,
        "",
        &mut || {
            ty.borrow_mut().clear();
            *snd.borrow_mut() = [0u8; 32];
        },
        &mut |key, b| {
            match key {
                b"type" => {
                    // `TxType.UnmarshalMsg`: its own wrapping, then the field's
                    let v = w(read_bounded_str(b, TX_TYPE_MAX_LEN, ""), "Type")?;
                    *ty.borrow_mut() = v;
                }
                b"snd" => w(w(read_exact(b, &mut snd.borrow_mut()[..]), ""), "Sender")?,
                b"fee" => Kind::U64.read(b, "Fee")?,
                b"fv" => Kind::U64.read(b, "FirstValid")?,
                b"lv" => Kind::U64.read(b, "LastValid")?,
                b"note" => Kind::Bytes(|| bounds::MAX_TXN_NOTE_BYTES.get()).read(b, "Note")?,
                b"gen" => Kind::Str(|| MAX_GENESIS_ID_LEN).read(b, "GenesisID")?,
                b"gh" => w(digest(b, 32).map(|_| ()), "GenesisHash")?,
                b"grp" => w(digest(b, 32).map(|_| ()), "Group")?,
                b"lx" => Kind::Exact(32).read(b, "Lease")?,
                b"rekey" => w(addr(b).map(|_| ()), "RekeyTo")?,
                b"votekey" => w(digest(b, 32).map(|_| ()), "VotePK")?,
                b"selkey" => w(digest(b, 32).map(|_| ()), "SelectionPK")?,
                b"sprfkey" => w(digest(b, 64).map(|_| ()), "StateProofPK")?,
                b"votefst" => w(w(read_u64(b).map(|_| ()), ""), "VoteFirst")?,
                b"votelst" => w(w(read_u64(b).map(|_| ()), ""), "VoteLast")?,
                b"votekd" => Kind::U64.read(b, "VoteKeyDilution")?,
                b"nonpart" => Kind::Bool.read(b, "Nonparticipation")?,
                b"rcv" => w(addr(b).map(|_| ()), "Receiver")?,
                b"amt" => Kind::U64.read(b, "Amount")?,
                b"close" => w(addr(b).map(|_| ()), "CloseRemainderTo")?,
                b"caid" => Kind::U64.read(b, "ConfigAsset")?,
                b"apar" => w(asset_params(b), "AssetParams")?,
                b"xaid" => Kind::U64.read(b, "XferAsset")?,
                b"aamt" => Kind::U64.read(b, "AssetAmount")?,
                b"asnd" => w(addr(b).map(|_| ()), "AssetSender")?,
                b"arcv" => w(addr(b).map(|_| ()), "AssetReceiver")?,
                b"aclose" => w(addr(b).map(|_| ()), "AssetCloseTo")?,
                b"fadd" => w(addr(b).map(|_| ()), "FreezeAccount")?,
                b"faid" => Kind::U64.read(b, "FreezeAsset")?,
                b"afrz" => Kind::Bool.read(b, "AssetFrozen")?,
                b"apid" => Kind::U64.read(b, "ApplicationID")?,
                b"apan" => Kind::U64.read(b, "OnCompletion")?,
                b"apaa" => {
                    let name = "ApplicationArgs";
                    let n = bounded_array(b, ENCODED_MAX_APPLICATION_ARGS, name)?;
                    for i in 0..n {
                        w(super::read_bytes(b).map(|_| ()), &format!("{name}/{i}"))?;
                    }
                }
                b"apat" => slice_of(b, "Accounts", ENCODED_MAX_ACCOUNTS, &mut |b| {
                    addr(b).map(|_| ())
                })?,
                b"apas" => slice_of(b, "ForeignAssets", ENCODED_MAX_FOREIGN_ASSETS, &mut |b| {
                    read_u64(b).map(|_| ())
                })?,
                b"apfa" => slice_of(b, "ForeignApps", ENCODED_MAX_FOREIGN_APPS, &mut |b| {
                    read_u64(b).map(|_| ())
                })?,
                b"al" => slice_of(b, "Access", bounds::MAX_APP_ACCESS.get(), &mut |b| {
                    resource_ref(b)
                })?,
                b"apbx" => {
                    let name = "Boxes";
                    let n = bounded_array(b, ENCODED_MAX_BOXES, name)?;
                    for i in 0..n {
                        // an inline struct: every error carries the whole path
                        let ctx = format!("{name}/{i}");
                        table_struct(
                            b,
                            &ctx,
                            &[
                                (b"i", "Index", Kind::U64),
                                (
                                    b"n",
                                    "Name",
                                    Kind::Bytes(|| bounds::MAX_BYTES_KEY_VALUE_LEN.get()),
                                ),
                            ],
                        )?;
                    }
                }
                b"apls" => w(state_schema(b), "LocalStateSchema")?,
                b"apgs" => w(state_schema(b), "GlobalStateSchema")?,
                b"apap" => Kind::Bytes(|| bounds::MAX_AVAILABLE_APP_PROGRAM_LEN.get())
                    .read(b, "ApprovalProgram")?,
                b"apsu" => Kind::Bytes(|| bounds::MAX_AVAILABLE_APP_PROGRAM_LEN.get())
                    .read(b, "ClearStateProgram")?,
                b"apep" => Kind::U32.read(b, "ExtraProgramPages")?,
                b"aprv" => Kind::U64.read(b, "RejectVersion")?,
                b"sptype" => w(w(read_u64(b).map(|_| ()), ""), "StateProofType")?,
                b"sp" => w(state_proof(b), "StateProof")?,
                b"spmsg" => w(state_proof_message(b), "Message")?,
                b"hb" => {
                    if lead(b)? == 0xc0 {
                        *b = &b[1..];
                    } else {
                        w(heartbeat(b), "HeartbeatTxnFields")?;
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        },
    )?;
    if ty.borrow().is_empty() {
        return Err(E::Required("missing required field: type").wrap(""));
    }
    if *snd.borrow() == [0u8; 32] {
        return Err(E::Required("missing required field: snd").wrap(""));
    }
    Ok(())
}

fn asset_params(b: &mut &[u8]) -> R<()> {
    table_struct(
        b,
        "",
        &[
            (b"t", "Total", Kind::U64),
            (b"dc", "Decimals", Kind::U32),
            (b"df", "DefaultFrozen", Kind::Bool),
            (
                b"un",
                "UnitName",
                Kind::Str(|| bounds::MAX_ASSET_UNIT_NAME_BYTES.get()),
            ),
            (
                b"an",
                "AssetName",
                Kind::Str(|| bounds::MAX_ASSET_NAME_BYTES.get()),
            ),
            (
                b"au",
                "URL",
                Kind::Str(|| bounds::MAX_ASSET_URL_BYTES.get()),
            ),
            (b"am", "MetadataHash", Kind::Exact(32)),
            (b"m", "Manager", Kind::Exact(32)),
            (b"r", "Reserve", Kind::Exact(32)),
            (b"f", "Freeze", Kind::Exact(32)),
            (b"c", "Clawback", Kind::Exact(32)),
        ],
    )
}

fn state_schema(b: &mut &[u8]) -> R<()> {
    table_struct(
        b,
        "",
        &[
            (b"nui", "NumUint", Kind::U64),
            (b"nbs", "NumByteSlice", Kind::U64),
        ],
    )
}

fn resource_ref(b: &mut &[u8]) -> R<()> {
    map_struct(b, "", &mut || {}, &mut |key, b| {
        match key {
            b"d" => w(addr(b).map(|_| ()), "Address")?,
            b"s" => Kind::U64.read(b, "Asset")?,
            b"p" => Kind::U64.read(b, "App")?,
            b"h" => table_struct(
                b,
                "Holding",
                &[(b"d", "Address", Kind::U64), (b"s", "Asset", Kind::U64)],
            )?,
            b"l" => table_struct(
                b,
                "Locals",
                &[(b"d", "Address", Kind::U64), (b"p", "App", Kind::U64)],
            )?,
            b"b" => table_struct(
                b,
                "Box",
                &[
                    (b"i", "Index", Kind::U64),
                    (
                        b"n",
                        "Name",
                        Kind::Bytes(|| bounds::MAX_BYTES_KEY_VALUE_LEN.get()),
                    ),
                ],
            )?,
            _ => return Ok(false),
        }
        Ok(true)
    })
}

// --- heartbeat -------------------------------------------------------------

fn heartbeat(b: &mut &[u8]) -> R<()> {
    map_struct(b, "", &mut || {}, &mut |key, b| {
        match key {
            b"a" => w(addr(b).map(|_| ()), "HbAddress")?,
            b"prf" => w(
                table_struct(
                    b,
                    "",
                    &[
                        (b"s", "Sig", Kind::Exact(64)),
                        (b"p", "PK", Kind::Exact(32)),
                        (b"p2", "PK2", Kind::Exact(32)),
                        (b"p1s", "PK1Sig", Kind::Exact(64)),
                        (b"p2s", "PK2Sig", Kind::Exact(64)),
                    ],
                ),
                "HbProof",
            )?,
            b"sd" => w(digest(b, 32).map(|_| ()), "HbSeed")?,
            b"vid" => w(digest(b, 32).map(|_| ()), "HbVoteID")?,
            b"kd" => Kind::U64.read(b, "HbKeyDilution")?,
            b"c" => Kind::Bool.read(b, "HbChallengeDiscount")?,
            _ => return Ok(false),
        }
        Ok(true)
    })
}

// --- state proof -----------------------------------------------------------

/// `crypto.GenericDigest.UnmarshalMsg`.
fn generic_digest(b: &mut &[u8]) -> R<()> {
    read_bounded_bytes(b, MAX_HASH_DIGEST_SIZE, "").map(|_| ())
}

/// `merklearray.Proof`.
fn merkle_proof(b: &mut &[u8]) -> R<()> {
    map_struct(b, "", &mut || {}, &mut |key, b| {
        match key {
            b"pth" => slice_of(b, "Path", MAX_PROOF_PATH_LEN, &mut |b| generic_digest(b))?,
            b"hsh" => w(hash_factory(b), "HashFactory")?,
            b"td" => Kind::U8.read(b, "TreeDepth")?,
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// `crypto.HashFactory`: after its members, `Validate` refuses a hash type
/// from `MaxHashType` on (`protocol.ErrInvalidObject`, returned unwrapped).
fn hash_factory(b: &mut &[u8]) -> R<()> {
    const MAX_HASH_TYPE: u64 = 4;
    let hash_type = std::cell::Cell::new(0u64);
    map_struct(b, "", &mut || hash_type.set(0), &mut |key, b| {
        match key {
            b"t" => {
                let v = w(read_u64(b), "HashType")?;
                if v > u64::from(u16::MAX) {
                    return Err(E::UintOverflow {
                        value: v,
                        bits: 16,
                        ctx: "HashType".to_string(),
                    });
                }
                hash_type.set(v);
            }
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    if hash_type.get() >= MAX_HASH_TYPE {
        return Err(E::Required("unmarshalled object is invalid"));
    }
    Ok(())
}

/// `merklesignature.Verifier`; `state` is its (commitment, key lifetime).
fn merkle_verifier(b: &mut &[u8], state: &mut ([u8; 64], u64)) -> R<()> {
    let st = std::cell::RefCell::new(state);
    map_struct(
        b,
        "",
        &mut || **st.borrow_mut() = ([0u8; 64], 0),
        &mut |key, b| {
            let mut s = st.borrow_mut();
            match key {
                b"cmt" => w(read_exact(b, &mut s.0[..]), "Commitment")?,
                b"lf" => {
                    s.1 = w(read_u64(b), "KeyLifetime")?;
                }
                _ => return Ok(false),
            }
            Ok(true)
        },
    )
}

/// `basics.Participant`; `pk` is its key's state, which a repeated `p` key of
/// the `Reveal` decodes into.
fn participant(b: &mut &[u8], pk: &std::cell::RefCell<([u8; 64], u64)>) -> R<()> {
    map_struct(
        b,
        "",
        &mut || *pk.borrow_mut() = ([0u8; 64], 0),
        &mut |key, b| {
            match key {
                b"p" => w(merkle_verifier(b, &mut pk.borrow_mut()), "PK")?,
                b"w" => Kind::U64.read(b, "Weight")?,
                _ => return Ok(false),
            }
            Ok(true)
        },
    )?;
    let (cmt, lf) = *pk.borrow();
    if cmt == [0u8; 64] && lf == 0 {
        return Err(E::Required("missing required field: p").wrap(""));
    }
    Ok(())
}

/// `merklesignature.Signature`; `vkey` is its verifying key's state, which a
/// repeated key decodes into.
fn merkle_signature(b: &mut &[u8], vkey: &std::cell::RefCell<Vec<u8>>) -> R<()> {
    map_struct(b, "", &mut || vkey.borrow_mut().fill(0), &mut |key, b| {
        match key {
            b"sig" => w(
                read_bounded_bytes(b, FALCON1024_MAX_SIGNATURE_SIZE, "").map(|_| ()),
                "Signature",
            )?,
            b"idx" => Kind::U64.read(b, "VectorCommitmentIndex")?,
            b"prf" => w(merkle_proof(b), "Proof")?,
            b"vkey" => w(
                map_struct(b, "", &mut || vkey.borrow_mut().fill(0), &mut |key, b| {
                    match key {
                        b"k" => w(read_exact(b, &mut vkey.borrow_mut()[..]), "PublicKey")?,
                        _ => return Ok(false),
                    }
                    Ok(true)
                }),
                "VerifyingKey",
            )?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    if is_zero(vkey) {
        return Err(E::Required("missing required field: vkey").wrap(""));
    }
    Ok(())
}

fn is_zero(bytes: &std::cell::RefCell<Vec<u8>>) -> bool {
    bytes.borrow().iter().all(|&b| b == 0)
}

/// `stateproof.Reveal`.
fn reveal(b: &mut &[u8]) -> R<()> {
    let part = std::cell::Cell::new(false);
    let part_pk = std::cell::RefCell::new(([0u8; 64], 0u64));
    // A decoded `Signature` has a non-zero verifying key, so this being zero is
    // `SigSlot.Sig.MsgIsZero()`.
    let sig_vkey = std::cell::RefCell::new(vec![0u8; FALCON1024_PUBLIC_KEY_SIZE]);
    let reset = || {
        sig_vkey.borrow_mut().fill(0);
        part.set(false);
        *part_pk.borrow_mut() = ([0u8; 64], 0);
    };
    map_struct(b, "", &mut || reset(), &mut |key, b| {
        match key {
            // an inline struct: every error carries the whole path
            b"s" => {
                map_struct(
                    b,
                    "SigSlot",
                    &mut || sig_vkey.borrow_mut().fill(0),
                    &mut |key, b| {
                        match key {
                            b"s" => w(merkle_signature(b, &sig_vkey), "SigSlot/Sig")?,
                            b"l" => Kind::U64.read(b, "SigSlot/L")?,
                            _ => return Ok(false),
                        }
                        Ok(true)
                    },
                )?;
                if is_zero(&sig_vkey) {
                    return Err(E::Required("missing required field: s").wrap("SigSlot"));
                }
            }
            b"p" => {
                w(participant(b, &part_pk), "Part")?;
                part.set(true);
            }
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    // `SigSlot.MsgIsZero()`: a decoded slot has a non-zero signature
    if is_zero(&sig_vkey) {
        return Err(E::Required("missing required field: s").wrap(""));
    }
    // `Part.MsgIsZero()`: a decoded `Participant` has a non-zero key
    if !part.get() {
        return Err(E::Required("missing required field: p").wrap(""));
    }
    Ok(())
}

/// `stateproof.StateProof`.
fn state_proof(b: &mut &[u8]) -> R<()> {
    map_struct(b, "", &mut || {}, &mut |key, b| {
        match key {
            b"c" => w(generic_digest(b), "SigCommit")?,
            b"w" => Kind::U64.read(b, "SignedWeight")?,
            b"S" => w(merkle_proof(b), "SigProofs")?,
            b"P" => w(merkle_proof(b), "PartProofs")?,
            b"v" => Kind::U8.read(b, "MerkleSignatureSaltVersion")?,
            b"r" => {
                let (n, _) = w(map_header_strict(b), "Reveals")?;
                if n > MAX_REVEALS {
                    return Err(overflow(n, MAX_REVEALS).wrap("Reveals"));
                }
                for _ in 0..n {
                    let k = w(read_u64(b), "Reveals")?;
                    w(reveal(b), &format!("Reveals/{k}"))?;
                }
            }
            b"pr" => slice_of(b, "PositionsToReveal", MAX_REVEALS, &mut |b| {
                read_u64(b).map(|_| ())
            })?,
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// `stateproofmsg.Message`.
fn state_proof_message(b: &mut &[u8]) -> R<()> {
    table_struct(
        b,
        "",
        &[
            (b"b", "BlockHeadersCommitment", Kind::Bytes(|| SHA256_SIZE)),
            (
                b"v",
                "VotersCommitment",
                Kind::Bytes(|| SUMHASH_DIGEST_SIZE),
            ),
            (b"P", "LnProvenWeight", Kind::U64),
            (b"f", "FirstAttestedRound", Kind::U64),
            (b"l", "LastAttestedRound", Kind::U64),
        ],
    )
}

// --- simulate request ------------------------------------------------------

/// `bounds.MaxTxGroupSize`: the allocbound of the group list and of each group.
const MAX_TX_GROUP_SIZE: usize = 16;

/// `msgp.ReadInt64Bytes`: any msgpack int, `nil` as 0; a uint64 above
/// `MaxInt64` wraps (go-codec compat).
fn read_i64(b: &mut &[u8]) -> R<()> {
    let l = lead(b)?;
    let used = match l {
        0x00..=0x7f | 0xe0..=0xff | 0xc0 => 1,
        0xcc | 0xd0 => 2,
        0xcd | 0xd1 => 3,
        0xce | 0xd2 => 5,
        0xcf | 0xd3 => 9,
        _ => return Err(super::bad_prefix(super::Ty::Int, l)),
    };
    if b.len() < used {
        return Err(E::Short);
    }
    *b = &b[used..];
    Ok(())
}

/// `SimulateRequestTxnGroups.UnmarshalMsg`: the groups are inline structs.
fn txn_groups(b: &mut &[u8]) -> R<()> {
    let (n, _) = w(read_array_header(b, true), "")?;
    if n > MAX_TX_GROUP_SIZE {
        return Err(overflow(n, MAX_TX_GROUP_SIZE).wrap(""));
    }
    for i in 0..n {
        let ctx = i.to_string();
        map_struct(b, &ctx, &mut || {}, &mut |key, b| {
            match key {
                b"txns" => {
                    let name = format!("{ctx}/Txns");
                    let n = bounded_array(b, MAX_TX_GROUP_SIZE, &name)?;
                    for j in 0..n {
                        w(signed_txn(b), &format!("{name}/{j}"))?;
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
    }
    Ok(())
}

/// `specv2.SimulateRequest`.
fn simulate_request(b: &mut &[u8]) -> R<()> {
    map_struct(b, "", &mut || {}, &mut |key, b| {
        match key {
            b"txn-groups" => w(txn_groups(b), "TxnGroups")?,
            b"round" => w(w(read_u64(b).map(|_| ()), ""), "Round")?,
            b"allow-empty-signatures" => Kind::Bool.read(b, "AllowEmptySignatures")?,
            b"allow-more-logging" => Kind::Bool.read(b, "AllowMoreLogging")?,
            b"allow-unnamed-resources" => Kind::Bool.read(b, "AllowUnnamedResources")?,
            b"extra-opcode-budget" => w(read_i64(b), "ExtraOpcodeBudget")?,
            b"exec-trace-config" => w(
                table_struct(
                    b,
                    "",
                    &[
                        (b"enable", "Enable", Kind::Bool),
                        (b"stack-change", "Stack", Kind::Bool),
                        (b"scratch-change", "Scratch", Kind::Bool),
                        (b"state-change", "State", Kind::Bool),
                    ],
                ),
                "ExecTraceConfig",
            )?,
            b"fix-signers" => Kind::Bool.read(b, "FixSigners")?,
            _ => return Ok(false),
        }
        Ok(true)
    })
}

#[cfg(test)]
mod group_bound_tests {
    use super::decode_simulate_request_go;

    /// go bounds a group at `bounds.MaxTxGroupSize` while decoding, so the
    /// REST handler never sees a longer one.
    #[test]
    fn a_msgpack_group_of_seventeen_is_refused_by_the_decoder() {
        let request = |n: u8| {
            let mut bytes = b"\x81\xaatxn-groups\x91\x81\xa4txns\xdc\x00".to_vec();
            bytes.push(n);
            for _ in 0..n {
                bytes.extend_from_slice(b"\x81\xa3txn\x81\xa4type\xa3pay");
            }
            decode_simulate_request_go(&bytes)
        };
        let text = |n| {
            let error = request(n).expect_err("no member is a whole transaction");
            String::from_utf8_lossy(&error.text()).into_owned()
        };
        // sixteen are read member by member; seventeen are refused outright
        assert!(
            text(16).starts_with("missing required field"),
            "{}",
            text(16)
        );
        assert!(text(17).contains("17 > 16"), "{}", text(17));
    }
}
