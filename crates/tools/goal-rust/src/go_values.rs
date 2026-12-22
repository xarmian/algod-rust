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

//! Decoded Go values ([`GoVal`]) as go-codec's JSON handle prints them, and the
//! types of `goal clerk simulate`'s answer (`v2.PreEncodedSimulateResponse`,
//! `daemon/algod/api/server/v2/handlers.go`).

use algo_codec::go_codec_json::{Field, Ty};
use algo_codec::go_codec_msgpack::{encode, Decoder, GoVal};
use algo_rest_api::simulate_request_schema::{
    SIMULATION_EXECTRACECONFIG, TRANSACTIONS_LOGICSIG, TRANSACTIONS_SIGNEDTXN,
};
use algo_types::{raw_text, LogicSig, SignedTransaction};

use crate::go_codec_json::STATE_DELTA;
use crate::transcode::{encode_protocol_json, Json};

const PTR_U64: Ty = Ty::Ptr(&Ty::U64);
const PTR_INT: Ty = Ty::Ptr(&Ty::I64);
const PTR_BOOL: Ty = Ty::Ptr(&Ty::Bool);
const PTR_STR: Ty = Ty::Ptr(&Ty::Str);
const PTR_BYTES: Ty = Ty::Ptr(&Ty::Bytes);

/// `model.AvmValue`.
const AVM_VALUE: Ty = Ty::Struct(&[
    Field("bytes", PTR_BYTES),
    Field("type", Ty::U64),
    Field("uint", PTR_U64),
]);

/// `model.ApplicationKVStorage`.
const KV_STORAGE: Ty = Ty::Struct(&[
    Field("account", PTR_STR),
    Field(
        "kvs",
        Ty::Slice(
            &Ty::Struct(&[Field("key", Ty::Bytes), Field("value", AVM_VALUE)]),
            "[]model.AvmKeyValue",
        ),
    ),
]);

/// `model.SimulateInitialStates`.
const INITIAL_STATES: Ty = Ty::Struct(&[Field(
    "app-initial-states",
    Ty::Ptr(&Ty::Slice(
        &Ty::Struct(&[
            Field("app-boxes", Ty::Ptr(&KV_STORAGE)),
            Field("app-globals", Ty::Ptr(&KV_STORAGE)),
            Field(
                "app-locals",
                Ty::Ptr(&Ty::Slice(&KV_STORAGE, "[]model.ApplicationKVStorage")),
            ),
            Field("id", Ty::U64),
        ]),
        "[]model.ApplicationInitialStates",
    )),
)]);

/// `model.SimulationEvalOverrides`.
const EVAL_OVERRIDES: Ty = Ty::Struct(&[
    Field("allow-empty-signatures", PTR_BOOL),
    Field("allow-unnamed-resources", PTR_BOOL),
    Field("extra-opcode-budget", PTR_INT),
    Field("fix-signers", PTR_BOOL),
    Field("max-log-calls", PTR_INT),
    Field("max-log-size", PTR_INT),
]);

/// `model.SimulateUnnamedResourcesAccessed`.
const UNNAMED_RESOURCES: Ty = Ty::Struct(&[
    Field("accounts", Ty::Ptr(&Ty::Strings)),
    Field(
        "app-locals",
        Ty::Ptr(&Ty::Slice(
            &Ty::Struct(&[Field("account", Ty::Str), Field("app", Ty::U64)]),
            "[]model.ApplicationLocalReference",
        )),
    ),
    Field("apps", Ty::Ptr(&Ty::Slice(&Ty::U64, "[]basics.AppIndex"))),
    Field(
        "asset-holdings",
        Ty::Ptr(&Ty::Slice(
            &Ty::Struct(&[Field("account", Ty::Str), Field("asset", Ty::U64)]),
            "[]model.AssetHoldingReference",
        )),
    ),
    Field(
        "assets",
        Ty::Ptr(&Ty::Slice(&Ty::U64, "[]basics.AssetIndex")),
    ),
    Field(
        "boxes",
        Ty::Ptr(&Ty::Slice(
            &Ty::Struct(&[Field("app", Ty::U64), Field("name", Ty::Bytes)]),
            "[]model.BoxReference",
        )),
    ),
    Field("extra-box-refs", PTR_INT),
]);

/// `[]model.SimulationOpcodeTraceUnit`.
const PROGRAM_TRACE: Ty = Ty::Slice(
    &Ty::Struct(&[
        Field("pc", Ty::I64),
        Field(
            "scratch-changes",
            Ty::Ptr(&Ty::Slice(
                &Ty::Struct(&[Field("new-value", AVM_VALUE), Field("slot", Ty::I64)]),
                "[]model.ScratchChange",
            )),
        ),
        Field("spawned-inners", Ty::Ptr(&Ty::FastSlice(&Ty::I64))),
        Field(
            "stack-additions",
            Ty::Ptr(&Ty::Slice(&AVM_VALUE, "[]model.AvmValue")),
        ),
        Field("stack-pop-count", PTR_INT),
        Field(
            "state-changes",
            Ty::Ptr(&Ty::Slice(
                &Ty::Struct(&[
                    Field("account", PTR_STR),
                    Field("app-state-type", Ty::Str),
                    Field("key", Ty::Bytes),
                    Field("new-value", Ty::Ptr(&AVM_VALUE)),
                    Field("operation", Ty::Str),
                ]),
                "[]model.ApplicationStateOperation",
            )),
        ),
    ]),
    "[]model.SimulationOpcodeTraceUnit",
);

/// `model.SimulationTransactionExecTrace`; its `inner-trace` are of the same type.
static EXEC_TRACE: [Field; 9] = [
    Field("approval-program-hash", PTR_BYTES),
    Field("approval-program-trace", Ty::Ptr(&PROGRAM_TRACE)),
    Field("clear-state-program-hash", PTR_BYTES),
    Field("clear-state-program-trace", Ty::Ptr(&PROGRAM_TRACE)),
    Field("clear-state-rollback", PTR_BOOL),
    Field("clear-state-rollback-error", PTR_STR),
    Field(
        "inner-trace",
        Ty::Ptr(&Ty::Slice(
            &Ty::Struct(&EXEC_TRACE),
            "[]model.SimulationTransactionExecTrace",
        )),
    ),
    Field("logic-sig-hash", PTR_BYTES),
    Field("logic-sig-trace", Ty::Ptr(&PROGRAM_TRACE)),
];

/// `v2.PreEncodedTxInfo`; its `inner-txns` are of the same type.
static TX_INFO: [Field; 14] = [
    Field("asset-index", PTR_U64),
    Field("asset-closing-amount", PTR_U64),
    Field("application-index", PTR_U64),
    Field("close-rewards", PTR_U64),
    Field("closing-amount", PTR_U64),
    Field("confirmed-round", PTR_U64),
    Field("global-state-delta", Ty::Ptr(&STATE_DELTA)),
    Field(
        "local-state-delta",
        Ty::Ptr(&Ty::Slice(
            &Ty::Struct(&[Field("address", Ty::Str), Field("delta", STATE_DELTA)]),
            "[]model.AccountStateDelta",
        )),
    ),
    Field("pool-error", Ty::Str),
    Field("receiver-rewards", PTR_U64),
    Field("sender-rewards", PTR_U64),
    Field("txn", TRANSACTIONS_SIGNEDTXN),
    Field("logs", Ty::Ptr(&Ty::Slice(&Ty::Bytes, "[][]uint8"))),
    Field(
        "inner-txns",
        Ty::Ptr(&Ty::Slice(&Ty::Struct(&TX_INFO), "[]v2.PreEncodedTxInfo")),
    ),
];

/// `v2.PreEncodedSimulateResponse`.
pub static SIMULATE_RESPONSE: Ty = Ty::Struct(&[
    Field("version", Ty::U64),
    Field("last-round", Ty::U64),
    Field(
        "txn-groups",
        Ty::Slice(
            &Ty::Struct(&[
                Field("app-budget-added", PTR_INT),
                Field("app-budget-consumed", PTR_INT),
                Field("group-usage", PTR_U64),
                Field("group-fees-paid", PTR_U64),
                Field("failed-at", Ty::Ptr(&Ty::FastSlice(&Ty::I64))),
                Field("failure-message", PTR_STR),
                Field("unnamed-resources-accessed", Ty::Ptr(&UNNAMED_RESOURCES)),
                Field(
                    "txn-results",
                    Ty::Slice(
                        &Ty::Struct(&[
                            Field("txn-result", Ty::Struct(&TX_INFO)),
                            Field("app-budget-consumed", PTR_INT),
                            Field("logic-sig-budget-consumed", PTR_INT),
                            Field("fees-paid", PTR_U64),
                            Field("exec-trace", Ty::Ptr(&Ty::Struct(&EXEC_TRACE))),
                            Field("unnamed-resources-accessed", Ty::Ptr(&UNNAMED_RESOURCES)),
                            Field("fixed-signer", PTR_STR),
                        ]),
                        "[]v2.PreEncodedSimulateTxnResult",
                    ),
                ),
            ]),
            "[]v2.PreEncodedSimulateTxnGroupResult",
        ),
    ),
    Field("eval-overrides", Ty::Ptr(&EVAL_OVERRIDES)),
    Field("exec-trace-config", SIMULATION_EXECTRACECONFIG),
    Field("initial-states", Ty::Ptr(&INITIAL_STATES)),
]);

/// Which fields of a struct are printed, and how.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tags {
    /// `codec:",omitempty"`: those that are not empty.
    OmitEmpty,
    /// The same of `cmd/goal/inspect.go`'s `inspectSignedTxn`: a multisig's keys
    /// are addresses, a program is its disassembly.
    Inspect,
    /// The REST API's response types: `omitempty` only on pointers and
    /// `exec-trace-config`.
    Response,
}

/// `v`, of type `ty`, as go-codec's JSON handle prints it.
pub(crate) fn to_json(v: &GoVal, ty: &'static Ty, tags: Tags) -> Json {
    let bytes = |b: &[u8]| Json::Bytes(b.to_vec());
    match (ty, v) {
        (Ty::Ptr(t), GoVal::Ptr(Some(inner))) => to_json(inner, t, tags),
        (Ty::Address, GoVal::Array(a)) => address(a),
        (_, GoVal::Array(a)) => bytes(a),
        (_, GoVal::Uint(u)) => Json::Uint(*u),
        (_, GoVal::Int(i)) => Json::Int(*i),
        (_, GoVal::Bool(b)) => Json::Bool(*b),
        (_, GoVal::Str(s)) => Json::Str(s.clone()),
        (_, GoVal::Bytes(b)) if b.nil => Json::Nil,
        (_, GoVal::Bytes(b)) => bytes(b.elems()),
        (_, GoVal::Slice(s)) if s.nil => Json::Nil,
        (Ty::Slice(elem, _) | Ty::FastSlice(elem), GoVal::Slice(s)) => {
            Json::Arr(s.elems().iter().map(|x| to_json(x, elem, tags)).collect())
        }
        (Ty::Strings, GoVal::Slice(s)) => Json::Arr(
            s.elems()
                .iter()
                .map(|x| to_json(x, &Ty::Str, tags))
                .collect(),
        ),
        (Ty::Map(_, vt), GoVal::Map(m)) => {
            let mut entries: Vec<&(u64, GoVal)> = m.iter().flatten().collect();
            entries.sort_by_key(|(k, _)| *k);
            Json::Ordered(
                entries
                    .into_iter()
                    .map(|(k, x)| (Json::Uint(*k), to_json(x, vt, tags)))
                    .collect(),
            )
        }
        (Ty::Struct(fields), GoVal::Struct(vals)) => {
            let mut set: Vec<(&str, Json)> = fields
                .iter()
                .zip(vals)
                .filter(|(Field(name, t), x)| {
                    let omitempty = tags != Tags::Response
                        || matches!(t, Ty::Ptr(_))
                        || *name == "exec-trace-config";
                    let empty = match (t, x) {
                        // go-codec's isEmptyStruct compares a struct whose only
                        // field is a pointer by its address
                        (Ty::Ptr(Ty::Struct([Field(_, Ty::Ptr(_))])), GoVal::Ptr(p)) => p.is_none(),
                        _ => x.is_zero(),
                    };
                    !(omitempty && empty)
                })
                .map(|(Field(name, t), x)| (*name, field_json(name, t, x, tags)))
                .collect();
            set.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            Json::Ordered(
                set.into_iter()
                    .map(|(name, x)| (Json::Str(name.as_bytes().to_vec()), x))
                    .collect(),
            )
        }
        _ => unreachable!("an empty pointer is left out, a GoVal has its Ty's shape"),
    }
}

fn field_json(name: &str, ty: &'static Ty, v: &GoVal, tags: Tags) -> Json {
    match (tags, name, ty, v) {
        (Tags::Response, "txn" | "exec-trace-config", ..) => to_json(v, ty, Tags::OmitEmpty),
        (Tags::Inspect, "pk", Ty::ByteArray(_), GoVal::Array(a)) => address(a),
        (Tags::Inspect, "l", Ty::Bytes, GoVal::Bytes(b)) => {
            let text = algo_avm::disassembler::disassemble(b.elems()).unwrap_or_else(|e| {
                // go-codec panics with the error of `inspectProgram.MarshalText`
                eprintln!("panic: {e}");
                std::process::exit(2);
            });
            Json::Str(raw_text::decode(&text).into_owned())
        }
        _ => to_json(v, ty, tags),
    }
}

fn address(bytes: &[u8]) -> Json {
    let addr = algo_types::Address(bytes.try_into().expect("an address is 32 bytes"));
    Json::Str(addr.to_algorand_string().into_bytes())
}

/// go's `protocol.EncodeJSON` of a `v2.PreEncodedSimulateResponse` that
/// `protocol.DecodeReflect` read from `body`, or go-codec's error.
pub fn simulate_response_json(body: &[u8]) -> Result<Vec<u8>, String> {
    // inner transactions and traces nest up to go-codec's 1024 levels
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn_scoped(s, || {
                let value = Decoder::new(body)
                    .decode(&SIMULATE_RESPONSE)
                    .map_err(|e| raw_text::encode(&e.to_bytes()).into_owned())?;
                Ok(encode_protocol_json(&to_json(
                    &value,
                    &SIMULATE_RESPONSE,
                    Tags::Response,
                )))
            })
            .map_err(|e| e.to_string())?
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

/// A struct with these fields, in name order.
pub(crate) fn json_struct(fields: Vec<(&str, Json)>) -> Json {
    Json::Ordered(
        fields
            .into_iter()
            .map(|(name, v)| (Json::Str(name.as_bytes().to_vec()), v))
            .collect(),
    )
}

/// `protocol.EncodeReflect(&stxn)` and what `protocol.EncodeJSON` prints.
pub(crate) fn signed_txn_json(stxn: &SignedTransaction, tags: Tags) -> (Vec<u8>, Json) {
    let encoded = algo_codec::canonical_encode_signed_transaction(stxn);
    reflect(&encoded, &TRANSACTIONS_SIGNEDTXN, tags)
}

/// `protocol.EncodeJSON(lsigToInspect(lsig))` (`cmd/goal/inspect.go`).
pub(crate) fn inspect_logicsig_json(lsig: &LogicSig) -> Vec<u8> {
    let encoded = algo_codec::canonical_encode_logicsig(lsig);
    encode_protocol_json(&reflect(&encoded, &TRANSACTIONS_LOGICSIG, Tags::Inspect).1)
}

fn reflect(encoded: &[u8], ty: &'static Ty, tags: Tags) -> (Vec<u8>, Json) {
    let value = Decoder::new(encoded)
        .decode(ty)
        .expect("go-codec reads the canonical encoding");
    let mut again = Vec::new();
    encode(&value, ty, &mut again);
    (again, to_json(&value, ty, tags))
}

/// Whether a multisig of the `SignedTxn` in `encoded` has a `subsig` list that
/// is empty but not nil, which `inspectTxn` does not get back
/// (`cmd/goal/inspect.go`).
pub(crate) fn has_empty_subsigs(encoded: &[u8]) -> bool {
    fn empty_list(ty: &Ty, v: &GoVal) -> bool {
        let (Ty::Struct(fields), GoVal::Struct(vals)) = (ty, v) else {
            return false;
        };
        fields.iter().zip(vals).any(|(Field(name, ty), v)| match v {
            GoVal::Slice(s) => *name == "subsig" && !s.nil && s.len == 0,
            GoVal::Struct(_) if matches!(*name, "msig" | "lmsig" | "lsig") => empty_list(ty, v),
            _ => false,
        })
    }
    Decoder::new(encoded)
        .decode(&TRANSACTIONS_SIGNEDTXN)
        .is_ok_and(|v| empty_list(&TRANSACTIONS_SIGNEDTXN, &v))
}
