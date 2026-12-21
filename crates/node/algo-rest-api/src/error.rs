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

//! Error response types matching go-algorand's REST API error format.
//!
//! go-algorand returns errors as JSON with a `message` field and an optional
//! `data` map (only populated for structured `SError` values). For our initial
//! implementation we include `message` and `data` to match the wire format.

use algo_error::{AvmDiagnosticValue, AvmErrorDetail, AvmEvalStateDump, AvmInnerError};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::ser::SerializeMap as _;
use serde::Serialize;

/// JSON error response body matching go-algorand's `model.ErrorResponse`.
///
/// ```json
/// {"message": "human-readable error description", "data": null}
/// ```
#[derive(Debug, Clone, Serialize)]
pub struct ErrorResponse {
    /// Optional structured error data. Matches go-algorand's
    /// `Data *map[string]interface{}` field -- almost always `None`/null.
    /// Placed before `message` to match go-algorand's field ordering
    /// (serde serializes in declaration order).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Map<String, serde_json::Value>>,

    /// Human-readable error message.
    pub message: String,
}

impl ErrorResponse {
    /// Create an error response with only a message (no data).
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            data: None,
        }
    }
}

impl IntoResponse for ErrorResponse {
    fn into_response(self) -> Response {
        // Default to 500; callers should use the helper functions instead
        // which attach the correct status code.
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            [("content-type", "application/json")],
            serde_json::to_string(&self)
                .unwrap_or_else(|_| r#"{"message":"internal error"}"#.to_string()),
        )
            .into_response()
    }
}

// ---------------------------------------------------------------------------
// Helper functions that return axum Responses with the correct status code
// ---------------------------------------------------------------------------

/// Return a 400 Bad Request JSON error response.
pub fn bad_request(msg: impl Into<String>) -> Response {
    error_response(StatusCode::BAD_REQUEST, msg)
}

/// Return a 400 Bad Request JSON error response for a message that is a byte
/// string rather than text (go's `%s` of a source token that was not UTF-8).
///
/// go v5.1.1 streams every response with `encoding/json/v2` (#6808,
/// `jsonSerializer`), which writes each byte that is not part of a valid UTF-8
/// sequence as the character U+FFFD itself, three bytes each, the same as a
/// valid U+FFFD (go v5.0.5's encoder wrote the six-character escape `\ufffd`
/// for it). `tools/json-serializer-oracle` has go's bytes.
pub fn bad_request_bytes(msg: &[u8]) -> Response {
    let mut inner = String::with_capacity(msg.len() + 8);
    for chunk in msg.utf8_chunks() {
        let valid = serde_json::to_string(chunk.valid()).unwrap_or_else(|_| "\"\"".to_string());
        // The surrounding quotes are not part of the string's content.
        inner.push_str(&escape_json_like_go(&valid[1..valid.len() - 1]));
        for _ in chunk.invalid() {
            inner.push('\u{FFFD}');
        }
    }
    let json = format!("{{\"message\":\"{inner}\"}}");
    (
        StatusCode::BAD_REQUEST,
        [("content-type", "application/json")],
        json,
    )
        .into_response()
}

/// Return a 404 Not Found JSON error response.
pub fn not_found(msg: impl Into<String>) -> Response {
    error_response(StatusCode::NOT_FOUND, msg)
}

/// Return a 500 Internal Server Error JSON error response.
pub fn internal_error(msg: impl Into<String>) -> Response {
    error_response(StatusCode::INTERNAL_SERVER_ERROR, msg)
}

/// Return a 408 Request Timeout JSON error response.
pub fn timeout(msg: impl Into<String>) -> Response {
    error_response(StatusCode::REQUEST_TIMEOUT, msg)
}

/// Return a 501 Not Implemented JSON error response.
pub fn not_implemented(msg: impl Into<String>) -> Response {
    error_response(StatusCode::NOT_IMPLEMENTED, msg)
}

/// Return a 503 Service Unavailable JSON error response.
pub fn service_unavailable(msg: impl Into<String>) -> Response {
    error_response(StatusCode::SERVICE_UNAVAILABLE, msg)
}

/// Build a JSON error response for an arbitrary status code and message.
///
/// Used by [`crate::error_envelope`] to rewrite non-JSON error responses
/// (e.g. axum's default extractor-rejection bodies) into go-algorand's
/// envelope while preserving the original status code.
pub fn error_response_for_status(status: StatusCode, msg: impl Into<String>) -> Response {
    error_response(status, msg)
}

pub use algo_codec::escape_json_like_go;

/// Build a JSON error response with the given status code and message.
fn error_response(status: StatusCode, msg: impl Into<String>) -> Response {
    let body = ErrorResponse::new(msg);
    let json = serde_json::to_string(&body)
        .map(|j| escape_json_like_go(&j))
        .unwrap_or_else(|_| r#"{"message":"internal error"}"#.to_string());
    (status, [("content-type", "application/json")], json).into_response()
}

// ---------------------------------------------------------------------------
// Structured AVM eval diagnostics (issue #1135)
// ---------------------------------------------------------------------------

/// Return a 400 Bad Request JSON error response carrying structured AVM
/// eval diagnostics in `data`, matching go-algorand's `returnError()`
/// (`daemon/algod/api/server/v2/utils.go:51`), which copies a
/// `*basics.SError`'s `Attrs` map into `ErrorResponse.Data` when the
/// internal error is (or wraps) one.
pub fn bad_request_with_detail(msg: impl Into<String>, detail: &AvmErrorDetail) -> Response {
    #[derive(Serialize)]
    struct Body<'a> {
        data: AvmErrorData<'a>,
        message: String,
    }
    let body = Body {
        data: AvmErrorData(detail),
        message: msg.into(),
    };
    let json = serde_json::to_string(&body)
        .map(|j| escape_json_like_go(&j))
        .unwrap_or_else(|_| r#"{"message":"internal error"}"#.to_string());
    (
        StatusCode::BAD_REQUEST,
        [("content-type", "application/json")],
        json,
    )
        .into_response()
}

/// An [`AvmErrorDetail`] as go-algorand's `basics.SError.Attrs` prints in JSON:
/// a map (so its keys are sorted) of `app-index` (application calls only),
/// `eval-states`, `group-index` and `pc`, and, when an inner transaction is what
/// failed, `inner-msg` and `inner-attrs`.
pub struct AvmErrorData<'a>(pub &'a AvmErrorDetail);

impl Serialize for AvmErrorData<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_attrs(Some(self.0), None, serializer)
    }
}

/// The attributes of an inner failure (go's `inner-attrs`): those of its own
/// evaluation error, if it has one, and `approval-program-hash`.
struct InnerAttrs<'a>(&'a AvmInnerError);

impl Serialize for InnerAttrs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_attrs(
            self.0.eval.as_ref(),
            self.0.approval_program_hash.as_ref(),
            serializer,
        )
    }
}

fn serialize_attrs<S: serde::Serializer>(
    eval: Option<&AvmErrorDetail>,
    approval_program_hash: Option<&[u8; 32]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    // `encoding/json` sorts a map's keys.
    let mut map = serializer.serialize_map(None)?;
    if let Some(app_index) = eval.and_then(|d| d.app_index) {
        map.serialize_entry("app-index", &app_index)?;
    }
    if let Some(hash) = approval_program_hash {
        map.serialize_entry("approval-program-hash", &BASE64_STANDARD.encode(hash))?;
    }
    if let Some(detail) = eval {
        let states: Vec<_> = detail.eval_states.iter().map(EvalState::from).collect();
        map.serialize_entry("eval-states", &states)?;
        map.serialize_entry("group-index", &detail.group_index)?;
        if let Some(inner) = &detail.inner {
            // An inner failure without attributes (go: not an `SError`) has
            // its text only.
            if inner.eval.is_some() || inner.approval_program_hash.is_some() {
                map.serialize_entry("inner-attrs", &InnerAttrs(inner))?;
            }
            map.serialize_entry("inner-msg", &inner.msg)?;
        }
        map.serialize_entry("pc", &detail.pc)?;
    }
    map.end()
}

/// go's `evalState` struct (`data/transactions/logic/eval.go`): its field
/// order, each left out when empty.
#[derive(Serialize)]
struct EvalState {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scratch: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    stack: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    logs: Vec<String>,
}

impl From<&AvmEvalStateDump> for EvalState {
    fn from(dump: &AvmEvalStateDump) -> Self {
        let values =
            |v: &[AvmDiagnosticValue]| v.iter().map(avm_diagnostic_value_to_json).collect();
        EvalState {
            scratch: values(&dump.scratch),
            stack: values(&dump.stack),
            logs: dump
                .logs
                .iter()
                .map(|l| BASE64_STANDARD.encode(l))
                .collect(),
        }
    }
}

/// Convert a single [`AvmDiagnosticValue`] into go's untyped
/// `stackValue.asAny()` JSON encoding: a `uint64` stays a JSON number; a
/// byte slice is base64-encoded, matching `encoding/json`'s default
/// `[]byte` handling.
fn avm_diagnostic_value_to_json(v: &AvmDiagnosticValue) -> serde_json::Value {
    match v {
        AvmDiagnosticValue::Uint(u) => serde_json::json!(u),
        AvmDiagnosticValue::Bytes(b) => serde_json::Value::String(BASE64_STANDARD.encode(b)),
    }
}

// ---------------------------------------------------------------------------
// Typed-error helpers
// ---------------------------------------------------------------------------

use crate::node::NodeError;

/// Map a `NodeError` from a ledger lookup to an HTTP error response.
///
/// Used by block-related handlers where the error message is always
/// "failed to retrieve information from the ledger".
pub fn ledger_error_response(e: NodeError) -> Response {
    match e {
        NodeError::NotFound(_) => not_found("failed to retrieve information from the ledger"),
        NodeError::BadRequest(msg) => bad_request(msg),
        NodeError::BadRequestWithDetail(msg, detail) => bad_request_with_detail(msg, &detail),
        NodeError::Unavailable(msg) => service_unavailable(msg),
        NodeError::Timeout(_)
        | NodeError::NotImplemented(_)
        | NodeError::Internal(_)
        | NodeError::PoolFault(_) => {
            internal_error("failed to retrieve information from the ledger")
        }
    }
}

/// Map a `NodeError` from a pool-backed submission (`POST /v2/transactions`
/// and `/v2/transactions/async`) to its HTTP response, in one place.
///
/// Synchronous (`asynchronous = false`): a rejected group is a client error
/// (400, with structured AVM diagnostics when present);
/// [`NodeError::Unavailable`] -- the pool is paused for a live catchpoint
/// catchup (issue #1683) -- is a retryable 503, like go's `operation not
/// available during catchup`; [`NodeError::PoolFault`] -- the pool cannot
/// rebuild its evaluator -- is a 500.
///
/// Asynchronous: go answers every error from `AsyncBroadcastSignedTxGroup`
/// (including its "backlog full") with `serviceUnavailable`
/// (`handlers.go` `RawTransactionAsync`), so every error is a 503.
pub fn broadcast_error_response(e: NodeError, asynchronous: bool) -> Response {
    if asynchronous {
        return service_unavailable(e.to_string());
    }
    match e {
        NodeError::BadRequestWithDetail(msg, detail) => bad_request_with_detail(msg, &detail),
        NodeError::Unavailable(msg) => service_unavailable(msg),
        NodeError::PoolFault(msg) => internal_error(msg),
        e => bad_request(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[test]
    fn broadcast_error_response_maps_each_class_once() {
        let sync = |e| broadcast_error_response(e, false).status();
        assert_eq!(
            sync(NodeError::Unavailable("node is catching up".into())),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            sync(NodeError::BadRequest("bad fee".into())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            sync(NodeError::Internal("boom".into())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            sync(NodeError::PoolFault("cannot rebuild".into())),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        // go's async handler answers every error (queue full included) 503.
        let asy = |e| broadcast_error_response(e, true).status();
        assert_eq!(
            asy(NodeError::Unavailable("catching up".into())),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            asy(NodeError::Internal("broadcast: async backlog full".into())),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn bad_request_returns_400() {
        let resp = bad_request("invalid parameter");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["message"], "invalid parameter");
    }

    #[tokio::test]
    async fn not_found_returns_404() {
        let resp = not_found("resource not found");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn internal_error_returns_500() {
        let resp = internal_error("something broke");
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn service_unavailable_returns_503() {
        let resp = service_unavailable("node is catching up");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn not_implemented_returns_501() {
        let resp = not_implemented("not supported");
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[tokio::test]
    async fn timeout_returns_408() {
        let resp = timeout("operation timed out");
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn error_response_omits_null_data() {
        let body = ErrorResponse::new("test");
        let json = serde_json::to_string(&body).unwrap();
        // data should be omitted entirely when None
        assert!(!json.contains("data"));
    }

    // -----------------------------------------------------------------------
    // Structured AVM eval diagnostics (issue #1135)
    // -----------------------------------------------------------------------

    /// TDD pin for issue #1135: `bad_request_with_detail` must populate
    /// `ErrorResponse.data` with go-algorand's exact `basics.SError.Attrs`
    /// key names (`pc`, `group-index`, `app-index`, `eval-states`) --
    /// matching `returnError()` (`daemon/algod/api/server/v2/utils.go:51`).
    #[tokio::test]
    async fn bad_request_with_detail_populates_data_with_go_key_names() {
        let detail = AvmErrorDetail {
            pc: 7,
            group_index: 0,
            app_index: Some(1234),
            opcodes: None,
            eval_states: vec![AvmEvalStateDump {
                scratch: vec![AvmDiagnosticValue::Uint(5)],
                stack: vec![
                    AvmDiagnosticValue::Uint(100),
                    AvmDiagnosticValue::Bytes(vec![0x02, 0x01]),
                ],
                logs: Vec::new(),
            }],
            inner: None,
        };

        let resp = bad_request_with_detail("app 1234 approval program rejected", &detail);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 4096).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let data = &parsed["data"];

        assert_eq!(data["pc"], 7);
        assert_eq!(data["group-index"], 0);
        assert_eq!(data["app-index"], 1234);

        let states = data["eval-states"].as_array().expect("eval-states array");
        assert_eq!(states.len(), 1);
        assert_eq!(states[0]["scratch"], serde_json::json!([5]));
        assert_eq!(states[0]["stack"], serde_json::json!([100, "AgE="])); // base64(0x02, 0x01)

        assert_eq!(parsed["message"], "app 1234 approval program rejected");
    }

    /// A LogicSig failure (no app-index) must omit the `app-index` key
    /// entirely rather than emitting `null`, matching go's `if cx.runMode
    /// == ModeApp` gate on attaching that attribute at all.
    #[tokio::test]
    async fn bad_request_with_detail_omits_app_index_for_logicsig() {
        let detail = AvmErrorDetail {
            pc: 3,
            group_index: 0,
            app_index: None,
            opcodes: None,
            eval_states: vec![AvmEvalStateDump::default()],
            inner: None,
        };

        let resp = bad_request_with_detail("logic eval error", &detail);
        let body = to_bytes(resp.into_body(), 4096).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let data = &parsed["data"];

        assert!(data.get("app-index").is_none());
        // An empty scratch/stack dump omits both keys (go's `omitempty`).
        assert_eq!(data["eval-states"][0], serde_json::json!({}));
    }

    /// go v5.1.1's `jsonSerializer` bytes for an error message holding every
    /// kind of byte string (`tools/json-serializer-oracle`, go-generated):
    /// one U+FFFD character per invalid byte, `<`, `>`, `&` and U+2028/9
    /// escaped (issue #2555, `TestJSONSerializer`).
    #[tokio::test]
    async fn bad_request_bytes_match_gos_json_serializer() {
        const FIXTURE: &str = include_str!("../tests/fixtures/json_serializer.jsonl");
        let mut cases = 0;
        for line in FIXTURE.lines().filter(|l| !l.trim().is_empty()) {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let name = case["name"].as_str().unwrap();
            let message = hex::decode(case["message_hex"].as_str().unwrap()).unwrap();
            let resp = bad_request_bytes(&message);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            // go ends the value with a newline; the status line and header
            // are the handler's
            assert_eq!(
                hex::encode(&body),
                case["v2_hex"].as_str().unwrap().strip_suffix("0a").unwrap(),
                "{name}"
            );
            cases += 1;
        }
        assert!(cases >= 15, "fixture has {cases} cases");
    }
}
