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

//! Response format negotiation for the Algorand REST API.
//!
//! go-algorand supports `?format=json` (default) and `?format=msgpack` (or `msgp`).
//! Invalid format values return 400 Bad Request.

use algo_types::go_url::go_to_lower;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::{block_json, error};

/// The resolved response encoding format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFormat {
    /// JSON encoding (Content-Type: application/json).
    Json,
    /// MessagePack encoding (Content-Type: application/msgpack).
    Msgpack,
}

impl ResponseFormat {
    /// Content-Type header value for this format.
    pub fn content_type(&self) -> &'static str {
        match self {
            ResponseFormat::Json => "application/json",
            ResponseFormat::Msgpack => "application/msgpack",
        }
    }
}

/// Parse the `format` parameter into a `ResponseFormat`.
///
/// Returns `Err(Response)` with a 400 status if the format value is invalid.
///
/// Matches go-algorand's `getCodecHandle`
/// (`daemon/algod/api/server/v2/utils.go`): the format value is compared
/// case-insensitively (`strings.ToLower`), and on failure the response body
/// carries the fixed external message `"failed to parse the format option"`
/// (`errFailedParsingFormatOption`) rather than echoing the invalid value —
/// verified live against go-algorand v4.6.0-stable (issue #448).
pub fn negotiate_format(format: Option<&[u8]>) -> Result<ResponseFormat, Box<Response>> {
    let format = format.map(|f| go_to_lower(&String::from_utf8_lossy(f)));
    match format.as_deref() {
        None | Some("json") => Ok(ResponseFormat::Json),
        Some("msgpack" | "msgp") => Ok(ResponseFormat::Msgpack),
        Some(_) => Err(Box::new(error::bad_request(
            "failed to parse the format option",
        ))),
    }
}

/// go's `ctx.JSON(200, value)`: `encoding/json`, which escapes `<`, `>` and `&`
/// and ends the value with a newline.
pub fn json<T: Serialize>(value: &T) -> Response {
    json_with_status(StatusCode::OK, value)
}

/// [`json`] with another status.
pub fn json_with_status<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_string(value) {
        Ok(text) => {
            let mut body = error::escape_json_like_go(&text);
            body.push('\n');
            (status, [("content-type", "application/json")], body).into_response()
        }
        Err(e) => {
            tracing::error!(err = %e, "failed to encode JSON response");
            error::internal_error("failed to encode response")
        }
    }
}

/// go's `encode(handle, value)` and `ctx.Blob`: the answer of the go-codec
/// handle for the format, which for JSON is indented and has no newline.
pub fn encode_codec_response<T: Serialize>(value: &T, format: ResponseFormat) -> Response {
    let encoded = algo_codec::to_vec_named_str_preserving(value).map_err(|e| e.to_string());
    let sorted =
        encoded.and_then(|bytes| block_json::sorted_msgpack(&bytes).map_err(|e| e.to_string()));
    match sorted {
        Ok(bytes) => codec_response(bytes, format),
        Err(e) => {
            tracing::error!(err = %e, "failed to encode response");
            error::internal_error("failed to encode response")
        }
    }
}

/// [`encode_codec_response`] of a value in canonical msgpack.
pub fn codec_response(msgpack: Vec<u8>, format: ResponseFormat) -> Response {
    let body = match format {
        ResponseFormat::Msgpack => msgpack,
        ResponseFormat::Json => match block_json::msgpack_to_go_json(&msgpack) {
            Ok(json) => json,
            Err(e) => {
                tracing::error!(err = %e, "failed to encode JSON response");
                return error::internal_error("failed to encode response");
            }
        },
    };
    let headers = [("content-type", format.content_type())];
    (StatusCode::OK, headers, body).into_response()
}

/// Encode a serializable value in the negotiated format and return a full
/// axum `Response` with the correct Content-Type header.
///
/// Returns a 500 error response if encoding fails.
pub fn encode_response<T: Serialize>(value: &T, format: ResponseFormat) -> Response {
    match format {
        ResponseFormat::Json => json(value),
        ResponseFormat::Msgpack => encode_codec_response(value, format),
    }
}

/// Build a response from pre-encoded protocol-codec (canonical) msgpack bytes.
///
/// This is used when the handler has already produced canonical msgpack via
/// `algo_codec::canonical_encode_*` and needs to return raw bytes with the
/// correct `application/msgpack` content type. No further encoding is applied.
pub fn encode_protocol_codec_response(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [("content-type", ResponseFormat::Msgpack.content_type())],
        bytes,
    )
        .into_response()
}

/// Rewrites an incoming `Accept-Encoding` header so `tower_http`'s
/// spec-compliant (RFC 7231 §5.3.4) quality-value negotiation matches
/// go's Echo `middleware.Gzip()`, which never parses quality values at
/// all — it compresses whenever the literal substring `"gzip"` appears
/// anywhere in the header, `q=0` included (issue #460, live-verified
/// against go-algorand v4.6.0-stable: `Accept-Encoding: gzip;q=0,
/// identity` still gets a gzip-compressed response).
///
/// If the raw header value contains `"gzip"` as a substring, it's
/// replaced with the bare token `gzip` — an unconditional accept that
/// `CompressionLayer` will always negotiate — before `CompressionLayer`
/// ever sees it. Otherwise the header (any other codings, `identity`, or
/// absence) passes through untouched, preserving spec-compliant
/// negotiation for everything go's own middleware doesn't special-case
/// (`unknown_encodings_not_negotiated`, `gzip_not_negotiated_with_identity_only`).
///
/// This is a deliberate divergence from otherwise-more-correct behavior
/// in order to match go's actual (arguably buggy) wire behavior —
/// conformance means matching what go does, not what RFC 7231 says it
/// should do.
pub async fn normalize_accept_encoding_for_gzip_substring_match(
    mut request: Request,
    next: Next,
) -> Response {
    if let Some(existing) = request.headers().get(axum::http::header::ACCEPT_ENCODING) {
        if let Ok(s) = existing.to_str() {
            if s.contains("gzip") {
                request.headers_mut().insert(
                    axum::http::header::ACCEPT_ENCODING,
                    axum::http::HeaderValue::from_static("gzip"),
                );
            }
        }
    }
    next.run(request).await
}

/// Ensures every response carries a `Vary: Accept-Encoding` entry (go's
/// exact casing), regardless of whether this response was actually
/// compressed.
///
/// Two real, live-verified (issue #452) mismatches against go-algorand
/// v4.6.0-stable, both fixed here:
/// - `tower_http::CompressionLayer` emits an all-lowercase
///   `Vary: accept-encoding` value; go emits `Vary: Accept-Encoding`. HTTP
///   header *values* are technically opaque strings, so this is a real
///   byte-level mismatch, not just cosmetic.
/// - `CompressionLayer` only sets `Vary: Accept-Encoding` when it actually
///   compresses the response, skipping it below its own size threshold
///   (e.g. `/health`'s tiny body, or a short 404 error envelope). go's Echo
///   `middleware.Gzip()` sets it unconditionally on every response it
///   wraps, since the response is *negotiable* on Accept-Encoding
///   regardless of whether this particular reply happened to compress.
///
/// Applied as the outermost layer (after `CompressionLayer`, which is
/// otherwise the outermost middleware in `router.rs`) so it runs on the
/// final response the client sees.
pub async fn normalize_vary_header_casing(request: Request, next: Next) -> Response {
    // OPTIONS preflight responses are fully handled by `cors::cors_layer`,
    // which already builds go's exact preflight `Vary` set (`Origin`,
    // `Access-Control-Request-Method`, `Access-Control-Request-Headers` --
    // no `Accept-Encoding`, since go's gzip middleware never wraps a
    // preflight's empty 204 body). Leave it untouched.
    let is_options = request.method() == axum::http::Method::OPTIONS;
    let mut response = next.run(request).await;
    if is_options {
        return response;
    }
    let headers = response.headers_mut();
    let mut values: Vec<axum::http::HeaderValue> = headers
        .get_all(axum::http::header::VARY)
        .iter()
        .map(|v| {
            if v.as_bytes().eq_ignore_ascii_case(b"accept-encoding") {
                axum::http::HeaderValue::from_static("Accept-Encoding")
            } else {
                v.clone()
            }
        })
        .collect();
    if !values
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"accept-encoding"))
    {
        values.push(axum::http::HeaderValue::from_static("Accept-Encoding"));
    }
    headers.remove(axum::http::header::VARY);
    for v in values {
        headers.append(axum::http::header::VARY, v);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    struct TestData {
        value: u64,
    }

    #[test]
    fn negotiate_defaults_to_json() {
        let format = None;
        assert_eq!(negotiate_format(format).unwrap(), ResponseFormat::Json);
    }

    #[test]
    fn negotiate_json_explicit() {
        let format = Some(&b"json"[..]);
        assert_eq!(negotiate_format(format).unwrap(), ResponseFormat::Json);
    }

    #[test]
    fn negotiate_msgpack() {
        let format = Some(&b"msgpack"[..]);
        assert_eq!(negotiate_format(format).unwrap(), ResponseFormat::Msgpack);
    }

    #[test]
    fn negotiate_msgp() {
        let format = Some(&b"msgp"[..]);
        assert_eq!(negotiate_format(format).unwrap(), ResponseFormat::Msgpack);
    }

    #[test]
    fn negotiate_invalid_returns_err() {
        let format = Some(&b"xml"[..]);
        assert!(negotiate_format(format).is_err());
    }

    #[test]
    fn negotiate_msgpack_uppercase_matches_go_case_insensitivity() {
        // go's getCodecHandle lowercases the format value before matching
        // (`strings.ToLower`), so "MSGPACK" must be accepted too.
        let format = Some(&b"MSGPACK"[..]);
        assert_eq!(negotiate_format(format).unwrap(), ResponseFormat::Msgpack);
    }

    #[test]
    fn negotiate_json_mixed_case_accepted() {
        let format = Some(&b"Json"[..]);
        assert_eq!(negotiate_format(format).unwrap(), ResponseFormat::Json);
    }

    #[tokio::test]
    async fn negotiate_invalid_error_message_matches_go() {
        // go's errFailedParsingFormatOption body text, not an echo of the
        // invalid value (verified live against go-algorand v4.6.0-stable).
        let format = Some(&b"xml"[..]);
        let err_response = *negotiate_format(format).unwrap_err();
        assert_eq!(err_response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(err_response.into_body(), 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["message"], "failed to parse the format option");
    }

    #[tokio::test]
    async fn encode_json_response() {
        let data = TestData { value: 42 };
        let resp = encode_response(&data, ResponseFormat::Json);
        assert_eq!(resp.status(), StatusCode::OK);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["value"], 42);
    }

    #[tokio::test]
    async fn encode_msgpack_response() {
        let data = TestData { value: 42 };
        let resp = encode_response(&data, ResponseFormat::Msgpack);
        assert_eq!(resp.status(), StatusCode::OK);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let decoded: TestData = rmp_serde::from_slice(&body).unwrap();
        assert_eq!(decoded.value, 42);
    }
}
