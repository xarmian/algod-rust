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

//! API token authentication middleware.
//!
//! go-algorand uses a 64-character hex token stored in `algod.token`. Requests
//! must include this token in the `X-Algo-API-Token` header or as a
//! `Authorization: Bearer <token>` fallback. Some endpoints (`/health`,
//! `/versions`, `/genesis`, `/ready`, `/swagger.json`) are exempt from auth
//! by being placed on a separate router without this middleware.
//!
//! Token comparison uses constant-time equality to prevent timing attacks.

use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use subtle::ConstantTimeEq;

/// HTTP header name for the API authentication token.
pub const API_TOKEN_HEADER: &str = "X-Algo-API-Token";

/// HTTP Authorization header name (fallback).
const AUTHORIZATION_HEADER: &str = "Authorization";

/// Length of a valid API token in hex characters.
pub const API_TOKEN_HEX_LEN: usize = 64;

/// Error message matching go-algorand's `InvalidTokenMessage`.
const INVALID_TOKEN_MESSAGE: &str = "Invalid API Token";

/// Axum middleware that validates the API token.
///
/// This function is designed to be used with `axum::middleware::from_fn_with_state`:
///
/// ```ignore
/// use axum::middleware;
/// let layer = middleware::from_fn_with_state(
///     token_string,
///     require_token,
/// );
/// ```
///
/// The middleware checks (in order, matching go-algorand):
/// 1. The `X-Algo-API-Token` header
/// 2. The `Authorization: Bearer <token>` header (fallback)
///
/// OPTIONS requests are always allowed through without auth (matching go-algorand).
///
/// The state is the set of *acceptable* tokens: a request is authorized if the
/// provided token matches any of them (constant-time). go-algorand's `MakeAuth`
/// takes a token list the same way — public/authenticated routes are wired with
/// `[adminToken, apiToken]` (the admin token is accepted everywhere) and admin
/// routes with `[adminToken]` only
/// (`daemon/algod/api/server/router.go:83,96`).
pub async fn require_token(
    axum::extract::State(accepted_tokens): axum::extract::State<Vec<String>>,
    request: Request,
    next: Next,
) -> Response {
    // OPTIONS responses never require auth (matching go-algorand)
    if request.method() == axum::http::Method::OPTIONS {
        return next.run(request).await;
    }

    if has_token(request.headers(), &accepted_tokens) {
        next.run(request).await
    } else {
        crate::error::error_response(StatusCode::UNAUTHORIZED, INVALID_TOKEN_MESSAGE)
    }
}

/// Whether the request carries one of `accepted`.
fn has_token(headers: &HeaderMap, accepted: &[String]) -> bool {
    // Only an absent or an empty header makes the next one count, as in go.
    let header = |name| headers.get(name).map_or(&b""[..], |v| v.as_bytes());
    let mut provided = header(API_TOKEN_HEADER);
    if provided.is_empty() {
        let value = header(AUTHORIZATION_HEADER);
        if let Some(space) = value.iter().position(|&b| b == b' ') {
            if value[..space].eq_ignore_ascii_case(b"Bearer") {
                provided = &value[space + 1..];
            }
        }
    }

    // Constant-time comparison against every acceptable token to prevent timing
    // side-channels. We OR the per-token results and check once at the end so
    // the matched token's position isn't observable. `ct_eq` on byte slices
    // already handles unequal lengths in constant time.
    let mut matched = subtle::Choice::from(0u8);
    for token in accepted {
        matched |= provided.ct_eq(token.as_bytes());
    }
    matched.into()
}

/// Generate a new random 64-character hex API token.
///
/// Uses `rand::rng()` which is backed by the ChaCha12 CSPRNG,
/// making the output suitable for cryptographic token generation.
pub fn generate_token() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_has_correct_length() {
        let token = generate_token();
        assert_eq!(token.len(), API_TOKEN_HEX_LEN);
        // Should be valid hex
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generated_tokens_are_unique() {
        let t1 = generate_token();
        let t2 = generate_token();
        assert_ne!(t1, t2);
    }

    /// The table of go's `TestAuth`. Its token in the path is for the pprof
    /// routes of the Go runtime, which this node does not have.
    #[tokio::test]
    async fn requests_are_authorized_as_in_go() {
        use axum::body::{to_bytes, Body};
        use tower::ServiceExt;

        let tokens = vec!["token1".to_string(), "token2".to_string()];
        let app = axum::Router::new()
            .route("/", axum::routing::any(|| async { "in" }))
            .layer(axum::middleware::from_fn_with_state(tokens, require_token));
        let (own, bearer) = (API_TOKEN_HEADER, AUTHORIZATION_HEADER);
        for (method, headers, authorized) in [
            ("GET", &[(own, "token1")][..], true),
            ("GET", &[(own, "token2")], true),
            ("GET", &[(bearer, "Bearer token1")], true),
            ("GET", &[(bearer, "Bearer token2")], true),
            ("GET", &[(bearer, "bEARER token2")], true),
            ("GET", &[(own, "invalid_token")], false),
            ("GET", &[(bearer, "Bearer invalid_token")], false),
            ("GET", &[(bearer, "Bearer  token1")], false),
            ("GET", &[(bearer, "token1")], false),
            ("GET", &[(bearer, "Basic token1")], false),
            ("GET", &[(own, "invalid"), (bearer, "Bearer token1")], false),
            ("GET", &[(own, ""), (bearer, "Bearer token1")], true),
            ("GET", &[], false),
            ("POST", &[], false),
            ("OPTIONS", &[(own, "invalid_token")], true),
            ("OPTIONS", &[(bearer, "Bearer invalid_token")], true),
        ] {
            let mut request = Request::builder().method(method).uri("/");
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Body::empty()).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1000).await.unwrap();
            let expected: (_, &[u8]) = match authorized {
                true => (StatusCode::OK, b"in"),
                false => (
                    StatusCode::UNAUTHORIZED,
                    b"{\"message\":\"Invalid API Token\"}\n",
                ),
            };
            assert_eq!((status, &body[..]), expected, "{method} {headers:?}");
        }
    }

    #[test]
    fn invalid_token_message_matches_go_algorand() {
        assert_eq!(INVALID_TOKEN_MESSAGE, "Invalid API Token");
    }
}
