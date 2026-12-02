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

//! Router construction for the Algorand REST API.
//!
//! Builds the axum `Router` with all endpoint handlers, separating
//! public (no-auth) routes from authenticated routes that require
//! API token validation.

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::CompressionLevel;

use crate::auth;
use crate::error_envelope::{json_envelope_layer, unmatched_route_fallback};
use crate::handlers;
use crate::node::NodeInterface;
use crate::source_header::source_header_layer;

/// Token configuration for the API router.
///
/// Separates public (algod.token) and admin (algod.admin.token) tiers,
/// matching go-algorand's dual-token authentication model.
#[derive(Debug, Clone)]
pub struct TokenConfig {
    /// The public API token (from `algod.token`).
    /// Required for standard v2 endpoints.
    pub api_token: String,

    /// The admin API token (from `algod.admin.token`).
    /// Required for admin-only endpoints (shutdown, catchup management, etc.).
    pub admin_token: String,

    /// Whether the Experimental API is enabled.
    ///
    /// When true, experimental endpoints are registered in the router.
    /// Mirrors go-algorand's `Config().EnableExperimentalAPI`.
    pub enable_experimental_api: bool,

    /// Turns off authentication for public (non-admin) API endpoints.
    /// Mirrors go-algorand's `config.Local.DisableAPIAuth` (issue #748).
    ///
    /// Scope matches go exactly: only the public/authenticated and
    /// follower-mode data tiers skip the token check when this is set —
    /// admin-tier routes (shutdown, catchup management, participation key
    /// management, peer listing) always require the admin token
    /// regardless, since `DisableAPIAuth`'s own doc comment
    /// (`config/localTemplate.go:649`) scopes it to "public (non-admin)"
    /// endpoints.
    pub disable_api_auth: bool,

    /// `config.json`'s `EnablePrivateNetworkAccessHeader` (issue #751).
    /// Mirrors go-algorand's `Config().EnablePrivateNetworkAccessHeader`,
    /// which adds `Access-Control-Allow-Private-Network: true` to a CORS
    /// preflight response that asked for it.
    pub enable_private_network_access_header: bool,
}

/// Maximum request body size accepted by the public-API tier (issue #953).
///
/// Mirrors go-algorand's `server.MaxRequestBodyBytes` (`"10MB"`,
/// `../go-algorand/daemon/algod/api/server/router.go:56`), parsed by
/// echo/gommon's binary (1024-based) unit convention — `10 * 1024 * 1024`,
/// not the decimal `10_000_000` a literal SI reading of "MB" might suggest.
/// Applied only to the `authenticated`/`data`/`experimental` route groups
/// below (go's `publicMiddleware`), matching go exactly: the no-auth
/// `public` group and the admin-token-only `admin` group are deliberately
/// left unbounded, since go's `common.Routes`/`adminMiddleware`
/// registrations never include `middleware.BodyLimit` either
/// (`router.go:131-146` — only `nppublic`/`ppublic`/`data`/`experimental`
/// get `publicMiddleware`).
pub const MAX_REQUEST_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Build the complete API router.
///
/// The router is split into three layers:
/// - **Public routes**: `/health`, `/ready`, `/versions`, `/genesis`,
///   `/swagger.json` -- these do not require API token authentication.
/// - **Authenticated routes**: `/v2/...` endpoints that require a valid
///   public API token (`algod.token`) in `X-Algo-API-Token` header or
///   `Authorization: Bearer <token>`.
/// - **Admin routes**: endpoints that require the admin token
///   (`algod.admin.token`). Reserved for future admin endpoints.
/// - **Data routes**: the follower-mode `/v2/ledger/sync` endpoints, registered
///   only when the node is in follower mode and guarded by the public API token
///   (matching go-algorand's `data.RegisterHandlers` under `EnableFollowMode`).
pub fn build_router<N: NodeInterface>(node: Arc<N>, tokens: TokenConfig) -> Router {
    // The data API (`/v2/ledger/sync`) is only exposed in follower mode, matching
    // go-algorand's conditional `data.RegisterHandlers` under `EnableFollowMode`.
    let follower_mode = node.is_follower_mode();

    // Public routes (no auth required)
    let public = Router::new()
        .route("/health", get(handlers::health::<N>))
        .route("/ready", get(handlers::ready::<N>))
        .route("/versions", get(handlers::versions::<N>))
        .route("/genesis", get(handlers::genesis::<N>))
        .route("/swagger.json", get(handlers::swagger_json))
        // Prometheus text exposition (issue #473). Public, like
        // go-algorand's `/metrics`: it carries counters only, and every
        // off-the-shelf scraper expects an unauthenticated endpoint.
        .route("/metrics", get(handlers::metrics::<N>))
        // `MaxRequestBodyBytes` (issue #953) doesn't apply here either —
        // go's `common.Routes` are registered with no middleware at all
        // (router.go:131). Every route above is GET-only today so this is
        // currently a no-op, but it keeps this group's stated "unbounded"
        // contract true rather than silently depending on axum's implicit
        // 2MB default if a body-consuming route is ever added here.
        .layer(DefaultBodyLimit::disable());

    // Authenticated routes (public API token required)
    let authenticated = Router::new()
        .route("/v2/status", get(handlers::get_status::<N>))
        .route(
            "/v2/status/wait-for-block-after/{round}",
            get(handlers::wait_for_block::<N>),
        )
        .route(
            "/v2/transactions/params",
            get(handlers::transaction_params::<N>),
        )
        .route(
            "/v2/accounts/{address}",
            get(handlers::account_information::<N>),
        )
        .route(
            "/v2/accounts/{address}/assets/{asset-id}",
            get(handlers::account_asset_information::<N>),
        )
        // go-algorand v4.6.0-stable (PR #6559) moved this endpoint out of
        // the experimental route group into the always-registered
        // nonparticipating/public group (`daemon/algod/api/server/v2/
        // generated/nonparticipating/public/routes.go`), unconditionally
        // serving it regardless of `EnableExperimentalAPI` — see issue #506.
        .route(
            "/v2/accounts/{address}/assets",
            get(handlers::account_assets_information::<N>),
        )
        .route(
            "/v2/accounts/{address}/applications/{application-id}",
            get(handlers::account_application_information::<N>),
        )
        // New in go-algorand v4.6.0-stable (PR #6552) — registered in the
        // always-available nonparticipating/public group, mirroring where
        // the analogous `/assets` pagination endpoint now lives (#506).
        // See issue #505.
        .route(
            "/v2/accounts/{address}/applications",
            get(handlers::account_applications_information::<N>),
        )
        .route(
            "/v2/applications/{application-id}",
            get(handlers::get_application_by_id::<N>),
        )
        .route("/v2/assets/{asset-id}", get(handlers::get_asset_by_id::<N>))
        .route(
            "/v2/applications/{application-id}/box",
            get(handlers::get_application_box_by_name::<N>),
        )
        .route(
            "/v2/applications/{application-id}/boxes",
            get(handlers::get_application_boxes::<N>),
        )
        .route("/v2/blocks/{round}", get(handlers::get_block::<N>))
        .route(
            "/v2/blocks/{round}/hash",
            get(handlers::get_block_hash::<N>),
        )
        .route(
            "/v2/blocks/{round}/txids",
            get(handlers::get_block_txids::<N>),
        )
        .route(
            "/v2/blocks/{round}/logs",
            get(handlers::get_block_logs::<N>),
        )
        .route("/v2/transactions", post(handlers::raw_transaction::<N>))
        .route(
            "/v2/transactions/simulate",
            post(handlers::simulate_transaction::<N>),
        )
        .route(
            "/v2/transactions/pending",
            get(handlers::get_pending_transactions::<N>),
        )
        .route(
            "/v2/transactions/pending/{txid}",
            get(handlers::pending_transaction_information::<N>),
        )
        .route(
            "/v2/accounts/{address}/transactions/pending",
            get(handlers::get_pending_transactions_by_address::<N>),
        )
        .route(
            "/v2/blocks/{round}/transactions/{txid}/proof",
            get(handlers::get_transaction_proof::<N>),
        )
        .route(
            "/v2/blocks/{round}/lightheader/proof",
            get(handlers::get_light_block_header_proof::<N>),
        )
        .route("/v2/ledger/supply", get(handlers::get_supply::<N>))
        .route(
            "/v2/stateproofs/{round}",
            get(handlers::get_state_proof::<N>),
        )
        .route("/v2/deltas/{round}", get(handlers::get_state_delta::<N>))
        .route(
            "/v2/deltas/txn/group/{id}",
            get(handlers::get_txn_group_delta::<N>),
        )
        .route(
            "/v2/deltas/{round}/txn/group",
            get(handlers::get_txn_group_deltas_for_round::<N>),
        )
        .route("/v2/teal/compile", post(handlers::teal_compile::<N>))
        .route(
            "/v2/teal/disassemble",
            post(handlers::teal_disassemble::<N>),
        )
        // Consensus-participation metrics as JSON (issue #473). Guarded by
        // the public token like the rest of `/v2`; the static `status`
        // segment takes priority over the admin group's
        // `/v2/participation/:participation-id`, which only matches
        // participation IDs.
        .route(
            "/v2/participation/status",
            get(handlers::get_participation_status::<N>),
        )
        .route(
            "/v2/devmode/blocks/offset",
            get(handlers::get_block_timestamp_offset::<N>),
        )
        .route(
            "/v2/devmode/blocks/offset/{offset}",
            post(handlers::set_block_timestamp_offset::<N>),
        );
    // `MaxRequestBodyBytes` (issue #953): applied unconditionally, exactly
    // like go's `publicMiddleware` — independent of `DisableAPIAuth`, which
    // only ever gates the *auth* layer below, not the body-size limit.
    let authenticated = authenticated.layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES));
    // Authenticated routes accept either the admin or the public token,
    // matching go-algorand's `[adminToken, apiToken]` public middleware
    // (router.go:96) — the admin token is valid everywhere. Skipped
    // entirely when `DisableAPIAuth` is set (issue #748) — admin-tier
    // routes below are unaffected and always stay authenticated.
    let authenticated = if tokens.disable_api_auth {
        authenticated
    } else {
        authenticated.layer(middleware::from_fn_with_state(
            vec![tokens.admin_token.clone(), tokens.api_token.clone()],
            auth::require_token,
        ))
    };

    // Admin routes (admin API token required)
    let admin = Router::new()
        .route(
            "/v2/catchup/{catchpoint}",
            post(handlers::start_catchup::<N>).delete(handlers::abort_catchup::<N>),
        )
        .route("/v2/shutdown", post(handlers::shutdown_node::<N>))
        // Canonical route (go-algorand PR #6674); the deprecated
        // `/v2/shutdown` above delegates to the same stub handler, mirroring
        // go's `ShutdownNode` -> `ShutdownNode2` relationship.
        .route("/v2/node/shutdown", post(handlers::shutdown_node::<N>))
        // go-algorand PR #6674 tags `GetPeers` `private` only (no
        // `nonparticipating`/`participating` split), so — like
        // `/v2/shutdown` and `/v2/catchup/*` above — it's registered with
        // `adminMiddleware` (router.go:144/146), i.e. this repo's admin
        // group: the admin token only, not the public API token. Peer
        // network topology is operationally sensitive info, matching go's
        // own access tier for this endpoint.
        .route("/v2/node/peers", get(handlers::get_peers::<N>))
        .route(
            "/debug/settings/pprof",
            get(handlers::get_debug_settings_prof::<N>).put(handlers::put_debug_settings_prof::<N>),
        )
        .route("/debug/settings/config", get(handlers::get_config::<N>))
        .route(
            "/v2/participation",
            get(handlers::get_participation_keys::<N>).post(handlers::add_participation_key::<N>),
        )
        .route(
            "/v2/participation/generate/{address}",
            post(handlers::generate_participation_keys::<N>),
        )
        .route(
            "/v2/participation/{participation-id}",
            get(handlers::get_participation_key_by_id::<N>)
                .delete(handlers::delete_participation_key_by_id::<N>)
                .post(handlers::append_keys::<N>),
        )
        // `MaxRequestBodyBytes` (issue #953) deliberately does *not* apply
        // here — go's admin tier (`adminMiddleware`, router.go:144/146)
        // never gets `publicMiddleware`'s `BodyLimit`, so
        // `/v2/participation`'s `add_participation_key`/`append_keys` and
        // `/debug/settings/pprof`'s `put_debug_settings_prof` stay
        // unbounded, matching go's `TestRouterRequestBody` (a >
        // `MaxRequestBodyBytes` admin POST still succeeds). Explicitly
        // disables axum's own implicit 2MB `DefaultBodyLimit` (applied to
        // every `Bytes`/`Json`-consuming handler when no layer overrides
        // it) rather than silently inheriting a narrower, go-mismatched
        // cap here.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            // Admin routes require the admin token only (go router.go:83).
            vec![tokens.admin_token.clone()],
            auth::require_token,
        ));

    // Merge all route groups
    let mut router = public.merge(authenticated).merge(admin);

    // Data API routes (follower mode only), guarded by the public API token —
    // matches go-algorand, where `data.RegisterHandlers` is wired with the
    // public middleware and only when `EnableFollowMode` is set (router.go).
    if follower_mode {
        let data = Router::new()
            .route(
                "/v2/ledger/sync",
                get(handlers::get_sync_round::<N>).delete(handlers::unset_sync_round::<N>),
            )
            .route(
                "/v2/ledger/sync/{round}",
                post(handlers::set_sync_round::<N>),
            )
            .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES));
        // Data API uses the public middleware (admin token also valid),
        // skipped when `DisableAPIAuth` is set (issue #748) — same
        // "non-admin only" scope as the `authenticated` group above.
        let data = if tokens.disable_api_auth {
            data
        } else {
            data.layer(middleware::from_fn_with_state(
                vec![tokens.admin_token.clone(), tokens.api_token.clone()],
                auth::require_token,
            ))
        };
        router = router.merge(data);
    }

    // Conditionally register experimental API routes (router-level gating).
    // Handlers also check enable_experimental_api() as a belt-and-suspenders safety net.
    if tokens.enable_experimental_api {
        let experimental = Router::new()
            .route("/v2/experimental", get(handlers::experimental_check::<N>))
            .route(
                "/v2/transactions/async",
                post(handlers::raw_transaction_async::<N>),
            )
            .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES));
        // Experimental routes use the public middleware (admin token also
        // valid), skipped when `DisableAPIAuth` is set — same scope note
        // as above.
        let experimental = if tokens.disable_api_auth {
            experimental
        } else {
            experimental.layer(middleware::from_fn_with_state(
                vec![tokens.admin_token.clone(), tokens.api_token.clone()],
                auth::require_token,
            ))
        };
        router = router.merge(experimental);
    }

    // Set explicitly on the fully-merged router so an unmatched path is
    // reached without passing through any sub-router's auth layer (each of
    // which was itself `.layer()`-wrapped before merging, so an implicit
    // fallback inherited from any one of them would otherwise gate a
    // genuinely-unmatched path behind that tier's specific token) — matching
    // go-algorand, where routing determines there is no match (and therefore
    // no middleware chain to run) before any auth check (issue #129).
    router = router.fallback(unmatched_route_fallback);

    // Outermost layer: guarantees every error response — including axum's
    // default extractor-rejection bodies, which never reach a handler — is
    // go-algorand's JSON `{"message": "..."}"` envelope. See
    // `error_envelope` for the full rationale.
    router = router.layer(middleware::from_fn(json_envelope_layer));

    // Every JSON response (success or error) must carry go's trailing `\n`
    // byte (`encoding/json`'s `Encoder.Encode`, which Echo's `ctx.JSON` uses
    // — unlike `json.Marshal`, it always appends a newline after the value).
    // Verified live against go-algorand v4.6.0-stable: this is a systemic,
    // one-byte gap present on effectively every JSON endpoint, not something
    // specific to any one handler — see `format::json_trailing_newline_layer`.
    // Applied after `json_envelope_layer` so a rewritten error body also
    // gains the trailing newline.
    router = router.layer(middleware::from_fn(
        crate::format::json_trailing_newline_layer,
    ));

    // CORS, applied outermost so it wraps every route (including `/health`
    // and friends) and, critically, intercepts `OPTIONS` preflight requests
    // *before* any route/auth dispatch — matching go-algorand's
    // `middlewares.MakeCORS`, which Echo applies via a global `e.Use(...)`
    // ahead of any per-route middleware (`router.go:98`,
    // `lib/middlewares/cors.go`). Without this, no route registers `OPTIONS`
    // explicitly, so axum's own dispatch would 405 every preflight — quietly
    // breaking any browser-based client (a preflight failure means the
    // browser never sends the real request at all). See `crate::cors` for
    // why this is a hand-written middleware rather than
    // `tower_http::cors::CorsLayer`.
    let enable_private_network_access_header = tokens.enable_private_network_access_header;
    router = router.layer(middleware::from_fn(move |req, next| async move {
        crate::cors::cors_layer_with_options(req, next, enable_private_network_access_header).await
    }));

    // Response compression, outermost of all — matches go-algorand's
    // middleware order, where `middleware.Gzip()` is registered before CORS
    // (`router.go:110`, ahead of the CORS registration at `router.go:98`+),
    // so gzip wraps (and therefore compresses the final bytes of) every
    // other middleware's output. Only gzip: go's Echo `middleware.Gzip()`
    // never negotiates brotli/deflate/zstd, so restricting to gzip keeps the
    // `Content-Encoding` values a client can see identical to go's.
    router = router.layer(
        CompressionLayer::new()
            .gzip(true)
            .quality(CompressionLevel::Default),
    );

    // Rewrite Accept-Encoding before CompressionLayer negotiates, so a
    // request like `gzip;q=0` is seen as an unconditional `gzip` — matching
    // go's Echo Gzip middleware, which never parses quality values (issue
    // #460). Registered *after* (thus outer to, seeing the request first)
    // `CompressionLayer` — axum layers wrap outermost-last, so the most
    // recently added `.layer()` call sees the request before any layer
    // added earlier.
    router = router.layer(middleware::from_fn(
        crate::format::normalize_accept_encoding_for_gzip_substring_match,
    ));

    // Outermost of all: `tower_http::CompressionLayer` emits a lowercase
    // `Vary: accept-encoding` value; go emits `Vary: Accept-Encoding`. A
    // live comparison (issue #452) found this as a real byte-level header
    // mismatch, so normalize the casing after compression has already run.
    router = router.layer(middleware::from_fn(
        crate::format::normalize_vary_header_casing,
    ));

    // Absolute outermost layer: AGPL section 13 source-availability pointer
    // (issue #742). Added last so it wraps every other layer above,
    // including `cors_layer`'s short-circuited `OPTIONS` preflight response
    // and the unmatched-route fallback -- the header must be present on
    // every response unconditionally, matching the "offer cannot be
    // removed" obligation. It only appends a brand-new header name after
    // the inner layers have already produced their response, so it cannot
    // perturb any existing header value, order, or body (see
    // `source_header` module docs; `docs/LICENSING.md` records the
    // mechanism).
    router = router.layer(middleware::from_fn(source_header_layer));

    router.with_state(node)
}
