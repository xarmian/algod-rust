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

//! v1 REST handlers — ported from
//! `../go-algorand/daemon/kmd/api/v1/handlers.go` (v4.6.0-stable).
//!
//! Phase B / B5 lands the 8 wallet handlers; B6/B7/B8 will extend
//! this module with key, multisig, and sign routes by registering
//! more routes on the [`router`] returned here.
//!
//! ## Response envelope
//!
//! Every v1 success returns 200 with an `APIV1*Response` whose
//! embedded [`APIV1ResponseEnvelope`] is empty (default).  Every
//! failure returns the Go-mapped HTTP status (400 / 401 / 500) with
//! an envelope-only body: `{"error":true,"message":"<go text>"}` —
//! the message text mirrors what Go writes via `errorResponse(w,
//! status, err)` (`api/v1/handlers.go:44`), pulling text from the
//! named errors in `daemon/kmd/wallet/driver/sqlite_errors.go` and
//! the local sentinels in `api/v1/errors.go`.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;

use algo_kmd_api_types::common::{
    APIV1ResponseEnvelope, APIV1Wallet, APIV1WalletHandle, MultisigSig as WireMultisigSig,
};
use algo_kmd_api_types::requests::{
    APIV1DELETEKeyRequest, APIV1DELETEMultisigRequest, APIV1POSTKeyExportRequest,
    APIV1POSTKeyImportRequest, APIV1POSTKeyListRequest, APIV1POSTKeyRequest,
    APIV1POSTMasterKeyExportRequest, APIV1POSTMultisigExportRequest,
    APIV1POSTMultisigImportRequest, APIV1POSTMultisigListRequest,
    APIV1POSTMultisigProgramSignRequest, APIV1POSTMultisigTransactionSignRequest,
    APIV1POSTProgramSignRequest, APIV1POSTTransactionSignRequest, APIV1POSTWalletInfoRequest,
    APIV1POSTWalletInitRequest, APIV1POSTWalletReleaseRequest, APIV1POSTWalletRenameRequest,
    APIV1POSTWalletRenewRequest, APIV1POSTWalletRequest,
};
use algo_kmd_api_types::responses::{
    APIV1DELETEKeyResponse, APIV1DELETEMultisigResponse, APIV1GETWalletsResponse,
    APIV1POSTKeyExportResponse, APIV1POSTKeyImportResponse, APIV1POSTKeyListResponse,
    APIV1POSTKeyResponse, APIV1POSTMasterKeyExportResponse, APIV1POSTMultisigExportResponse,
    APIV1POSTMultisigImportResponse, APIV1POSTMultisigListResponse,
    APIV1POSTMultisigProgramSignResponse, APIV1POSTMultisigTransactionSignResponse,
    APIV1POSTProgramSignResponse, APIV1POSTTransactionSignResponse, APIV1POSTWalletInfoResponse,
    APIV1POSTWalletInitResponse, APIV1POSTWalletReleaseResponse, APIV1POSTWalletRenameResponse,
    APIV1POSTWalletRenewResponse, APIV1POSTWalletResponse,
};
use algo_types::{Address, MultisigSig, MultisigSubsig, Transaction};

use crate::error::Error;
use crate::session::SessionManager;
use crate::sqlite::WalletMetadata;
use crate::wallet::WalletDriver;

/// SQLite driver's `wallet.Metadata.SupportsMnemonicUX` — hard-coded
/// `false` (`daemon/kmd/wallet/driver/sqlite.go:50`).
const SQLITE_SUPPORTS_MNEMONIC_UX: bool = false;
/// SQLite driver's `wallet.Metadata.DriverName` — always `"sqlite"`.
const SQLITE_WALLET_DRIVER_NAME: &str = crate::sqlite::SQLITE_WALLET_DRIVER_NAME;
/// SQLite driver's `wallet.Metadata.SupportedTransactions` — hard-
/// coded `[]protocol.TxType{PaymentTx, KeyRegistrationTx}` at
/// `daemon/kmd/wallet/driver/sqlite.go:54`.  Strings are the on-wire
/// tags from `protocol/txntype.go`.
const SQLITE_SUPPORTED_TXS: &[&str] = &["pay", "keyreg"];

/// `walletIDBytes = 16` (`daemon/kmd/wallet/wallet.go:29`).  We emit
/// a 32-char lowercase-hex ID by encoding 16 random bytes.
const WALLET_ID_BYTES: usize = 16;

/// Shared state injected into every v1 handler.  Cheap to clone —
/// the underlying driver / session manager / token live inside `Arc`.
#[derive(Clone)]
pub struct AppState {
    pub session_manager: Arc<SessionManager>,
    pub wallet_driver: Arc<WalletDriver>,
}

/// Build the v1 router.  Caller (`server.rs`) nests this under
/// `/v1` after stacking the bearer-token auth middleware on top.
pub fn router(state: AppState) -> Router {
    Router::new()
        // Wallet routes (B5)
        .route("/wallets", axum::routing::get(get_wallets))
        .route("/wallet", post(post_wallet))
        .route("/wallet/init", post(post_wallet_init))
        .route("/wallet/release", post(post_wallet_release))
        .route("/wallet/renew", post(post_wallet_renew))
        .route("/wallet/rename", post(post_wallet_rename))
        .route("/wallet/info", post(post_wallet_info))
        .route("/master-key/export", post(post_master_key_export))
        // Key routes (B6)
        .route("/key", post(post_key).delete(delete_key))
        .route("/key/list", post(post_key_list))
        .route("/key/import", post(post_key_import))
        .route("/key/export", post(post_key_export))
        // Multisig routes (B7) — sign / signprogram land in B8
        .route("/multisig", axum::routing::delete(delete_multisig))
        .route("/multisig/list", post(post_multisig_list))
        .route("/multisig/import", post(post_multisig_import))
        .route("/multisig/export", post(post_multisig_export))
        // Sign routes (B8)
        .route("/transaction/sign", post(post_transaction_sign))
        .route("/program/sign", post(post_program_sign))
        .route("/multisig/sign", post(post_multisig_sign))
        .route("/multisig/signprogram", post(post_multisig_signprogram))
        .with_state(state)
}

// ---------------------------------------------------------------- error mapping

/// Map an [`Error`] to the HTTP status code + user-readable message
/// Go would emit via `errorResponse(w, status, err)` for the same
/// underlying condition.
///
/// Sources:
/// - `daemon/kmd/wallet/driver/sqlite_errors.go` (`errWrongPassword`
///   etc. — `"wrong password"` is `errDecrypt.Error()` at sqlite_
///   errors.go:21).
/// - `daemon/kmd/session/auth.go` ("invalid wallet handle id" etc.).
/// - `daemon/kmd/api/v1/errors.go` (`errCouldNotDecode`).
/// - `daemon/kmd/api/v1/handlers.go` per-handler status choices —
///   400 for "bad request"-ish errors (driver/wallet not found,
///   wrong password on rename, etc.), 401 for handle-token / wallet-
///   init password failures, 500 for genuine internal failures.
///
/// The status mapping reflects each call site in Go.  Callers that
/// need a different status for the same `Error` value override it
/// (e.g. wallet-init's wrong-password is 401, but
/// master-key-export's wrong-password is 400 — matching Go at lines
/// 245 and 354 of `handlers.go`).
pub fn status_for_error(err: &Error) -> StatusCode {
    match err {
        // 401 — wallet-handle auth failures.
        Error::WalletHandleInvalid | Error::WalletHandleExpired => StatusCode::UNAUTHORIZED,
        // 400 — request-shape or driver/lookup failures.
        Error::WalletNotFound
        | Error::IdConflict
        | Error::SameName
        | Error::SameId
        | Error::WalletExists(_)
        | Error::NameTooLong
        | Error::IdTooLong
        | Error::WrongDriver
        | Error::WrongDriverVersion
        | Error::MultisigInvalid
        | Error::MultisigNotFound
        | Error::MultisigUnknownVersion
        | Error::MultisigInvalidThreshold
        | Error::KeyExists
        | Error::KeyNotFound
        | Error::ApiTokenTooShort
        | Error::ApiTokenTooLong
        | Error::AlreadyRunning
        | Error::DataDirMissing(_) => StatusCode::BAD_REQUEST,
        // 400 — password / decrypt failures default to "bad request"
        // (matches Go at `wallet.go`/`sqlite.go` callers that hand
        // these to `errorResponse(... http.StatusBadRequest, err)`).
        // Init-wallet's caller overrides this to 401 explicitly.
        Error::Decrypt | Error::TypeMismatch | Error::DeriveKey | Error::Tampering => {
            StatusCode::BAD_REQUEST
        }
        // 500 — genuine internal failures.
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Human-readable message body.  We use `err.to_string()` directly —
/// every variant's `#[error("...")]` was chosen to match Go's
/// `err.Error()` string when surfaced over the API.  See the variant
/// docstrings in [`crate::error`] for the per-error mapping.
pub fn error_message(err: &Error) -> String {
    err.to_string()
}

/// Build the standard error response: `{"error":true,"message":...}`
/// with the supplied status code.  Mirrors `errorResponse` in Go.
fn err_response(status: StatusCode, message: impl Into<String>) -> Response {
    let body = APIV1ResponseEnvelope {
        error: true,
        message: message.into(),
    };
    // The body shape matches Go exactly (a bare envelope, no nested
    // object), written as `protocol.EncodeJSON` writes it.
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        encode_json(&body),
    )
        .into_response()
}

/// go's `protocol.EncodeJSON`, which every kmd response goes through: indented
/// by two spaces with the keys of every object sorted (go-codec `Canonical`).
/// `serde_json`'s `Value` keeps its objects in key order (the workspace does not
/// enable `preserve_order`), so a round trip through it sorts them.
pub(crate) fn encode_json<T: serde::Serialize>(body: &T) -> String {
    let value = serde_json::to_value(body).expect("response always serializes");
    serde_json::to_string_pretty(&value).expect("a JSON value always prints")
}

/// Decode an incoming JSON body, returning Go's `errCouldNotDecode`
/// 400 on parse failure.  Used by every POST handler — Go has the
/// same boilerplate (`json.NewDecoder(r.Body).Decode(&req)` →
/// `errorResponse(w, StatusBadRequest, errCouldNotDecode)`).
#[allow(clippy::result_large_err)] // the error is the HTTP response itself, built only on the error path
async fn decode_body<T>(req: axum::extract::Request) -> Result<T, Response>
where
    T: serde::de::DeserializeOwned,
{
    let bytes = match axum::body::to_bytes(req.into_body(), usize::MAX).await {
        Ok(b) => b,
        Err(_) => return Err(err_response(StatusCode::BAD_REQUEST, ERR_COULD_NOT_DECODE)),
    };
    // Go's `json.NewDecoder(r.Body).Decode(&req)` returns `io.EOF`
    // on an empty body, which the v1 handlers translate to
    // `errCouldNotDecode` → 400.  We mirror that — refusing to
    // silently accept a default-valued request lets clients catch
    // missing-content-type / unsent-body bugs early.
    if bytes.is_empty() {
        return Err(err_response(StatusCode::BAD_REQUEST, ERR_COULD_NOT_DECODE));
    }
    match serde_json::from_slice::<T>(&bytes) {
        Ok(req) => Ok(req),
        Err(_) => Err(err_response(StatusCode::BAD_REQUEST, ERR_COULD_NOT_DECODE)),
    }
}

/// `errCouldNotDecode = "could not decode request body"`
/// (`api/v1/errors.go:23`).
const ERR_COULD_NOT_DECODE: &str = "could not decode request body";

/// `errCouldNotDecodeAddress = "could not decode address"`
/// (`api/v1/errors.go:24`).  Returned for any unparseable
/// base32-with-checksum address string.
const ERR_COULD_NOT_DECODE_ADDRESS: &str = "could not decode address";

/// `errCouldNotDecodeTx = "could not decode transaction"`
/// (`api/v1/errors.go:25`).  Returned when the base64-msgpack
/// `transaction` field on the sign / multisig-sign requests
/// can't be deserialized to a [`Transaction`].
const ERR_COULD_NOT_DECODE_TX: &str = "could not decode transaction";

/// Parse an Algorand checksum-address string into its 32-byte form.
/// On any parse error, returns Go's `errCouldNotDecodeAddress` 400
/// envelope (mirrors `basics.UnmarshalChecksumAddress` failures at
/// the v1 handler call sites — handlers.go:615, :724).
// `Response` is a fat enum, but it's the natural error type here —
// every caller propagates it to the client.  Boxing it would just
// add an allocation on the error path without changing the shape
// we hand back to axum.
#[allow(clippy::result_large_err)]
fn parse_address(s: &str) -> Result<[u8; 32], Response> {
    Address::from_algorand_string(s)
        .map(|a| a.0)
        .map_err(|_| err_response(StatusCode::BAD_REQUEST, ERR_COULD_NOT_DECODE_ADDRESS))
}

/// Encode a 32-byte public key as an Algorand checksum-address
/// string. Mirrors Go's `basics.Address(...).GetUserAddress()`.
fn encode_address(pk: &[u8; 32]) -> String {
    Address(*pk).to_algorand_string()
}

// ---------------------------------------------------------------- helpers

fn api_wallet_from_metadata(m: &WalletMetadata) -> APIV1Wallet {
    APIV1Wallet {
        id: String::from_utf8_lossy(&m.id).into_owned(),
        name: String::from_utf8_lossy(&m.name).into_owned(),
        driver_name: m.driver_name.clone(),
        driver_version: m.driver_version,
        supports_mnemonic_ux: SQLITE_SUPPORTS_MNEMONIC_UX,
        supported_transactions: SQLITE_SUPPORTED_TXS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    }
}

/// Generate a fresh 32-char lowercase-hex wallet ID.  Matches
/// `wallet.GenerateWalletID` (`daemon/kmd/wallet/wallet.go:75`).
fn generate_wallet_id() -> Result<String, Error> {
    use rand::TryRng;
    let mut bytes = [0u8; WALLET_ID_BYTES];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::RandBytes)?;
    let mut s = String::with_capacity(WALLET_ID_BYTES * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(s)
}

/// Run a synchronous closure on a blocking worker.  SQLite + scrypt
/// are CPU-bound and would otherwise stall the tokio runtime if
/// invoked directly from a handler.
#[allow(clippy::result_large_err)] // the error is the HTTP response itself, built only on the error path
async fn blocking<T, F>(f: F) -> Result<T, Response>
where
    F: FnOnce() -> Result<T, Error> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(t)) => Ok(t),
        Ok(Err(e)) => {
            let status = status_for_error(&e);
            Err(err_response(status, error_message(&e)))
        }
        Err(join_err) => Err(err_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("worker panicked: {join_err}"),
        )),
    }
}

/// Like [`blocking`] but with a caller-supplied status code override
/// (used by init-wallet, which converts a `Decrypt` error from a
/// password check into 401 instead of the default 400).
#[allow(clippy::result_large_err)] // the error is the HTTP response itself, built only on the error path
async fn blocking_with_status<T, F>(f: F, error_status: StatusCode) -> Result<T, Response>
where
    F: FnOnce() -> Result<T, Error> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(t)) => Ok(t),
        Ok(Err(e)) => Err(err_response(error_status, error_message(&e))),
        Err(join_err) => Err(err_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("worker panicked: {join_err}"),
        )),
    }
}

fn ok_json<T: serde::Serialize>(body: T) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        encode_json(&body),
    )
        .into_response()
}

// ---------------------------------------------------------------- handlers

/// `GET /v1/wallets` — list all wallet metadatas.  Mirrors
/// `getWalletsHandler` (handlers.go:88).
async fn get_wallets(State(state): State<AppState>) -> Response {
    let driver = state.wallet_driver.clone();
    let metadatas = match blocking(move || driver.list_wallet_metadatas()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let wallets = metadatas.iter().map(api_wallet_from_metadata).collect();
    ok_json(APIV1GETWalletsResponse {
        envelope: APIV1ResponseEnvelope::default(),
        wallets,
    })
}

/// `POST /v1/wallet` — create wallet.  Mirrors `postWalletHandler`
/// (handlers.go:128).
async fn post_wallet(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTWalletRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // We support exactly the SQLite driver — any other name (or an
    // empty name) is rejected with Go's `"unknown wallet driver"`
    // (`daemon/kmd/wallet/driver/driver.go:62`).  Go's registry
    // lookup `walletDrivers[req.WalletDriverName]` returns nil for
    // the empty string too, so a body like `{"wallet_password":"x"}`
    // must fail rather than silently default to SQLite.
    if req.wallet_driver_name != SQLITE_WALLET_DRIVER_NAME {
        return err_response(
            StatusCode::BAD_REQUEST,
            error_message(&Error::UnknownWalletDriver),
        );
    }

    // Generate the wallet ID (Go does this in `postWalletHandler` at
    // handlers.go:162) — we keep that order so a name collision
    // still aborts before any DB writes happen.
    let wallet_id = match generate_wallet_id() {
        Ok(s) => s,
        Err(e) => return err_response(status_for_error(&e), error_message(&e)),
    };

    // Blank name → use the ID as name (handlers.go:169).
    let wallet_name = if req.wallet_name.is_empty() {
        wallet_id.clone()
    } else {
        req.wallet_name.clone()
    };

    let driver = state.wallet_driver.clone();
    let id_bytes = wallet_id.as_bytes().to_vec();
    let name_bytes = wallet_name.as_bytes().to_vec();
    let password = req.wallet_password.clone();
    let mdk = req.master_derivation_key;

    let metadata = match blocking(move || {
        // Treat all-zero MDK as "generate one" (`sqlite.go:451`).
        let mdk_opt = if mdk == [0u8; 32] { None } else { Some(mdk) };
        driver.create_wallet(&name_bytes, &id_bytes, password.as_bytes(), mdk_opt)?;
        let wallet = driver.fetch_wallet(&id_bytes)?;
        wallet.metadata()
    })
    .await
    {
        Ok(m) => m,
        Err(r) => return r,
    };

    ok_json(APIV1POSTWalletResponse {
        envelope: APIV1ResponseEnvelope::default(),
        wallet: api_wallet_from_metadata(&metadata),
    })
}

/// `POST /v1/wallet/init` — unlock a wallet, mint a handle token.
/// Mirrors `postWalletInitHandler` (handlers.go:205).
async fn post_wallet_init(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTWalletInitRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let driver = state.wallet_driver.clone();
    let session_manager = state.session_manager.clone();
    let wallet_id = req.wallet_id.into_bytes();
    let password = req.wallet_password;

    // Fetch + unlock + register handle in one blocking call so we
    // don't ping-pong between the runtime and the worker per step.
    // The error mapping here matches Go: `FetchWalletByID` failures
    // are 400 (handlers.go:238); password/init failures are 401
    // (handlers.go:245).
    //
    // We can't use the default mapping for both, so we run them as
    // two sequential blocking calls, the second wrapping the
    // "unlock + init handle" pair under a fixed 401 status.
    let driver_clone = driver.clone();
    let id_for_fetch = wallet_id.clone();
    let mut wallet = match blocking(move || driver_clone.fetch_wallet(&id_for_fetch)).await {
        Ok(w) => w,
        Err(r) => return r,
    };

    let token = match blocking_with_status(
        move || {
            wallet.init(password.as_bytes())?;
            session_manager.init_wallet_handle(wallet)
        },
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(t) => t,
        Err(r) => return r,
    };

    ok_json(APIV1POSTWalletInitResponse {
        envelope: APIV1ResponseEnvelope::default(),
        wallet_handle_token: token,
    })
}

/// `POST /v1/wallet/release` — invalidate a handle token.  Mirrors
/// `postWalletReleaseHandler` (handlers.go:368).
async fn post_wallet_release(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTWalletReleaseRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    match blocking_with_status(
        move || session_manager.release_wallet_handle(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(()) => ok_json(APIV1POSTWalletReleaseResponse::default()),
        Err(r) => r,
    }
}

/// `POST /v1/wallet/renew` — bump a handle's expiry.  Mirrors
/// `postWalletRenewHandler` (handlers.go:409).
async fn post_wallet_renew(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTWalletRenewRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.renew_wallet_handle(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let metadata = match blocking(move || handle.wallet.metadata()).await {
        Ok(m) => m,
        Err(r) => return r,
    };

    ok_json(APIV1POSTWalletRenewResponse {
        envelope: APIV1ResponseEnvelope::default(),
        wallet_handle: APIV1WalletHandle {
            wallet: api_wallet_from_metadata(&metadata),
            expires_seconds: handle.expires_seconds,
        },
    })
}

/// `POST /v1/wallet/rename` — rename a wallet.  Mirrors
/// `postWalletRenameHandler` (handlers.go:462).
async fn post_wallet_rename(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTWalletRenameRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let driver = state.wallet_driver.clone();
    let id = req.wallet_id.into_bytes();
    let new_name = req.new_wallet_name.into_bytes();
    let password = req.wallet_password;

    let metadata = match blocking(move || {
        driver.rename_wallet(&id, &new_name, password.as_bytes())?;
        let wallet = driver.fetch_wallet(&id)?;
        wallet.metadata()
    })
    .await
    {
        Ok(m) => m,
        Err(r) => return r,
    };

    ok_json(APIV1POSTWalletRenameResponse {
        envelope: APIV1ResponseEnvelope::default(),
        wallet: api_wallet_from_metadata(&metadata),
    })
}

/// `POST /v1/wallet/info` — wallet metadata + remaining handle
/// lifetime.  Mirrors `postWalletInfoHandler` (handlers.go:259).
async fn post_wallet_info(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTWalletInfoRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let metadata = match blocking(move || handle.wallet.metadata()).await {
        Ok(m) => m,
        Err(r) => return r,
    };

    ok_json(APIV1POSTWalletInfoResponse {
        envelope: APIV1ResponseEnvelope::default(),
        wallet_handle: APIV1WalletHandle {
            wallet: api_wallet_from_metadata(&metadata),
            expires_seconds: handle.expires_seconds,
        },
    })
}

/// `POST /v1/master-key/export` — export the master derivation key
/// after re-verifying the wallet password.  Mirrors
/// `postMasterKeyExportHandler` (handlers.go:314).
async fn post_master_key_export(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTMasterKeyExportRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let password = req.wallet_password;
    // Go reports wrong-password here as 400 (handlers.go:354), NOT 401
    // — only the wallet-init / handle-token errors are 401.
    let mdk = match blocking(move || {
        handle
            .wallet
            .export_master_derivation_key(password.as_bytes())
    })
    .await
    {
        Ok(k) => k,
        Err(r) => return r,
    };

    ok_json(APIV1POSTMasterKeyExportResponse {
        envelope: APIV1ResponseEnvelope::default(),
        master_derivation_key: mdk,
    })
}

// ---------------------------------------------------------------- Key handlers (B6)

/// `POST /v1/key/list` — list addresses in the unlocked wallet.
/// Mirrors `postKeyListHandler` (handlers.go:750).
async fn post_key_list(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTKeyListRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let addrs = match blocking(move || handle.wallet.list_keys()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let addresses = addrs.iter().map(encode_address).collect();

    ok_json(APIV1POSTKeyListResponse {
        envelope: APIV1ResponseEnvelope::default(),
        addresses,
    })
}

/// `POST /v1/key/import` — import an externally-generated key.
/// Mirrors `postKeyImportHandler` (handlers.go:533).
async fn post_key_import(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTKeyImportRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let secret = req.private_key;
    let addr = match blocking(move || handle.wallet.import_key(&secret)).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    ok_json(APIV1POSTKeyImportResponse {
        envelope: APIV1ResponseEnvelope::default(),
        address: encode_address(&addr),
    })
}

/// `POST /v1/key/export` — export the 64-byte expanded secret key
/// for a single address, after a password re-verify.  Mirrors
/// `postKeyExportHandler` (handlers.go:586).
async fn post_key_export(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTKeyExportRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // Parse the address before touching the session — Go does the
    // same order at handlers.go:613, so a bad address surfaces as
    // 400 even when the handle token would also have been rejected.
    let addr = match parse_address(&req.address) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let password = req.wallet_password;
    let sk = match blocking(move || handle.wallet.export_key(&addr, password.as_bytes())).await {
        Ok(k) => k,
        Err(r) => return r,
    };

    ok_json(APIV1POSTKeyExportResponse {
        envelope: APIV1ResponseEnvelope::default(),
        private_key: sk,
    })
}

/// `POST /v1/key` — generate a new key from the wallet's MDK.
/// Mirrors `postKeyHandler` (handlers.go:643).
async fn post_key(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTKeyRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // Match Go's call order at handlers.go:661-683:
    //   1. decode body
    //   2. authenticate the wallet-handle token (401 on bad token)
    //   3. call wallet.GenerateKey(display_mnemonic), which returns
    //      errNoMnemonicUX inside the driver when display_mnemonic=true
    // The driver-level rejection runs AFTER auth, so an unauthenticated
    // request with display_mnemonic=true must still return 401, not
    // 500.  (Regression: Codex PR #357 round 2.)
    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    // Now we're authenticated — surface the SQLite-driver mnemonic
    // rejection with Go's exact error text and status 500
    // (matches handlers.go:681 mapping any GenerateKey error to 500).
    if req.display_mnemonic {
        return err_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            error_message(&Error::NoMnemonicUX),
        );
    }

    // Go reports any error from GenerateKey as 500 (handlers.go:681).
    // We use the default mapping so e.g. WalletNotInitialized still
    // surfaces as 500 (an "internal" condition — the handle token
    // was valid but the wallet's unlocked state is missing).
    let addr = match blocking_with_status(
        move || handle.wallet.generate_key(),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return r,
    };

    ok_json(APIV1POSTKeyResponse {
        envelope: APIV1ResponseEnvelope::default(),
        address: encode_address(&addr),
    })
}

/// `DELETE /v1/key` — remove a key by address after a password
/// re-verify.  Mirrors `deleteKeyHandler` (handlers.go:695).
async fn delete_key(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1DELETEKeyRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let addr = match parse_address(&req.address) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let password = req.wallet_password;
    match blocking(move || handle.wallet.delete_key(&addr, password.as_bytes())).await {
        Ok(()) => ok_json(APIV1DELETEKeyResponse::default()),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------- Multisig handlers (B7)

/// `POST /v1/multisig/list` — list stored multisig addresses.
/// Mirrors `postMultisigListHandler` (handlers.go:920).
async fn post_multisig_list(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTMultisigListRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let addrs = match blocking(move || handle.wallet.list_multisig()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let addresses = addrs.iter().map(encode_address).collect();

    ok_json(APIV1POSTMultisigListResponse {
        envelope: APIV1ResponseEnvelope::default(),
        addresses,
    })
}

/// `POST /v1/multisig/import` — import a multisig preimage.
/// Mirrors `postMultisigImportHandler` (handlers.go:970).
async fn post_multisig_import(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTMultisigImportRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let version = req.version;
    let threshold = req.threshold;
    let pks = req.pks;

    // Surface MultisigAddrGen's two distinct error texts before
    // the blocking call (which collapses both into one variant on
    // the Rust side).  Go's order:
    //   - version != 1            → "unknown version"
    //   - threshold == 0 OR len(pks) == 0 OR threshold > len(pks)
    //                             → "Invalid threshold"
    // (`data/transactions/multisig.go:142-150`).  Returning these distinct
    // strings preserves wire-message parity for clients that match
    // on the exact text.
    if version != 1 {
        return err_response(
            StatusCode::BAD_REQUEST,
            error_message(&Error::MultisigUnknownVersion),
        );
    }
    if threshold == 0 || pks.is_empty() || (threshold as usize) > pks.len() {
        return err_response(
            StatusCode::BAD_REQUEST,
            error_message(&Error::MultisigInvalidThreshold),
        );
    }
    // TASK-219 (issue #1207) resolved: `algo_consensus_crypto::multisig_addr_gen`
    // no longer caps `pks.len()` at 255 — matching Go's `MultisigAddrGen`
    // (`data/transactions/multisig.go:141-157`), which places no such cap either. The
    // 255-subsig cap lives solely at verify time, in
    // `algo_validate::signature::verify_multisig` (mirroring Go's
    // `MultisigVerify`/`MultisigBatchPrep`, `data/transactions/multisig.go:305`). A
    // 256+-pk import with a valid threshold now succeeds here, matching Go.

    let addr = match blocking(move || handle.wallet.import_multisig(version, threshold, &pks)).await
    {
        Ok(a) => a,
        Err(r) => return r,
    };

    ok_json(APIV1POSTMultisigImportResponse {
        envelope: APIV1ResponseEnvelope::default(),
        address: encode_address(&addr),
    })
}

/// `POST /v1/multisig/export` — export the (version, threshold,
/// pks) preimage for a stored multisig address.  Mirrors
/// `postMultisigExportHandler` (handlers.go:1022).
async fn post_multisig_export(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTMultisigExportRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // Address parsed BEFORE token check (handlers.go:1052) so a bad
    // address surfaces as 400 even when the token is also bad.
    let addr = match parse_address(&req.address) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let preimage = match blocking(move || handle.wallet.lookup_multisig(&addr)).await {
        Ok(p) => p,
        Err(r) => return r,
    };

    ok_json(APIV1POSTMultisigExportResponse {
        envelope: APIV1ResponseEnvelope::default(),
        version: preimage.version,
        threshold: preimage.threshold,
        pks: preimage.pks,
    })
}

/// `DELETE /v1/multisig` — drop a stored multisig preimage by
/// address, after a password re-verify.  Mirrors
/// `deleteMultisigHandler` (handlers.go:1205).
async fn delete_multisig(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1DELETEMultisigRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // Address parsed BEFORE token check (handlers.go:1233).
    let addr = match parse_address(&req.address) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let password = req.wallet_password;
    match blocking(move || handle.wallet.delete_multisig(&addr, password.as_bytes())).await {
        Ok(()) => ok_json(APIV1DELETEMultisigResponse::default()),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------- Sign handlers (B8)

/// Decode a base64-msgpack `transaction` field into a typed
/// [`Transaction`].  Returns Go's `errCouldNotDecodeTx` 400 on any
/// failure — matches the v1 handler call sites at handlers.go:1119
/// (multisig sign) and elsewhere.
#[allow(clippy::result_large_err)]
fn decode_transaction(bytes: &[u8]) -> Result<Transaction, Response> {
    rmp_serde::from_slice::<Transaction>(bytes)
        .map_err(|_| err_response(StatusCode::BAD_REQUEST, ERR_COULD_NOT_DECODE_TX))
}

/// Convert the wire-shape MultisigSig (defined in algo-kmd-api-types
/// so external SDK consumers don't need algo-types) into the typed
/// `algo_types::MultisigSig` the wallet sign methods consume.  The
/// two structs are bit-identical on the wire — this is purely a
/// type-system bridge.
fn wire_to_typed_msig(wire: &WireMultisigSig) -> MultisigSig {
    MultisigSig {
        version: wire.version,
        threshold: wire.threshold,
        subsigs: wire
            .subsigs
            .iter()
            .map(|s| MultisigSubsig {
                public_key: s.public_key,
                signature: s.signature,
            })
            .collect(),
    }
}

/// `POST /v1/transaction/sign` — sign a single-signer transaction.
/// Mirrors `postTransactionSignHandler` (handlers.go:800).
async fn post_transaction_sign(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTTransactionSignRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // Auth first (handlers.go:813), then decode txn (handlers.go:822).
    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let txn = match decode_transaction(&req.transaction) {
        Ok(t) => t,
        Err(r) => return r,
    };

    // All-zero public_key means "infer from txn.sender" (Go's
    // sqlite.go:1122 branch).
    let pk = if req.public_key == [0u8; 32] {
        None
    } else {
        Some(req.public_key)
    };
    let password = req.wallet_password;

    let signed = match blocking(move || {
        handle
            .wallet
            .sign_transaction(&txn, pk, password.as_bytes())
    })
    .await
    {
        Ok(b) => b,
        Err(r) => return r,
    };

    ok_json(APIV1POSTTransactionSignResponse {
        envelope: APIV1ResponseEnvelope::default(),
        signed_transaction: signed,
    })
}

/// `POST /v1/program/sign` — sign raw program bytes for a single
/// address.  Mirrors `postProgramSignHandler` (handlers.go:862).
async fn post_program_sign(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let req: APIV1POSTProgramSignRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    // Auth FIRST, then address-decode — Go's order at handlers.go
    // :891 (AuthWithWalletHandleToken) followed by :898
    // (UnmarshalChecksumAddress).  An unauthenticated request with
    // a malformed address must return 401, not 400.
    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let addr = match parse_address(&req.address) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let program = req.program;
    let password = req.wallet_password;
    let sig = match blocking(move || {
        handle
            .wallet
            .sign_program(&program, addr, password.as_bytes())
    })
    .await
    {
        Ok(s) => s,
        Err(r) => return r,
    };

    ok_json(APIV1POSTProgramSignResponse {
        envelope: APIV1ResponseEnvelope::default(),
        signature: sig.to_vec(),
    })
}

/// `POST /v1/multisig/sign` — produce or extend a multisig
/// transaction signature.  Mirrors
/// `postMultisigTransactionSignHandler` (handlers.go:1083).
async fn post_multisig_sign(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTMultisigTransactionSignRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let txn = match decode_transaction(&req.transaction) {
        Ok(t) => t,
        Err(r) => return r,
    };

    let partial = wire_to_typed_msig(&req.partial_msig);
    let signer_pk = req.public_key;
    let password = req.wallet_password;
    // All-zero auth_addr means "no rekey override" — Go's
    // `sqlite.go:1224` allows the partial to derive to either the
    // sender or the auth-addr (when non-zero).
    let auth_signer = if req.auth_addr == [0u8; 32] {
        None
    } else {
        Some(req.auth_addr)
    };

    let msig = match blocking(move || {
        handle.wallet.sign_multisig_transaction(
            &txn,
            &partial,
            signer_pk,
            password.as_bytes(),
            auth_signer,
        )
    })
    .await
    {
        Ok(m) => m,
        Err(r) => return r,
    };

    let msig_bytes = match rmp_serde::to_vec_named(&msig) {
        Ok(b) => b,
        Err(_) => {
            return err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to encode multisig response",
            );
        }
    };
    ok_json(APIV1POSTMultisigTransactionSignResponse {
        envelope: APIV1ResponseEnvelope::default(),
        multisig: msig_bytes,
    })
}

/// `POST /v1/multisig/signprogram` — produce or extend a multisig
/// program signature.  Mirrors `postMultisigProgramSignHandler`
/// (handlers.go:1146).
async fn post_multisig_signprogram(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let req: APIV1POSTMultisigProgramSignRequest = match decode_body(req).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    let session_manager = state.session_manager.clone();
    let token = req.wallet_handle_token;
    let handle = match blocking_with_status(
        move || session_manager.auth_with_token(&token),
        StatusCode::UNAUTHORIZED,
    )
    .await
    {
        Ok(h) => h,
        Err(r) => return r,
    };

    let addr = match parse_address(&req.address) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let partial = wire_to_typed_msig(&req.partial_msig);
    let signer_pk = req.public_key;
    let program = req.program;
    let password = req.wallet_password;
    let use_legacy_msig = req.use_legacy_msig;

    let msig = match blocking(move || {
        handle.wallet.sign_multisig_program(
            &program,
            addr,
            &partial,
            signer_pk,
            password.as_bytes(),
            use_legacy_msig,
        )
    })
    .await
    {
        Ok(m) => m,
        Err(r) => return r,
    };

    let msig_bytes = match rmp_serde::to_vec_named(&msig) {
        Ok(b) => b,
        Err(_) => {
            return err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to encode multisig response",
            );
        }
    };
    ok_json(APIV1POSTMultisigProgramSignResponse {
        envelope: APIV1ResponseEnvelope::default(),
        multisig: msig_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ScryptParams, DEFAULT_SCRYPT_N, DEFAULT_SCRYPT_P, DEFAULT_SCRYPT_R};
    use crate::wallet::WalletDriverConfig;
    use serde_json::json;
    use std::time::Duration;
    use tempfile::TempDir;
    use tower::ServiceExt; // for `oneshot`

    /// Build a Router from a fresh state + temp data dir.  Returns
    /// the router and the TempDir guard so the wallets dir lives as
    /// long as the test.
    fn make_router() -> (Router, TempDir) {
        // Use insecure scrypt params for fast tests — same shape Go
        // uses in its unit tests.
        let tmp = TempDir::new().unwrap();
        let driver = WalletDriver::new(WalletDriverConfig {
            wallets_dir: tmp.path().to_path_buf(),
            scrypt_params: ScryptParams {
                scrypt_n: 2,
                scrypt_r: 1,
                scrypt_p: 1,
            },
            allow_unsafe_scrypt: true,
        })
        .unwrap();
        let state = AppState {
            session_manager: Arc::new(SessionManager::new(Duration::from_secs(60))),
            wallet_driver: Arc::new(driver),
        };
        (router(state), tmp)
    }

    /// Like [`make_router`], but with a caller-supplied session
    /// lifetime — used to exercise wallet-handle expiry without
    /// waiting a full 60s (mirrors go-algorand's `TestWalletSessionExpiry`,
    /// which configures `session_lifetime_secs: 1`).
    fn make_router_with_lifetime(lifetime: Duration) -> (Router, TempDir) {
        let tmp = TempDir::new().unwrap();
        let driver = WalletDriver::new(WalletDriverConfig {
            wallets_dir: tmp.path().to_path_buf(),
            scrypt_params: ScryptParams {
                scrypt_n: 2,
                scrypt_r: 1,
                scrypt_p: 1,
            },
            allow_unsafe_scrypt: true,
        })
        .unwrap();
        let state = AppState {
            session_manager: Arc::new(SessionManager::new(lifetime)),
            wallet_driver: Arc::new(driver),
        };
        (router(state), tmp)
    }

    async fn post(
        router: &Router,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    async fn get(router: &Router, path: &str) -> (StatusCode, serde_json::Value) {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    /// go's `protocol.EncodeJSON` sorts the keys of every object and indents by
    /// two spaces; `encode_json` gets the order from `serde_json::Value`, which
    /// keeps its objects sorted only while no crate enables `preserve_order`.
    #[test]
    fn encode_json_sorts_keys_and_indents_like_go() {
        #[derive(serde::Serialize)]
        struct Unsorted {
            zebra: u8,
            apple: Vec<u8>,
            mid: Option<String>,
        }
        let json = encode_json(&Unsorted {
            zebra: 1,
            apple: vec![2, 3],
            mid: None,
        });
        assert_eq!(
            json,
            "{\n  \"apple\": [\n    2,\n    3\n  ],\n  \"mid\": null,\n  \"zebra\": 1\n}"
        );
    }

    #[tokio::test]
    async fn empty_wallets_list_returns_empty_array_or_omitted() {
        let (router, _tmp) = make_router();
        let (status, body) = get(&router, "/wallets").await;
        assert_eq!(status, 200);
        // Go's `_struct codec:",omitempty,omitemptyarray"` omits an
        // empty `wallets` field; both `{}` and `{"wallets":[]}` are
        // valid wire shapes.  Our serializer matches Go.
        assert!(body.get("wallets").is_none() || body["wallets"].as_array().unwrap().is_empty());
        assert!(body.get("error").is_none());
    }

    #[tokio::test]
    async fn full_happy_path_create_init_info_export_release() {
        let (router, _tmp) = make_router();
        let pwd = "hunter2";

        // 1. Create wallet
        let (s, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "alpha", "wallet_driver_name": "sqlite", "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "create wallet: {body}");
        let wallet_id = body["wallet"]["id"].as_str().unwrap().to_string();
        assert_eq!(body["wallet"]["name"], "alpha");
        assert_eq!(body["wallet"]["driver_name"], "sqlite");
        assert_eq!(body["wallet"]["mnemonic_ux"], false);

        // 2. Init handle
        let (s, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": wallet_id, "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "init: {body}");
        let token = body["wallet_handle_token"].as_str().unwrap().to_string();

        // 3. Wallet info
        let (s, body) = post(
            &router,
            "/wallet/info",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200, "info: {body}");
        assert_eq!(body["wallet_handle"]["wallet"]["id"], wallet_id);
        let expires = body["wallet_handle"]["expires_seconds"].as_i64().unwrap();
        assert!(expires > 0 && expires <= 60);

        // 4. Renew bumps expiry. Parity with go's TestWalletSessionRenew:
        // sleep, confirm expires_seconds has strictly decreased, renew,
        // then confirm it has increased again (back past the pre-renew
        // reading), not just "close to the original cap".
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (s, body) = post(
            &router,
            "/wallet/info",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200, "info after sleep: {body}");
        let expires_after_sleep = body["wallet_handle"]["expires_seconds"].as_i64().unwrap();
        assert!(
            expires_after_sleep < expires,
            "expiry should have decreased after sleeping; got {expires_after_sleep} vs pre-sleep {expires}"
        );

        let (s, body) = post(
            &router,
            "/wallet/renew",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200, "renew: {body}");
        let expires_after_renew = body["wallet_handle"]["expires_seconds"].as_i64().unwrap();
        assert!(
            expires_after_renew > expires_after_sleep,
            "renew should increase expiry past the pre-renew reading; got {expires_after_renew} after pre-renew {expires_after_sleep}"
        );

        // 5. Export MDK
        let (s, body) = post(
            &router,
            "/master-key/export",
            json!({"wallet_handle_token": token, "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "mdk export: {body}");
        assert!(body["master_derivation_key"].is_string());

        // 6. List wallets shows the new wallet.
        let (s, body) = get(&router, "/wallets").await;
        assert_eq!(s, 200);
        let wallets = body["wallets"].as_array().unwrap();
        assert_eq!(wallets.len(), 1);
        assert_eq!(wallets[0]["id"], wallet_id);

        // 7. Release token.
        let (s, body) = post(
            &router,
            "/wallet/release",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200, "release: {body}");

        // 8. Subsequent info on the released token → 401.
        let (s, body) = post(
            &router,
            "/wallet/info",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 401, "info after release: {body}");
        assert_eq!(body["error"], true);
        // Parity with go's TestWalletSessionRelease's final assertion
        // ("Should not return the wallet we created"): the error
        // response must carry no wallet handle at all, not the
        // pre-release wallet's name.
        assert!(
            body.get("wallet_handle").is_none()
                || body["wallet_handle"]["wallet"]["name"] != "alpha",
            "error response must not echo the released wallet's name: {body}"
        );
    }

    #[tokio::test]
    async fn wrong_password_on_init_returns_401() {
        let (router, _tmp) = make_router();
        let (s, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "alpha", "wallet_driver_name": "sqlite", "wallet_password": "right"}),
        )
        .await;
        assert_eq!(s, 200, "create: {body}");
        let id = body["wallet"]["id"].as_str().unwrap().to_string();

        let (s, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": id, "wallet_password": "WRONG"}),
        )
        .await;
        assert_eq!(s, 401);
        assert_eq!(body["error"], true);
        // Go's error text for wrong password is errDecrypt → "failed
        // to decrypt blob" in our port (matches the variant docstring).
        assert!(
            body["message"].as_str().unwrap().contains("decrypt"),
            "message: {}",
            body["message"]
        );
    }

    #[tokio::test]
    async fn wallet_handle_expires_after_session_lifetime() {
        // Mirrors go-algorand's TestWalletSessionExpiry
        // (test/e2e-go/kmd/e2e_kmd_wallet_test.go): configure a 1s
        // session lifetime, confirm the freshly-issued handle works,
        // wait past expiry, then confirm the same handle is rejected.
        let (router, _tmp) = make_router_with_lifetime(Duration::from_secs(1));
        let (s, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "expiring", "wallet_driver_name": "sqlite", "wallet_password": "pw"}),
        )
        .await;
        assert_eq!(s, 200, "create: {body}");
        let id = body["wallet"]["id"].as_str().unwrap().to_string();

        let (s, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": id, "wallet_password": "pw"}),
        )
        .await;
        assert_eq!(s, 200, "init: {body}");
        let token = body["wallet_handle_token"].as_str().unwrap().to_string();

        // The freshly-issued token works.
        let (s, body) = post(
            &router,
            "/wallet/info",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200, "info before expiry: {body}");

        // Wait for the token to expire.
        tokio::time::sleep(Duration::from_secs(2)).await;

        // Using the same token again must now fail.
        let (s, body) = post(
            &router,
            "/wallet/info",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_ne!(s, 200, "expired token must be rejected: {body}");
        assert_eq!(body["error"], true);
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("expired"),
            "message should mention expiry: {}",
            body["message"]
        );
    }

    #[tokio::test]
    async fn unknown_wallet_id_on_init_returns_400() {
        let (router, _tmp) = make_router();
        let (s, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": "deadbeef", "wallet_password": "x"}),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
        assert!(body["message"]
            .as_str()
            .unwrap()
            .contains("wallet not found"));
    }

    #[tokio::test]
    async fn rename_with_correct_password_succeeds() {
        let (router, _tmp) = make_router();
        let pwd = "secret";
        let (_, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "old", "wallet_driver_name": "sqlite", "wallet_password": pwd}),
        )
        .await;
        let id = body["wallet"]["id"].as_str().unwrap().to_string();

        let (s, body) = post(
            &router,
            "/wallet/rename",
            json!({"wallet_id": id, "wallet_password": pwd, "wallet_name": "new"}),
        )
        .await;
        assert_eq!(s, 200, "rename: {body}");
        assert_eq!(body["wallet"]["name"], "new");
    }

    #[tokio::test]
    async fn rename_with_wrong_password_returns_400() {
        let (router, _tmp) = make_router();
        let (_, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "old", "wallet_driver_name": "sqlite", "wallet_password": "right"}),
        )
        .await;
        let id = body["wallet"]["id"].as_str().unwrap().to_string();

        let (s, body) = post(
            &router,
            "/wallet/rename",
            json!({"wallet_id": id, "wallet_password": "WRONG", "wallet_name": "new"}),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn master_key_export_wrong_password_returns_400_not_401() {
        let (router, _tmp) = make_router();
        let (_, body) = post(
            &router,
            "/wallet",
            json!({"wallet_driver_name": "sqlite", "wallet_password": "right"}),
        )
        .await;
        let id = body["wallet"]["id"].as_str().unwrap().to_string();
        let (_, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": id, "wallet_password": "right"}),
        )
        .await;
        let token = body["wallet_handle_token"].as_str().unwrap().to_string();

        // Wrong password on master-key-export — Go returns 400 here
        // (handlers.go:354), not 401.  401 is reserved for the
        // handle-token auth step.
        let (s, body) = post(
            &router,
            "/master-key/export",
            json!({"wallet_handle_token": token, "wallet_password": "WRONG"}),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
    }

    /// Parity with go-algorand's `TestMasterKeyImportExport`
    /// (`test/e2e-go/kmd/e2e_kmd_wallet_keyops_test.go:438`): the
    /// happy-path halves of the scenario weren't previously pinned at
    /// the HTTP layer (only the wrong-password 400 case above was).
    /// This drives the full round trip through the REST API: generate
    /// two keys in wallet 1, export its MDK (non-blank), create wallet
    /// 2 by importing that exact MDK, and confirm wallet 2's first two
    /// generated keys reproduce wallet 1's, and that wallet 2's own
    /// MDK export equals wallet 1's.
    #[tokio::test]
    async fn master_key_export_and_reimport_into_new_wallet_round_trips() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

        let (router, _tmp) = make_router();

        // Wallet 1: created with an auto-generated MDK.
        let (_, body) = post(
            &router,
            "/wallet",
            json!({"wallet_driver_name": "sqlite", "wallet_password": "pw1"}),
        )
        .await;
        let id1 = body["wallet"]["id"].as_str().unwrap().to_string();
        let (_, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": id1, "wallet_password": "pw1"}),
        )
        .await;
        let token1 = body["wallet_handle_token"].as_str().unwrap().to_string();

        // Generate two keys in wallet 1.
        let (s, body) = post(&router, "/key", json!({"wallet_handle_token": token1})).await;
        assert_eq!(s, 200, "key0: {body}");
        let key0 = body["address"].as_str().unwrap().to_string();
        let (s, body) = post(&router, "/key", json!({"wallet_handle_token": token1})).await;
        assert_eq!(s, 200, "key1: {body}");
        let key1 = body["address"].as_str().unwrap().to_string();
        assert_ne!(key0, key1);

        // Export the MDK with the correct password — must succeed and
        // be non-blank.
        let (s, body) = post(
            &router,
            "/master-key/export",
            json!({"wallet_handle_token": token1, "wallet_password": "pw1"}),
        )
        .await;
        assert_eq!(s, 200, "mdk export: {body}");
        let mdk_b64 = body["master_derivation_key"].as_str().unwrap().to_string();
        let mdk0 = B64.decode(&mdk_b64).unwrap();
        assert_ne!(mdk0, [0u8; 32].to_vec(), "MDK should not be blank");

        // Wallet 2: created by importing wallet 1's exact MDK.
        let (s, body) = post(
            &router,
            "/wallet",
            json!({
                "wallet_name": "related",
                "wallet_driver_name": "sqlite",
                "wallet_password": "pw2",
                "master_derivation_key": mdk_b64,
            }),
        )
        .await;
        assert_eq!(s, 200, "create related wallet: {body}");
        let id2 = body["wallet"]["id"].as_str().unwrap().to_string();
        let (_, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": id2, "wallet_password": "pw2"}),
        )
        .await;
        let token2 = body["wallet_handle_token"].as_str().unwrap().to_string();

        // Generating in wallet 2 reproduces wallet 1's key sequence
        // (same MDK, same starting index).
        let (s, body) = post(&router, "/key", json!({"wallet_handle_token": token2})).await;
        assert_eq!(s, 200, "key2: {body}");
        let key2 = body["address"].as_str().unwrap().to_string();
        assert_eq!(
            key2, key0,
            "wallet 2's first generated key must equal wallet 1's first"
        );
        let (s, body) = post(&router, "/key", json!({"wallet_handle_token": token2})).await;
        assert_eq!(s, 200, "key3: {body}");
        let key3 = body["address"].as_str().unwrap().to_string();
        assert_eq!(
            key3, key1,
            "wallet 2's second generated key must equal wallet 1's second"
        );

        // Exporting the MDK back out of wallet 2 yields the same bytes.
        let (s, body) = post(
            &router,
            "/master-key/export",
            json!({"wallet_handle_token": token2, "wallet_password": "pw2"}),
        )
        .await;
        assert_eq!(s, 200, "mdk export from related wallet: {body}");
        let mdk1 = B64
            .decode(body["master_derivation_key"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            mdk0, mdk1,
            "reimported wallet's MDK must equal the original"
        );
    }

    #[tokio::test]
    async fn create_wallet_with_unknown_driver_returns_400() {
        let (router, _tmp) = make_router();
        let (s, body) = post(
            &router,
            "/wallet",
            json!({"wallet_driver_name": "ledger", "wallet_password": "x"}),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn empty_post_body_returns_could_not_decode() {
        // Regression for Codex PR #356 round 1 (P1):
        // Go's `json.Decode(r.Body)` returns io.EOF on an empty body
        // — the v1 handlers map that to errCouldNotDecode → 400.
        // We must NOT silently accept the default request shape.
        let (router, _tmp) = make_router();
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/wallet")
            .header("content-type", "application/json")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 400);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], true);
        assert_eq!(v["message"], ERR_COULD_NOT_DECODE);
    }

    #[tokio::test]
    async fn create_wallet_missing_driver_name_returns_unknown_driver_400() {
        // Regression for Codex PR #356 round 1 (P1):
        // Go's `FetchWalletDriver("")` returns "unknown wallet driver"
        // because the registry doesn't have an empty-string key.  A
        // body like `{"wallet_password":"x"}` (no driver name) must
        // fail rather than silently default to SQLite.
        let (router, _tmp) = make_router();
        let (s, body) = post(&router, "/wallet", json!({"wallet_password": "x"})).await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
        assert_eq!(body["message"], "unknown wallet driver");
    }

    /// Parity with go-algorand's `TestBlankWalletCreation`
    /// (`test/e2e-go/kmd/e2e_kmd_wallet_test.go:83`): creating a
    /// wallet with an explicitly blank `wallet_name` must succeed
    /// (unlike a blank/missing `wallet_driver_name`, which is
    /// rejected above), `GET /wallets` must list exactly the one
    /// wallet, and its name must be non-blank and equal to its ID
    /// (handlers.go:169's "use the ID as the name" fallback).
    #[tokio::test]
    async fn create_wallet_with_blank_name_uses_id_as_name() {
        let (router, _tmp) = make_router();
        let (s, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "", "wallet_driver_name": "sqlite", "wallet_password": "x"}),
        )
        .await;
        assert_eq!(s, 200, "create: {body}");
        let created_id = body["wallet"]["id"].as_str().unwrap().to_string();
        let created_name = body["wallet"]["name"].as_str().unwrap().to_string();
        assert!(!created_name.is_empty());
        assert_eq!(created_name, created_id);

        let (s, body) = get(&router, "/wallets").await;
        assert_eq!(s, 200, "list: {body}");
        let wallets = body["wallets"].as_array().unwrap();
        assert_eq!(wallets.len(), 1);
        assert!(!wallets[0]["name"].as_str().unwrap().is_empty());
        assert_eq!(wallets[0]["name"], wallets[0]["id"]);
    }

    #[tokio::test]
    async fn unparseable_body_returns_could_not_decode() {
        let (router, _tmp) = make_router();
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/wallet")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("not-json"))
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 400);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], true);
        assert_eq!(v["message"], ERR_COULD_NOT_DECODE);
    }

    // ---- B6 key handler tests ----

    /// Helper: create a wallet, init a handle, return (router, token).
    async fn make_unlocked(pwd: &str) -> (Router, tempfile::TempDir, String) {
        let (router, tmp) = make_router();
        let (s, body) = post(
            &router,
            "/wallet",
            json!({"wallet_name": "w", "wallet_driver_name": "sqlite", "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "create: {body}");
        let id = body["wallet"]["id"].as_str().unwrap().to_string();
        let (s, body) = post(
            &router,
            "/wallet/init",
            json!({"wallet_id": id, "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "init: {body}");
        let token = body["wallet_handle_token"].as_str().unwrap().to_string();
        (router, tmp, token)
    }

    #[tokio::test]
    async fn key_full_lifecycle_generate_list_export_delete() {
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;

        // Generate a key.
        let (s, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        assert_eq!(s, 200, "generate: {body}");
        let addr = body["address"].as_str().unwrap().to_string();
        assert_eq!(addr.len(), 58, "Algorand addresses are 58 chars");

        // List shows the new address.
        let (s, body) = post(&router, "/key/list", json!({"wallet_handle_token": token})).await;
        assert_eq!(s, 200, "list: {body}");
        let addresses: Vec<String> = body["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(
            addresses.contains(&addr),
            "list should contain {addr}: {addresses:?}"
        );

        // Export gets back the 64-byte secret key (base64).
        let (s, body) = post(
            &router,
            "/key/export",
            json!({"wallet_handle_token": token, "address": addr, "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "export: {body}");
        let sk_b64 = body["private_key"].as_str().unwrap();
        // 64 bytes -> 88 chars base64 with padding.
        assert_eq!(
            sk_b64.len(),
            88,
            "expanded SK is 64 bytes -> 88 chars base64"
        );

        // Delete with the right password.
        let (s, body) = post_method(
            &router,
            "DELETE",
            "/key",
            json!({"wallet_handle_token": token, "address": addr, "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "delete: {body}");

        // List now empty.
        let (s, body) = post(&router, "/key/list", json!({"wallet_handle_token": token})).await;
        assert_eq!(s, 200, "post-delete list: {body}");
        assert!(
            body.get("addresses").is_none() || body["addresses"].as_array().unwrap().is_empty(),
            "list should be empty after delete: {body}"
        );
    }

    #[tokio::test]
    async fn key_export_wrong_password_returns_400() {
        let pwd = "right";
        let (router, _tmp, token) = make_unlocked(pwd).await;
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let addr = body["address"].as_str().unwrap().to_string();

        let (s, body) = post(
            &router,
            "/key/export",
            json!({"wallet_handle_token": token, "address": addr, "wallet_password": "WRONG"}),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn key_export_bad_address_returns_could_not_decode_address() {
        let (router, _tmp, token) = make_unlocked("pw").await;
        let (s, body) = post(
            &router,
            "/key/export",
            json!({"wallet_handle_token": token, "address": "NOT-AN-ADDRESS", "wallet_password": "pw"}),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["message"], "could not decode address");
    }

    #[tokio::test]
    async fn key_import_round_trips_through_export() {
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;

        // Build a known seed + expanded SK.
        let seed = [0x11u8; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();
        let mut expanded = [0u8; 64];
        expanded[..32].copy_from_slice(&seed);
        expanded[32..].copy_from_slice(&pk);

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let sk_b64 = B64.encode(expanded);

        let (s, body) = post(
            &router,
            "/key/import",
            json!({"wallet_handle_token": token, "private_key": sk_b64}),
        )
        .await;
        assert_eq!(s, 200, "import: {body}");
        let addr = body["address"].as_str().unwrap().to_string();

        // Re-import should fail with "key already exists" → 400.
        let (s, body) = post(
            &router,
            "/key/import",
            json!({"wallet_handle_token": token, "private_key": sk_b64}),
        )
        .await;
        assert_eq!(s, 400, "double import: {body}");

        // Export gets back the same expanded SK.
        let (_, body) = post(
            &router,
            "/key/export",
            json!({"wallet_handle_token": token, "address": addr, "wallet_password": pwd}),
        )
        .await;
        let exported_b64 = body["private_key"].as_str().unwrap();
        let exported = B64.decode(exported_b64).unwrap();
        assert_eq!(exported, expanded);
    }

    #[tokio::test]
    async fn key_generate_with_display_mnemonic_and_bad_token_returns_401() {
        // Regression for Codex PR #357 round 2 (P2):
        // The display_mnemonic check must run AFTER token auth.
        // An unauthenticated request with display_mnemonic=true
        // should still get 401, not 500.
        let (router, _tmp) = make_router();
        let (s, body) = post(
            &router,
            "/key",
            json!({"wallet_handle_token": "bogus", "display_mnemonic": true}),
        )
        .await;
        assert_eq!(s, 401, "bad token + display_mnemonic=true: {body}");
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn key_generate_with_display_mnemonic_returns_no_mnemonic_ux() {
        // Regression for Codex PR #357 round 1 (P2):
        // Go's SQLiteWallet.GenerateKey returns errNoMnemonicUX when
        // displayMnemonic == true (sqlite.go:850-852). We previously
        // ignored the flag and silently generated a key, misleading
        // clients that explicitly requested mnemonic display.
        let (router, _tmp, token) = make_unlocked("pw").await;
        let (s, body) = post(
            &router,
            "/key",
            json!({"wallet_handle_token": token, "display_mnemonic": true}),
        )
        .await;
        assert_eq!(s, 500, "{body}");
        assert_eq!(body["error"], true);
        assert_eq!(
            body["message"],
            "sqlite wallet driver cannot display mnemonics"
        );
    }

    #[tokio::test]
    async fn key_routes_reject_invalid_token() {
        let (router, _tmp) = make_router();
        // Token-only routes — auth runs before any other validation.
        for path in ["/key/list", "/key/import", "/key"] {
            let (s, body) = post(&router, path, json!({"wallet_handle_token": "bogus"})).await;
            assert_eq!(s, 401, "{path}: {body}");
            assert_eq!(body["error"], true);
        }
        // /key/export + DELETE /key parse the address BEFORE the
        // token check (matching Go handlers.go:613 / :722), so pass
        // a syntactically valid address; the token check then fires.
        let valid_addr = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-FQA"; // zero-address w/ checksum
                                                                                     // Build a real zero-address string via the codec so the
                                                                                     // test doesn't depend on our hand-typed value matching the
                                                                                     // checksum algorithm exactly.
        let zero_addr = Address([0u8; 32]).to_algorand_string();
        let _ = valid_addr;
        let (s, body) = post(
            &router,
            "/key/export",
            json!({
                "wallet_handle_token": "bogus",
                "address": zero_addr,
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401, "/key/export: {body}");
        let (s, body) = post_method(
            &router,
            "DELETE",
            "/key",
            json!({
                "wallet_handle_token": "bogus",
                "address": zero_addr,
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401, "DELETE /key: {body}");
    }

    // ---- B7 multisig handler tests ----

    /// Build three deterministic 32-byte public keys for multisig tests.
    fn fixture_pks() -> Vec<[u8; 32]> {
        use ed25519_dalek::SigningKey;
        let mut out = Vec::with_capacity(3);
        for i in 0u8..3 {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            let sk = SigningKey::from_bytes(&seed);
            out.push(sk.verifying_key().to_bytes());
        }
        out
    }

    #[tokio::test]
    async fn multisig_full_lifecycle_import_list_export_delete() {
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;
        let pks = fixture_pks();

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let pks_b64: Vec<String> = pks.iter().map(|p| B64.encode(p)).collect();

        // Import.
        let (s, body) = post(
            &router,
            "/multisig/import",
            json!({
                "wallet_handle_token": token,
                "multisig_version": 1,
                "threshold": 2,
                "pks": pks_b64,
            }),
        )
        .await;
        assert_eq!(s, 200, "import: {body}");
        let addr = body["address"].as_str().unwrap().to_string();
        assert_eq!(addr.len(), 58);

        // List.
        let (s, body) = post(
            &router,
            "/multisig/list",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200, "list: {body}");
        let addresses: Vec<String> = body["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(addresses.contains(&addr), "list: {addresses:?}");

        // Export — preimage round-trips byte-for-byte.
        let (s, body) = post(
            &router,
            "/multisig/export",
            json!({"wallet_handle_token": token, "address": addr}),
        )
        .await;
        assert_eq!(s, 200, "export: {body}");
        assert_eq!(body["multisig_version"], 1);
        assert_eq!(body["threshold"], 2);
        let exported_pks: Vec<String> = body["pks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(exported_pks, pks_b64, "pks round-trip");

        // Delete with the right password.
        let (s, body) = post_method(
            &router,
            "DELETE",
            "/multisig",
            json!({"wallet_handle_token": token, "address": addr, "wallet_password": pwd}),
        )
        .await;
        assert_eq!(s, 200, "delete: {body}");

        // List now empty (or omitted).
        let (s, body) = post(
            &router,
            "/multisig/list",
            json!({"wallet_handle_token": token}),
        )
        .await;
        assert_eq!(s, 200);
        assert!(
            body.get("addresses").is_none() || body["addresses"].as_array().unwrap().is_empty(),
            "list after delete: {body}"
        );
    }

    #[tokio::test]
    async fn multisig_import_unknown_version_returns_go_text() {
        // Regression for Codex PR #358 round 1 (P2): Go returns
        // errUnknownVersion ("unknown version") for version != 1.
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;
        let pks = fixture_pks();
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let pks_b64: Vec<String> = pks.iter().map(|p| B64.encode(p)).collect();

        let (s, body) = post(
            &router,
            "/multisig/import",
            json!({
                "wallet_handle_token": token,
                "multisig_version": 2, // invalid
                "threshold": 2,
                "pks": pks_b64,
            }),
        )
        .await;
        assert_eq!(s, 400, "{body}");
        assert_eq!(body["message"], "unknown version");
    }

    #[tokio::test]
    async fn multisig_import_invalid_threshold_returns_go_text() {
        // Regression for Codex PR #358 round 1 (P2): Go returns
        // errInvalidThreshold ("Invalid threshold" — capital I).
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;
        let pks = fixture_pks();
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let pks_b64: Vec<String> = pks.iter().map(|p| B64.encode(p)).collect();

        let (s, body) = post(
            &router,
            "/multisig/import",
            json!({
                "wallet_handle_token": token,
                "multisig_version": 1,
                "threshold": 99, // > len(pks)
                "pks": pks_b64,
            }),
        )
        .await;
        assert_eq!(s, 400, "{body}");
        assert_eq!(body["message"], "Invalid threshold");
    }

    #[tokio::test]
    async fn multisig_export_unknown_address_returns_go_text() {
        // Regression for Codex PR #358 round 1 (P2): Go returns
        // errMsigDataNotFound's full text, not a generic
        // "multisig address not found".
        let (router, _tmp, token) = make_unlocked("pw").await;
        let zero = Address([0u8; 32]).to_algorand_string();
        let (s, body) = post(
            &router,
            "/multisig/export",
            json!({"wallet_handle_token": token, "address": zero}),
        )
        .await;
        assert_eq!(s, 400, "{body}");
        assert_eq!(
            body["message"],
            "multisig information (pks, threshold) for address does not exist in this wallet"
        );
    }

    #[tokio::test]
    async fn multisig_routes_reject_invalid_token() {
        let (router, _tmp) = make_router();
        // /multisig/list and /multisig/import have no address-first
        // step; bad token → 401 immediately.
        for path in ["/multisig/list", "/multisig/import"] {
            let (s, body) = post(&router, path, json!({"wallet_handle_token": "bogus"})).await;
            assert_eq!(s, 401, "{path}: {body}");
        }
        // /multisig/export and DELETE /multisig parse address first;
        // pass a valid address so the token check fires.
        let zero = Address([0u8; 32]).to_algorand_string();
        let (s, _) = post(
            &router,
            "/multisig/export",
            json!({"wallet_handle_token": "bogus", "address": zero}),
        )
        .await;
        assert_eq!(s, 401);
        let (s, _) = post_method(
            &router,
            "DELETE",
            "/multisig",
            json!({"wallet_handle_token": "bogus", "address": zero, "wallet_password": "x"}),
        )
        .await;
        assert_eq!(s, 401);
    }

    // ---- B8 sign handler tests ----

    /// Make a minimal pay transaction for sign tests.  Only the
    /// fields the signing path inspects matter — sender + type +
    /// a couple of header bytes so the codec round-trips.
    fn make_pay_txn(sender_pk: &[u8; 32]) -> Transaction {
        use algo_types::{Round, TxnType};
        Transaction {
            txn_type: TxnType::Pay,
            sender: Address(*sender_pk),
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            ..Transaction::default()
        }
    }

    #[tokio::test]
    async fn transaction_sign_round_trips_through_verify() {
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;

        // Generate a key, then sign a payment txn with that sender.
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let addr_str = body["address"].as_str().unwrap().to_string();
        let sender_pk = Address::from_algorand_string(&addr_str).unwrap().0;

        let txn = make_pay_txn(&sender_pk);
        let txn_bytes = rmp_serde::to_vec_named(&txn).unwrap();

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let (s, body) = post(
            &router,
            "/transaction/sign",
            json!({
                "wallet_handle_token": token,
                "transaction": B64.encode(&txn_bytes),
                "wallet_password": pwd,
            }),
        )
        .await;
        assert_eq!(s, 200, "sign: {body}");
        let signed_b64 = body["signed_transaction"].as_str().unwrap();
        let signed_bytes = B64.decode(signed_b64).unwrap();

        // Decode the signed-transaction blob and verify via the
        // production validation path — anything kmd-rust signs must
        // pass go-algorand-equivalent verification.
        let signed: algo_types::SignedTransaction = rmp_serde::from_slice(&signed_bytes).unwrap();
        algo_validate::signature::verify_single_sig(&signed).expect("signature must verify");
    }

    #[tokio::test]
    async fn transaction_sign_wrong_password_returns_400() {
        let pwd = "right";
        let (router, _tmp, token) = make_unlocked(pwd).await;
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let addr_str = body["address"].as_str().unwrap().to_string();
        let sender_pk = Address::from_algorand_string(&addr_str).unwrap().0;
        let txn = make_pay_txn(&sender_pk);
        let txn_bytes = rmp_serde::to_vec_named(&txn).unwrap();

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let (s, body) = post(
            &router,
            "/transaction/sign",
            json!({
                "wallet_handle_token": token,
                "transaction": B64.encode(&txn_bytes),
                "wallet_password": "WRONG",
            }),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn transaction_sign_undecodeable_returns_could_not_decode_tx() {
        let (router, _tmp, token) = make_unlocked("pw").await;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let (s, body) = post(
            &router,
            "/transaction/sign",
            json!({
                "wallet_handle_token": token,
                "transaction": B64.encode(b"\xff\xff\xff not a txn"),
                "wallet_password": "pw",
            }),
        )
        .await;
        assert_eq!(s, 400, "{body}");
        assert_eq!(body["message"], "could not decode transaction");
    }

    #[tokio::test]
    async fn program_sign_returns_64_byte_signature() {
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let addr = body["address"].as_str().unwrap().to_string();

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let program = b"\x02\x20\x01\x01\x22\x43"; // tiny TEAL
        let (s, body) = post(
            &router,
            "/program/sign",
            json!({
                "wallet_handle_token": token,
                "address": addr,
                "data": B64.encode(program),
                "wallet_password": pwd,
            }),
        )
        .await;
        assert_eq!(s, 200, "{body}");
        let sig = B64.decode(body["sig"].as_str().unwrap()).unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[tokio::test]
    async fn program_sign_bad_token_and_bad_address_returns_401_not_400() {
        // Regression for Codex PR #359 round 1 (P2):
        // Go's /program/sign authenticates BEFORE decoding the
        // address (handlers.go:891 then :898).  An unauthenticated
        // request with a malformed address must return 401, not
        // 400 "could not decode address".
        let (router, _tmp) = make_router();
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let (s, body) = post(
            &router,
            "/program/sign",
            json!({
                "wallet_handle_token": "bogus",
                "address": "NOT-AN-ADDRESS",
                "data": B64.encode(b"\x02"),
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401, "{body}");
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn program_sign_bad_address_returns_could_not_decode_address() {
        let (router, _tmp, token) = make_unlocked("pw").await;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let (s, body) = post(
            &router,
            "/program/sign",
            json!({
                "wallet_handle_token": token,
                "address": "NOT-AN-ADDRESS",
                "data": B64.encode(b"\x02"),
                "wallet_password": "pw",
            }),
        )
        .await;
        assert_eq!(s, 400);
        assert_eq!(body["message"], "could not decode address");
    }

    #[tokio::test]
    async fn multisig_sign_2_of_3_threshold_met() {
        // Import a 2-of-3 multisig where signers 0 and 1 are in this
        // wallet; round-trip a fresh signature, then add the second
        // subsig and verify the merged multisig.
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;

        // Generate two wallet keys (signers 0 and 1).
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let pk0 = Address::from_algorand_string(body["address"].as_str().unwrap())
            .unwrap()
            .0;
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let pk1 = Address::from_algorand_string(body["address"].as_str().unwrap())
            .unwrap()
            .0;
        // Third signer never participates — just need a third PK for
        // the preimage.
        let pk2 = [0x33u8; 32];

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let pks_b64 = vec![B64.encode(pk0), B64.encode(pk1), B64.encode(pk2)];
        // Import the multisig preimage so /multisig/sign can find it.
        let (_, body) = post(
            &router,
            "/multisig/import",
            json!({
                "wallet_handle_token": token,
                "multisig_version": 1,
                "threshold": 2,
                "pks": pks_b64,
            }),
        )
        .await;
        let msig_addr = body["address"].as_str().unwrap().to_string();
        let msig_pk = Address::from_algorand_string(&msig_addr).unwrap().0;

        // Build a payment from the multisig sender.
        let txn = make_pay_txn(&msig_pk);
        let txn_bytes = rmp_serde::to_vec_named(&txn).unwrap();

        // First signer (pk0) — empty partial → fresh-sign path.
        let (s, body) = post(
            &router,
            "/multisig/sign",
            json!({
                "wallet_handle_token": token,
                "transaction": B64.encode(&txn_bytes),
                "public_key": B64.encode(pk0),
                "wallet_password": pwd,
            }),
        )
        .await;
        assert_eq!(s, 200, "1st subsig: {body}");
        let partial1: MultisigSig =
            rmp_serde::from_slice(&B64.decode(body["multisig"].as_str().unwrap()).unwrap())
                .unwrap();

        // Convert partial1 → wire shape for the next request.
        let partial1_wire = json!({
            "v": partial1.version,
            "thr": partial1.threshold,
            "subsig": partial1.subsigs.iter().map(|s| {
                if s.signature == [0u8; 64] {
                    json!({"pk": B64.encode(s.public_key)})
                } else {
                    json!({"pk": B64.encode(s.public_key), "s": B64.encode(s.signature)})
                }
            }).collect::<Vec<_>>(),
        });

        // Second signer (pk1) — extend the partial.
        let (s, body) = post(
            &router,
            "/multisig/sign",
            json!({
                "wallet_handle_token": token,
                "transaction": B64.encode(&txn_bytes),
                "public_key": B64.encode(pk1),
                "partial_multisig": partial1_wire,
                "wallet_password": pwd,
            }),
        )
        .await;
        assert_eq!(s, 200, "2nd subsig: {body}");

        let merged: MultisigSig =
            rmp_serde::from_slice(&B64.decode(body["multisig"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(merged.subsigs.len(), 3);
        // Both pk0 and pk1 now carry a non-zero signature.
        let signed_count = merged
            .subsigs
            .iter()
            .filter(|s| s.signature != [0u8; 64])
            .count();
        assert_eq!(signed_count, 2, "two subsigs should be filled");
    }

    #[tokio::test]
    async fn multisig_sign_rejects_signer_outside_msig_preimage() {
        // Mirrors go-algorand's TestMultisigSignWithWrongSigner
        // (test/e2e-go/kmd/e2e_kmd_wallet_multisig_test.go): a
        // 2-of-3 multisig is created from three public keys, two of
        // which (pk1, pk2) are generated in this wallet; signing
        // with a public key that was never part of the preimage
        // (pk3, not imported) must be rejected rather than silently
        // producing a signature.
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;

        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let pk1 = Address::from_algorand_string(body["address"].as_str().unwrap())
            .unwrap()
            .0;
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let pk2 = Address::from_algorand_string(body["address"].as_str().unwrap())
            .unwrap()
            .0;
        // Some public key we haven't imported — mirrors Go's
        // `pk3 := crypto.PublicKey{1, 1, ..., 1}`.
        let pk3 = [1u8; 32];

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let pks_b64 = vec![B64.encode(pk1), B64.encode(pk2), B64.encode(pk3)];
        let (_, body) = post(
            &router,
            "/multisig/import",
            json!({
                "wallet_handle_token": token,
                "multisig_version": 1,
                "threshold": 2,
                "pks": pks_b64,
            }),
        )
        .await;
        let msig_addr = body["address"].as_str().unwrap().to_string();
        let msig_pk = Address::from_algorand_string(&msig_addr).unwrap().0;

        // Sender is the multisig address itself, matching Go's test.
        let txn = make_pay_txn(&msig_pk);
        let txn_bytes = rmp_serde::to_vec_named(&txn).unwrap();

        // Attempt to sign with pk3 — never imported into this wallet, so
        // it has no private key material here even though it's part of
        // the multisig preimage. Must fail, not silently no-op sign.
        let (s, body) = post(
            &router,
            "/multisig/sign",
            json!({
                "wallet_handle_token": token,
                "transaction": B64.encode(&txn_bytes),
                "public_key": B64.encode(pk3),
                "wallet_password": pwd,
            }),
        )
        .await;
        assert_ne!(s, 200, "signing with an unimported key must fail: {body}");
        assert_eq!(body["error"], true);
    }

    #[tokio::test]
    async fn multisig_signprogram_legacy_and_modern_differ() {
        // Regression for Codex PR #359 round 1 (P1):
        // Go's /multisig/signprogram supports use_legacy_msig=true
        // (signs the "Program"||data tag, sqlite.go:1302) and
        // use_legacy_msig=false (signs MultisigProgram{Addr, Program}).
        // The two paths MUST be wired and produce different
        // signatures (different signing messages → different sigs).
        let pwd = "pw";
        let (router, _tmp, token) = make_unlocked(pwd).await;

        // Generate one wallet key, build a 1-of-1 multisig with it.
        let (_, body) = post(&router, "/key", json!({"wallet_handle_token": token})).await;
        let pk = Address::from_algorand_string(body["address"].as_str().unwrap())
            .unwrap()
            .0;

        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let (_, body) = post(
            &router,
            "/multisig/import",
            json!({
                "wallet_handle_token": token,
                "multisig_version": 1,
                "threshold": 1,
                "pks": vec![B64.encode(pk)],
            }),
        )
        .await;
        let msig_addr = body["address"].as_str().unwrap().to_string();

        let program = b"\x02\x20\x01\x01\x22\x43";
        let make_req = |legacy: bool| {
            json!({
                "wallet_handle_token": token,
                "address": msig_addr,
                "data": B64.encode(program),
                "public_key": B64.encode(pk),
                "wallet_password": pwd,
                "use_legacy_msig": legacy,
            })
        };

        let (s, body) = post(&router, "/multisig/signprogram", make_req(false)).await;
        assert_eq!(s, 200, "modern: {body}");
        let modern: MultisigSig =
            rmp_serde::from_slice(&B64.decode(body["multisig"].as_str().unwrap()).unwrap())
                .unwrap();

        let (s, body) = post(&router, "/multisig/signprogram", make_req(true)).await;
        assert_eq!(s, 200, "legacy: {body}");
        let legacy: MultisigSig =
            rmp_serde::from_slice(&B64.decode(body["multisig"].as_str().unwrap()).unwrap())
                .unwrap();

        // Same key signs both, but the signing messages differ
        // ("Program"||data vs "MultisigProgram"||addr||data), so
        // the resulting subsig signatures must NOT match.
        assert_ne!(
            modern.subsigs[0].signature, legacy.subsigs[0].signature,
            "legacy vs modern multisig signprogram must produce different signatures"
        );

        // Full parity with Go's TestMultisigSignProgram
        // (e2e_kmd_wallet_multisig_test.go:384): each signature must
        // verify under `algo_validate::logicsig_sanity_check` when
        // attached to the LogicSig field matching its own tag (`msig`
        // for legacy "Program"||data, `lmsig` for modern
        // "MultisigProgram"||addr||data), and must FAIL verification
        // (`transactions.MultisigVerify` returning "At least one signature
        // didn't pass verification" in Go) when attached to the wrong
        // field.
        let msig_pk = Address::from_algorand_string(&msig_addr).unwrap();
        let stx_authorized_by_msig = algo_types::SignedTransaction {
            txn: make_pay_txn(&msig_pk.0),
            ..Default::default()
        };
        let lsig_program = serde_bytes::ByteBuf::from(program.to_vec());
        // go's test runs `transactions.MultisigVerify` on each, with no consensus
        // gate: allow both the legacy `msig` and the `lmsig` field.
        let consensus = algo_types::consensus::ConsensusParams {
            logic_sig_msig: true,
            logic_sig_lmsig: true,
            ..algo_types::consensus::consensus_params_for_version(
                algo_types::consensus::CONSENSUS_CURRENT_VERSION,
            )
            .expect("the current protocol is built in")
        };

        let modern_correctly_tagged = algo_types::LogicSig {
            logic: lsig_program.clone(),
            lmsig: Some(modern.clone()),
            ..Default::default()
        };
        algo_validate::logicsig_sanity_check(
            &stx_authorized_by_msig,
            &modern_correctly_tagged,
            &consensus,
        )
        .expect("modern signature must verify against MultisigProgram||addr||program");

        let modern_wrongly_tagged = algo_types::LogicSig {
            logic: lsig_program.clone(),
            msig: Some(modern),
            ..Default::default()
        };
        algo_validate::logicsig_sanity_check(
            &stx_authorized_by_msig,
            &modern_wrongly_tagged,
            &consensus,
        )
        .expect_err("modern signature must NOT verify as a legacy Program||data signature");

        let legacy_correctly_tagged = algo_types::LogicSig {
            logic: lsig_program.clone(),
            msig: Some(legacy.clone()),
            ..Default::default()
        };
        algo_validate::logicsig_sanity_check(
            &stx_authorized_by_msig,
            &legacy_correctly_tagged,
            &consensus,
        )
        .expect("legacy signature must verify against Program||program");

        let legacy_wrongly_tagged = algo_types::LogicSig {
            logic: lsig_program,
            lmsig: Some(legacy),
            ..Default::default()
        };
        algo_validate::logicsig_sanity_check(
            &stx_authorized_by_msig,
            &legacy_wrongly_tagged,
            &consensus,
        )
        .expect_err("legacy signature must NOT verify as a modern MultisigProgram signature");
    }

    #[tokio::test]
    async fn sign_routes_reject_invalid_token() {
        let (router, _tmp) = make_router();
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let zero = Address([0u8; 32]).to_algorand_string();
        let valid_txn_bytes = rmp_serde::to_vec_named(&Transaction::default()).unwrap();

        // /transaction/sign: auth-before-tx-decode → 401 even with garbage tx.
        let (s, _) = post(
            &router,
            "/transaction/sign",
            json!({
                "wallet_handle_token": "bogus",
                "transaction": B64.encode(&valid_txn_bytes),
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401);

        // /program/sign: address-before-auth → 401 with valid addr.
        let (s, _) = post(
            &router,
            "/program/sign",
            json!({
                "wallet_handle_token": "bogus",
                "address": zero,
                "data": B64.encode(b"\x02"),
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401);

        // /multisig/sign and /multisig/signprogram both auth first.
        let (s, _) = post(
            &router,
            "/multisig/sign",
            json!({
                "wallet_handle_token": "bogus",
                "transaction": B64.encode(&valid_txn_bytes),
                "public_key": B64.encode([0u8; 32]),
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401);
        let (s, _) = post(
            &router,
            "/multisig/signprogram",
            json!({
                "wallet_handle_token": "bogus",
                "address": zero,
                "data": B64.encode(b"\x02"),
                "public_key": B64.encode([0u8; 32]),
                "wallet_password": "x",
            }),
        )
        .await;
        assert_eq!(s, 401);
    }

    /// Helper that lets us post a body with a non-POST method (used
    /// for DELETE /v1/key, which carries its body the same way Go's
    /// gorilla/mux handler does).
    async fn post_method(
        router: &Router,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    /// Sanity check we're using insecure scrypt only via
    /// `allow_unsafe_scrypt`; production defaults are still gated.
    #[test]
    fn production_scrypt_defaults_are_above_floor() {
        assert!(DEFAULT_SCRYPT_N as u32 >= crate::crypto::MIN_SCRYPT_N);
        assert!(DEFAULT_SCRYPT_R as u32 >= crate::crypto::MIN_SCRYPT_R);
        assert!(DEFAULT_SCRYPT_P as u32 >= crate::crypto::MIN_SCRYPT_P);
    }
}
