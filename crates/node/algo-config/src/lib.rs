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

//! `config.json` loading + version migration — go-algorand's `config.Local`
//! equivalent (issue #754, part of epic #745 / Phase 16).
//!
//! This crate is the **foundational plumbing only**: a small,
//! genuinely-extensible mechanism that mirrors go-algorand's exact
//! partial-overlay + version-migration semantics
//! (`../go-algorand/config/{localTemplate,config,migrate}.go`), seeded with
//! a handful of proof-of-concept fields. Per-area field gaps (networking,
//! storage, REST/API, catchup, agreement, telemetry) are separate
//! follow-up issues under epic #745 that add many more fields to
//! [`Local`] using the same mechanism — see "Adding a new field" below.
//!
//! # The mechanism, mapped to go-algorand
//!
//! | go-algorand | algod-rust |
//! |---|---|
//! | `Local` struct + `version[N]:"default"` struct tags (`localTemplate.go`) | [`Local`] struct + a [`VersionedDefault`] static per field |
//! | `defaultLocal` (generated, fully materialized at the latest version) | `Local::default()` (calls [`Local::default_at_version`]`(`[`LATEST_VERSION`]`)`) |
//! | `loadConfigFromFile`: `c = defaultLocal; c.Version = 0; json.Decode` (partial overlay for free) | [`serde`] `#[serde(default = "...")]` **per field** — every field falls back to its own latest-version default when absent from the JSON, while `version` falls back to `0` (its `u32::default()`), exactly mirroring go's explicit "reset to 0 so we get the version from the loaded file" |
//! | `migrate(cfg Local)` (`migrate.go:39`) | [`Local::migrate`] |
//! | `GetVersionedDefaultLocalConfig(version)` (`migrate.go:181`) | [`VersionedDefault::at`] |
//! | `SaveNonDefaultValuesToFile` (`localTemplate.go:722`) | [`Local::to_json_minimized`] / [`Local::save_non_default_to_path`] |
//! | `config.json` / `ConfigFilename` | [`CONFIG_FILENAME`] |
//!
//! # Adding a new field (for the per-area follow-up issues)
//!
//! 1. Add the field to the [`Local`] struct with `#[serde(rename = "GoFieldName", default = "default_my_field")]`
//!    (use the exact go field name for `rename` when porting a real
//!    `config.Local` field, so an operator's real `config.json` round-trips
//!    byte-for-byte for that field).
//! 2. Add a `static MY_FIELD: VersionedDefault<T> = VersionedDefault::new(&[...]);`
//!    with one `(version, || default)` entry per `version[N]:"default"` tag
//!    the field carries in `../go-algorand/config/localTemplate.go` (or, for
//!    an algod-rust-only field with no go equivalent, a single `(0, || default)`
//!    entry). `T` only needs `Default` (+ `PartialEq` for migration) — it does
//!    **not** need to be `Copy`, so `String`/`Vec`/map-typed fields work too.
//! 3. Add `field: MY_FIELD.at(version),` to [`Local::default_at_version`].
//! 4. Add `fn default_my_field() -> T { MY_FIELD.at(LATEST_VERSION) }` and
//!    reference it from the field's `#[serde(default = "...")]`.
//! 5. Add `migrate_field(&mut self.my_field, &MY_FIELD, cur, next);` to
//!    [`Local::migrate`]'s per-step block.
//! 6. If the field's highest tag exceeds the current [`LATEST_VERSION`],
//!    bump the constant — `latest_version_matches_max_field_tag` (in this
//!    crate's tests) enforces they stay in sync.
//!
//! # Explicitly out of scope for this issue
//!
//! - The remaining `config.Local` fields with no underlying algod-rust
//!   feature to gate yet (message-hash-bucket dedup filtering, DHT peer
//!   discovery, vote compression, ed25519 batch verification, per-IP
//!   priority peers, reserved-FD accounting, X-Forwarded-For handling,
//!   request logging, DNS security flags) — tracked by epic #745's
//!   networking follow-up rather than added here as no-op knobs (see
//!   PR description for #748 for the full enumerated list with go
//!   defaults and disposition).
//! - `enrichNetworkingConfig`'s field-level post-load normalization.
//!   Issue #788 (the "#748 follow-up" this note used to point at) resolved
//!   this: algod-rust deliberately keeps `NetAddress` as a
//!   CLI-flag-per-subcommand concept (`relay --bind-address`, required;
//!   `participate --listen-address`, optional) rather than promoting it to
//!   a `Local` field, because neither of go's other two side effects has a
//!   real behavior to gate here (`EnableLedgerService`/`EnableBlockService`
//!   are already documented no-ops; `PublicAddress` is still round-trip
//!   only) — unifying onto a shared field would just relocate, not close,
//!   those gaps. The one side effect that *does* have a real algod-rust
//!   equivalent — the `GossipFanout` bump for a listen-server node — is
//!   implemented as [`Local::gossip_fanout_for_listen_server`], called
//!   explicitly by `relay`/`participate` once each knows it is (or isn't)
//!   acting as a listen server, rather than firing automatically off a
//!   `Local` field that doesn't exist.
//! - Wiring every field into actual runtime behavior — left to the owning
//!   per-area issue, since each one needs to decide the exact
//!   CLI-flag/TOML/`config.json` precedence for its own fields. #748 wires
//!   `max_connections_per_ip`, `incoming_connections_limit`,
//!   `broadcast_connections_limit`, `connections_rate_limiting_count`/
//!   `_window_seconds`, `tls_cert_file`/`tls_key_file`,
//!   `enable_gossip_service`/`enable_block_service`/
//!   `enable_gossip_block_service`, `disable_api_auth`, and
//!   `block_service_mem_cap` into `algo-network`/`algo-rest-api` — see that
//!   issue's PR description for exactly which code path each one drives.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub mod algocfg;

/// Filename go-algorand (and algod-rust) reads relative to the node's data
/// directory. Go: `config.ConfigFilename` (`config/config.go:61`).
pub const CONFIG_FILENAME: &str = "config.json";

/// Highest version any field on [`Local`] carries a tag for. Every field's
/// version history in this file must top out at or below this value; the
/// `latest_version_matches_max_field_tag` test enforces that they stay in
/// sync, mirroring go's `!!! WARNING !!!` comment on `Local.Version`
/// ("This field tag must be updated any time we add a new version").
///
/// Bumped from 35 to 38 by issue #768 (`DHTMode` carries `version[38]`
/// upstream, `localTemplate.go:638`) — go's own `Local.Version` struct tag
/// already lists every version through 38 at this repo's `v5.0.1-stable`
/// pin, so this only catches algod-rust's own field set up to what a real
/// field here now needs, not a new upstream version.
pub const LATEST_VERSION: u32 = 38;

/// Errors from loading, migrating, or saving a [`Local`] config.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists but could not be read (permissions, I/O failure,
    /// etc.) — NOT raised for a merely-absent file, which is treated as
    /// "use defaults" (see [`Local::load_from_data_dir`]).
    #[error("failed to read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The file's JSON could not be parsed into [`Local`].
    #[error("failed to parse {path} as {CONFIG_FILENAME}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    /// The loaded config's `version` is newer than this binary knows about.
    /// Mirrors go's guard in `migrate()` (`migrate.go:44`:
    /// `if cfg.Version > latestConfigVersion { err = ... }`) — an untrusted
    /// or hand-edited `config.json` claiming a future version must be
    /// rejected with an error rather than silently misbehaving or panicking.
    #[error(
        "config.json version {found} is newer than this binary supports (latest known version is {latest})"
    )]
    VersionTooNew { found: u32, latest: u32 },

    /// Serializing a [`Local`] back to JSON failed (should not happen for
    /// this struct's field types; kept for forward-compatibility as fields
    /// are added).
    #[error("failed to encode config as JSON: {0}")]
    Encode(#[source] serde_json::Error),

    /// [`algocfg::get_property`]/[`algocfg::set_property`]/
    /// [`algocfg::reset_property`] were asked about a name that isn't a
    /// [`Local`] field. Go: `"unknown property named '%s'"`
    /// (`cmd/algocfg/getCommand.go:76`, `setCommand.go:87`,
    /// `resetCommand.go:84,92`).
    #[error("unknown property named '{name}'")]
    UnknownProperty { name: String },

    /// [`algocfg::set_property`] was given a value that doesn't parse as
    /// the field's type. Go: the per-`reflect.Kind` parse errors in
    /// `setFieldValue` (`cmd/algocfg/setCommand.go:94`).
    #[error("error setting property '{name}' -> '{value}': {reason}")]
    InvalidPropertyValue {
        name: String,
        value: String,
        reason: String,
    },

    /// [`algocfg::config_for_profile`] was given a name not in
    /// [`algocfg::profile_names`]. Go: `"unknown profile provided: '%s' is
    /// not in list of valid profiles: %s"`
    /// (`cmd/algocfg/profileCommand.go:269`).
    #[error("unknown profile provided: '{name}' is not in list of valid profiles: {valid}")]
    UnknownProfile { name: String, valid: String },
}

/// One field's version-tagged default-value history, mirroring go's
/// `version[N]:"default"` struct-tag convention
/// (`../go-algorand/config/localTemplate.go`). Entries MUST be sorted
/// ascending by version and MUST include an entry at version 0 (mirrors
/// every field in go's generated `defaultLocal` having a value from version
/// 0 onward).
/// One `(version, default-value constructor)` entry in a
/// [`VersionedDefault`]'s history. A type alias keeps the entries slice
/// type from tripping clippy's `type_complexity` lint.
pub type VersionedDefaultEntry<T> = (u32, fn() -> T);

pub struct VersionedDefault<T: 'static> {
    /// `(version, default-value constructor)` pairs, ascending by version.
    entries: &'static [VersionedDefaultEntry<T>],
}

impl<T: Default> VersionedDefault<T> {
    /// Build a version history from its `(version, default)` entries.
    pub const fn new(entries: &'static [VersionedDefaultEntry<T>]) -> Self {
        Self { entries }
    }

    /// What this field's default value would be at `version`, replaying
    /// version tags in ascending order — go's
    /// `GetVersionedDefaultLocalConfig` (`config/migrate.go:181`). Before
    /// this field's first tag applies, the value is `T::default()` —
    /// Rust's zero value, matching go's untagged zero value (e.g. `0` for
    /// `int`, `false` for `bool`, `""` for `string`).
    ///
    /// `T` only needs [`Default`] here (not `Copy`) — each matching entry's
    /// constructor is called fresh, never duplicated from a prior value.
    pub fn at(&self, version: u32) -> T {
        let mut chosen: T = T::default();
        for (v, f) in self.entries {
            if *v <= version {
                chosen = f();
            } else {
                break;
            }
        }
        chosen
    }

    /// Whether this field carries an explicit `version[version]` tag —
    /// go's `reflect.StructTag(...).Lookup("version[N]")`'s `hasTag`.
    pub fn has_tag(&self, version: u32) -> bool {
        self.entries.iter().any(|(v, _)| *v == version)
    }

    /// The highest version this field has an explicit tag for.
    pub fn max_tag_version(&self) -> u32 {
        self.entries.iter().map(|(v, _)| *v).max().unwrap_or(0)
    }
}

/// Advance one field forward by one version step, in place — the body of
/// go's `migrate()` loop (`config/migrate.go:39`) for a single field,
/// generalized over `T`. Only fires when `history` has an explicit tag at
/// `next_version` (mirrors `hasTag`) AND `*current` is still exactly equal
/// to what the default would have been at `cur_version` (mirrors go's
/// per-kind `reflect.Value...Int()/Bool()/String()` equality check) — i.e.
/// the operator never explicitly overrode this field away from its old
/// default. An explicit override is therefore preserved across every
/// future version step, forever.
fn migrate_field<T: Default + PartialEq>(
    current: &mut T,
    history: &VersionedDefault<T>,
    cur_version: u32,
    next_version: u32,
) {
    if !history.has_tag(next_version) {
        return;
    }
    let default_at_current = history.at(cur_version);
    if *current == default_at_current {
        *current = history.at(next_version);
    }
}

// --- Per-field version histories -------------------------------------------
//
// Real go-algorand fields keep go's exact field name (for `#[serde(rename)]`)
// and exact version-tag boundaries, so an operator's real `config.json`
// value for these fields carries the same meaning at the same version
// number in both implementations. algod-rust-only fields (no go equivalent)
// get a single version-0 entry.

/// Go: `MaxConnectionsPerIP int` `version[3]:"30" version[27]:"15" version[35]:"8"`
/// (`localTemplate.go:68`).
static MAX_CONNECTIONS_PER_IP: VersionedDefault<i64> =
    VersionedDefault::new(&[(3, || 30), (27, || 15), (35, || 8)]);

/// Go: `IncomingConnectionsLimit int` `version[0]:"-1" version[1]:"10000"
/// version[17]:"800" version[27]:"2400"` (`localTemplate.go:107`).
static INCOMING_CONNECTIONS_LIMIT: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || -1), (1, || 10_000), (17, || 800), (27, || 2_400)]);

/// Go: `EnableP2P bool` `version[31]:"false"` (`localTemplate.go:619`).
static ENABLE_P2P: VersionedDefault<bool> = VersionedDefault::new(&[(31, || false)]);

/// Go: `EnableP2PHybridMode bool` `version[34]:"false"` (`localTemplate.go:624`).
static ENABLE_P2P_HYBRID_MODE: VersionedDefault<bool> = VersionedDefault::new(&[(34, || false)]);

/// Go: `P2PHybridIncomingConnectionsLimit int` `version[34]:"1200"`
/// (`localTemplate.go:139`) — the `IncomingConnectionsLimit` equivalent for
/// the P2P side of a hybrid-mode node; consumed by
/// [`Local::adjust_connection_limits`] (go: `AdjustConnectionLimits`,
/// `config/localTemplate.go:1012`).
static P2P_HYBRID_INCOMING_CONNECTIONS_LIMIT: VersionedDefault<i64> =
    VersionedDefault::new(&[(34, || 1_200)]);

/// Go: `P2PPersistPeerID bool` `version[29]:"false"` (`localTemplate.go:642`).
static P2P_PERSIST_PEER_ID: VersionedDefault<bool> = VersionedDefault::new(&[(29, || false)]);

/// Go: `GossipFanout int` `version[0]:"4"` (`localTemplate.go:52`).
static GOSSIP_FANOUT: VersionedDefault<i64> = VersionedDefault::new(&[(0, || 4)]);

/// Go: `BroadcastConnectionsLimit int` `version[4]:"-1"` (`localTemplate.go:148`).
/// `-1` means unbounded — issue #748 fixed algod-rust's prior hardcoded `35`
/// default, which diverged from go's real (unbounded) default.
static BROADCAST_CONNECTIONS_LIMIT: VersionedDefault<i64> = VersionedDefault::new(&[(4, || -1)]);

/// Go: `ConnectionsRateLimitingCount uint` `version[4]:"60"` (`localTemplate.go:351`).
static CONNECTIONS_RATE_LIMITING_COUNT: VersionedDefault<u64> =
    VersionedDefault::new(&[(4, || 60)]);

/// Go: `ConnectionsRateLimitingWindowSeconds uint` `version[4]:"1"`
/// (`localTemplate.go:345`).
static CONNECTIONS_RATE_LIMITING_WINDOW_SECONDS: VersionedDefault<u64> =
    VersionedDefault::new(&[(4, || 1)]);

/// Go: `TLSCertFile string` `version[0]:""` (`localTemplate.go:74`).
static TLS_CERT_FILE: VersionedDefault<String> = VersionedDefault::new(&[(0, || String::new())]);

/// Go: `TLSKeyFile string` `version[0]:""` (`localTemplate.go:77`).
static TLS_KEY_FILE: VersionedDefault<String> = VersionedDefault::new(&[(0, || String::new())]);

/// Go: `DisableAPIAuth bool` `version[30]:"false"` (`localTemplate.go:650`).
static DISABLE_API_AUTH: VersionedDefault<bool> = VersionedDefault::new(&[(30, || false)]);

/// Go: `EnableGossipService bool` `version[33]:"true"` (`localTemplate.go:407`).
static ENABLE_GOSSIP_SERVICE: VersionedDefault<bool> = VersionedDefault::new(&[(33, || true)]);

/// Go: `DisableNetworking bool` `version[16]:"false"` (`localTemplate.go:516`,
/// "disables all the incoming and outgoing communication a node would
/// perform. This is useful for certain testing situations."). Wired: when
/// `true`, `relay`/`participate` skip opening the WS-gossip listener,
/// dialing/DNS-discovering any WS-gossip peers, and starting the libp2p P2P
/// transport, plus `relay`'s block-catchup loop -- mirroring go's
/// `node.go`/`follower_node.go` `startNetwork` closures, both of which skip
/// `node.net.Start()` entirely under this flag (`catchup/service.go` and
/// `wsNetwork.go:380`/`2133` are the other upstream call sites, all gating
/// the same "no networking at all" behavior). See
/// `bin/algod-rust/src/commands/network_common.rs::networking_active`.
static DISABLE_NETWORKING: VersionedDefault<bool> = VersionedDefault::new(&[(16, || false)]);

/// Go: `EnableLedgerService bool` `version[7]:"false"` (`localTemplate.go:411`).
/// algod-rust has no ledger-serving HTTP service yet (no equivalent to go's
/// `LedgerService` full-ledger/catchpoint-over-the-wire endpoint) — this
/// field round-trips through `config.json` for parity but is a documented
/// no-op until that service exists.
static ENABLE_LEDGER_SERVICE: VersionedDefault<bool> = VersionedDefault::new(&[(7, || false)]);

/// Go: `EnableBlockService bool` `version[7]:"false"` (`localTemplate.go:415`).
static ENABLE_BLOCK_SERVICE: VersionedDefault<bool> = VersionedDefault::new(&[(7, || false)]);

/// Go: `EnableGossipBlockService bool` `version[8]:"true"` (`localTemplate.go:419`).
static ENABLE_GOSSIP_BLOCK_SERVICE: VersionedDefault<bool> = VersionedDefault::new(&[(8, || true)]);

/// Go: `BlockServiceMemCap uint64` `version[28]:"500000000"` (`localTemplate.go:616`).
/// This is a literal byte count (500,000,000 decimal), not `500 * 1024 *
/// 1024` — issue #748 fixed algod-rust's prior binary-MiB interpretation,
/// which diverged from go's exact byte count.
static BLOCK_SERVICE_MEM_CAP: VersionedDefault<u64> =
    VersionedDefault::new(&[(28, || 500_000_000)]);

/// Go: `ForceRelayMessages bool` `version[0]:"false"` (`localTemplate.go:340`).
static FORCE_RELAY_MESSAGES: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

/// Go: `DNSBootstrapID string` `version[0]:"<network>.algorand.network"
/// version[28]:"<network>.algorand.network?backup=<network>.algorand.net&dedup=<name>.algorand-<network>.(network|net)"`
/// (`localTemplate.go:188`). The `<network>`/`<name>` placeholders are
/// substituted by the DNS-bootstrap resolution code, not here.
static DNS_BOOTSTRAP_ID: VersionedDefault<String> = VersionedDefault::new(&[
    (0, || "<network>.algorand.network".to_string()),
    (28, || {
        "<network>.algorand.network?backup=<network>.algorand.net&dedup=<name>.algorand-<network>.(network|net)".to_string()
    }),
]);

/// Go: `CatchpointDir string` `version[31]:""` (`localTemplate.go:114`).
/// Originally adopted from go's 9-field hot/cold directory-splitting group
/// as a judgment-called subset (issue #749) that left
/// `HotDataDir`/`ColdDataDir`/`TrackerDBDir`/`BlockDBDir`/`CrashDBDir` as an
/// explicit architectural non-goal. Issue #953 (Phase 17 test-parity audit)
/// revisited that call: [`HOT_DATA_DIR`]/[`COLD_DATA_DIR`]/
/// [`TRACKER_DB_DIR`]/[`BLOCK_DB_DIR`]/[`CRASH_DB_DIR`] are now added below
/// and wired into `algod-rust participate`'s ledger/crash-db path
/// resolution (`bin/algod-rust/src/commands/participate.rs`'s
/// `resolve_resource_paths`). `CatchpointDir` itself keeps its existing
/// standalone `algod-rust catchpoint export`/`download` wiring
/// (`bin/algod-rust/src/commands/catchpoint.rs`) and is not cross-wired to
/// fall back onto `ColdDataDir` the way go's does — that finer cross-field
/// fallback is out of scope for #953, which only had to close the
/// per-resource *directory override* gap itself.
static CATCHPOINT_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `StateproofDir string` `version[31]:""` (`localTemplate.go:118`).
/// The directory of the state-proof worker's `stateproof.sqlite` (go
/// `StateproofGenesisDir`, issue #2681); empty falls back to `HotDataDir`,
/// as in go. The state-proof signing secrets stay in the participation
/// database, as go keeps them in its participation registry.
static STATEPROOF_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `HotDataDir string` `version[31]:""` (`localTemplate.go:93`). Issue
/// #953: an optional directory for data that is frequently accessed by the
/// node. When set, it becomes the fallback directory for `TrackerDBDir`
/// and `CrashDBDir` (see [`TRACKER_DB_DIR`]/[`CRASH_DB_DIR`]); when unset,
/// the ledger prefix's own directory (`--ledger-path`'s parent) is used,
/// matching today's pre-#953 behavior exactly.
static HOT_DATA_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `ColdDataDir string` `version[31]:""` (`localTemplate.go:100`).
/// Issue #953: an optional directory for data that is infrequently
/// accessed by the node. When set, it becomes the fallback directory for
/// `BlockDBDir` (see [`BLOCK_DB_DIR`]); when unset, the ledger prefix's own
/// directory is used, matching today's pre-#953 behavior exactly.
static COLD_DATA_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `TrackerDBDir string` `version[31]:""` (`localTemplate.go:105`,
/// "If not specified, the node will use the HotDataDir"). Issue #953:
/// overrides the directory `<prefix>.tracker.sqlite` opens in, independent
/// of where the block DB and crash DB live. Falls back to `HotDataDir`.
static TRACKER_DB_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `BlockDBDir string` `version[31]:""` (`localTemplate.go:108`, "If
/// not specified, the node will use the ColdDataDir"). Issue #953:
/// overrides the directory `<prefix>.block.sqlite` opens in. Falls back to
/// `ColdDataDir`.
static BLOCK_DB_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `CrashDBDir string` `version[31]:""` (`localTemplate.go:121`, "If
/// not specified, the node will use the HotDataDir"). Issue #953: overrides
/// the directory the agreement crash-recovery database (`crash.sqlite`)
/// opens in. Falls back to `HotDataDir`.
static CRASH_DB_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `LogFileDir string` `version[31]:""` (`localTemplate.go:125`, "If
/// not specified, the node will use the ColdDataDir"). **Formally
/// retired as a no-op** (issue #1137, decided after auditing this repo's
/// own deployment tooling): algod-rust logs exclusively to
/// stdout/`tracing` subscribers configured at process startup (see
/// `bin/algod-rust/src/main.rs`), and every piece of operational tooling
/// in this repo (`docker/docker-compose*.yml`, `ops/mixed-cluster*/`)
/// already captures node output via `docker logs`/stdout redirection, not
/// a rotated on-disk `node.log` file the way go's
/// `logging.CreateGlobalLogger` resolves via `ResolveLogPaths`. Adding a
/// parallel file-rotation subsystem would duplicate what every
/// containerized/systemd-supervised deployment of this node already gets
/// from its log driver, for no operational benefit. The field still
/// round-trips through `config.json` for forward/backward compatibility
/// with go-algorand config files, but is deliberately, permanently
/// ignored — see `docs/PROJECT_SCOPE.md`'s Operational Readiness section
/// for the recorded decision.
static LOG_FILE_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `LogArchiveDir string` `version[31]:""` (`localTemplate.go:129`, "If
/// not specified, the node will use the ColdDataDir"). **Formally retired
/// as a no-op** — see [`LOG_FILE_DIR`]'s doc comment (issue #1137);
/// algod-rust has no log-archival subsystem to redirect either half of,
/// by deliberate design rather than an open TODO.
static LOG_ARCHIVE_DIR: VersionedDefault<String> = VersionedDefault::new(&[(31, || String::new())]);

/// Go: `CatchpointInterval uint64` `version[7]:"10000"` (`localTemplate.go:399`).
/// Wired into the live block-apply loop (issue #770): `SqliteLedger::commit_block`
/// automatically exports a catchpoint file every `CatchpointInterval` rounds
/// when [`Local::stores_catchpoints`] resolves to `true`, matching go's
/// `catchpointTracker` (`ledger/catchpointtracker.go`).
static CATCHPOINT_INTERVAL: VersionedDefault<u64> = VersionedDefault::new(&[(7, || 10_000)]);

/// Go: `CatchpointFileHistoryLength int` `version[7]:"365"` (`localTemplate.go:401`).
/// Wired into the automatic-generation retention/pruning policy (issue
/// #770) — see [`Local::stores_catchpoints`] and
/// `algo_ledger::sqlite::SqliteLedger::configure_automatic_catchpoints`.
static CATCHPOINT_FILE_HISTORY_LENGTH: VersionedDefault<i64> =
    VersionedDefault::new(&[(7, || 365)]);

/// Go: `CatchpointTracking int64` `version[11]:"0"` (`localTemplate.go:447`).
/// Wired into [`Local::stores_catchpoints`]/[`Local::tracks_catchpoints`]
/// (issue #770), which mirror go's `config.Local.StoresCatchpoints`/
/// `TracksCatchpoints` (`config/localTemplate.go:1052-1080`) mode
/// resolution exactly, including the automatic-mode archival gate.
static CATCHPOINT_TRACKING: VersionedDefault<i64> = VersionedDefault::new(&[(11, || 0)]);

/// Go: `Archival bool` `version[0]:"false"` (`localTemplate.go:49`).
///
/// algod-rust does not yet implement go's non-archival block-pruning
/// behavior (`Ledger.setDbLogging`/`trackerRegistry` "forget old blocks"
/// path) — every algod-rust node currently retains its full block
/// history regardless of this flag. This field is added now (issue #770,
/// narrower than a full archival-mode implementation) solely so
/// [`Local::stores_catchpoints`] can reproduce go's exact
/// `CatchpointTrackingModeAutomatic`/`CatchpointTrackingModeTracked`
/// mode-resolution gate (`config/localTemplate.go:1052-1069`), which
/// consults `cfg.Archival` for those two modes. It defaults to `false`,
/// matching go's own default — so a stock config with the default
/// `CatchpointTracking = 0` (automatic) does **not** auto-generate
/// catchpoints, exactly mirroring a stock non-archival go-algorand node.
/// Set `CatchpointTracking = 2` (Stored) to force generation regardless
/// of this flag, or set both `Archival = true` and leave `CatchpointTracking`
/// at its automatic/tracked default.
static ARCHIVAL: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

/// Go: `OptimizeAccountsDatabaseOnStartup bool` `version[10]:"false"`
/// (`localTemplate.go:439`). Wired into `SqliteLedger::vacuum_accounts_database`
/// (runs SQLite `VACUUM` on the tracker/accounts schema), matching go's
/// `Ledger.reloadLedger` calling `l.accts.vacuumDatabase` when this flag
/// (or a schema-upgrade-triggered `VacuumOnStartup`) is set
/// (`../go-algorand/ledger/ledger.go:268-272`).
static OPTIMIZE_ACCOUNTS_DATABASE_ON_STARTUP: VersionedDefault<bool> =
    VersionedDefault::new(&[(10, || false)]);

/// Go: `LedgerSynchronousMode int` `version[12]:"2"` (`localTemplate.go:455`).
/// `2` = SQLite `PRAGMA synchronous=FULL`. Wired into
/// `SqliteLedger::set_synchronous_mode`, applied to the main ledger
/// connection (tracker + attached block schema).
static LEDGER_SYNCHRONOUS_MODE: VersionedDefault<i64> = VersionedDefault::new(&[(12, || 2)]);

/// Go: `AccountsRebuildSynchronousMode int` `version[12]:"1"`
/// (`localTemplate.go:460`). `1` = SQLite `PRAGMA synchronous=NORMAL`.
/// Wired into the rebuild-shaped connections that bulk-load a fresh
/// accounts snapshot: `open_ledger_connection_with_sync_mode` (catchpoint
/// import/verify) and the catchpoint-sync orchestrator's `open_db`
/// (`crates/core/algo-ledger/src/sync/mod.rs`) — both previously hardcoded
/// `PRAGMA synchronous=NORMAL` unconditionally, matching this field's
/// default but with no way to override it.
static ACCOUNTS_REBUILD_SYNCHRONOUS_MODE: VersionedDefault<i64> =
    VersionedDefault::new(&[(12, || 1)]);

/// Go: `MaxCatchpointDownloadDuration time.Duration` `version[13]:"7200000000000"
/// version[28]:"43200000000000"` (`localTemplate.go:465`). Nanoseconds
/// (go's raw `time.Duration` JSON encoding). Wired into
/// `CatchpointDownloadConfig::timeout` (`algo-rest-client`), which
/// previously hardcoded a 30-minute timeout that matched neither of go's
/// real defaults (2h pre-version-28, 12h from version 28 onward).
static MAX_CATCHPOINT_DOWNLOAD_DURATION: VersionedDefault<i64> =
    VersionedDefault::new(&[(13, || 7_200_000_000_000), (28, || 43_200_000_000_000)]);

/// Go: `MinCatchpointFileDownloadBytesPerSecond uint64` `version[13]:"20480"`
/// (`localTemplate.go:470`). Wired into `CatchpointDownloadConfig`'s
/// per-chunk stall-detection timeout, mirroring (not byte-for-byte
/// replicating) go's `ledgerFetcher.go` watchdog-stream-reader formula.
static MIN_CATCHPOINT_FILE_DOWNLOAD_BYTES_PER_SECOND: VersionedDefault<u64> =
    VersionedDefault::new(&[(13, || 20_480)]);

/// Go: `DisableLedgerLRUCache bool` `version[27]:"false"` (`localTemplate.go:593`).
/// Wired into `MerkleTrieCache`'s eviction: when set, `evict()` becomes a
/// no-op, matching go's "disables LRU caches in ledger... SHOULD NOT be
/// used for other reasons than testing" (performance-degrading by
/// design, not a not-applicable knob — algod-rust's merkle trie page
/// cache is a real LRU implementation, see `merkle_cache.rs`).
static DISABLE_LEDGER_LRU_CACHE: VersionedDefault<bool> = VersionedDefault::new(&[(27, || false)]);

// --- REST/API fields (issue #751) ------------------------------------------

/// Go: `EndpointAddress string` `version[0]:"127.0.0.1:0"`
/// (`localTemplate.go:170`). The headline finding of issue #751: go always
/// starts the REST API server (`daemon/algod/server.go` unconditionally
/// calls `Start`, using this as the bind address — there is no "off"
/// switch upstream), while algod-rust's `--rest-listen` previously had no
/// default at all, meaning "no REST" was the out-of-the-box behavior. No
/// documented rationale for that opt-in default was found anywhere
/// (`cli.rs`'s own doc comment only cited pre-TASK-79 migration inertia) —
/// **decision recorded here: align with go's always-on ephemeral-port
/// default.** `bin/algod-rust/src/commands/participate.rs`'s
/// `RestOptions::resolve` now falls back to this field when neither
/// `--rest-listen` nor `[rest].listen` is set, and treats an *explicit*
/// empty string as an algod-rust-only "disable REST" affordance (go's own
/// `addr == ""` falls back to binding port 80, which is not a real off
/// switch and doesn't fit `participate`'s REST-is-optional architecture).
static ENDPOINT_ADDRESS: VersionedDefault<String> =
    VersionedDefault::new(&[(0, || "127.0.0.1:0".to_string())]);

/// Go: `RestReadTimeoutSeconds int` `version[4]:"15"` (`localTemplate.go:176`).
/// Wired into `ApiServerConfig`/`ApiServer::serve` as an overall
/// per-request timeout alongside `rest_write_timeout_seconds` (see that
/// field's note for why the two collapse into one `tower_http::timeout`
/// layer rather than separate read/write phases).
static REST_READ_TIMEOUT_SECONDS: VersionedDefault<i64> = VersionedDefault::new(&[(4, || 15)]);

/// Go: `RestWriteTimeoutSeconds int` `version[4]:"120"` (`localTemplate.go:179`).
/// go's `net/http.Server` exposes independent `ReadTimeout`/`WriteTimeout`
/// phases; axum/hyper's server builder (`crates/node/algo-rest-api/src/
/// server.rs`) has no equivalent split, so both fields are wired together
/// into a single `tower_http::timeout::TimeoutLayer` bounding total
/// request-to-response time at `max(read, write)` — an approximation
/// documented at the call site, not a byte-for-byte port of go's two-phase
/// timeout.
static REST_WRITE_TIMEOUT_SECONDS: VersionedDefault<i64> = VersionedDefault::new(&[(4, || 120)]);

/// Go: `EnablePrivateNetworkAccessHeader bool` `version[35]:"false"`
/// (`localTemplate.go:173`). Wired into the REST router: when `true`, adds
/// `Access-Control-Allow-Private-Network: true` to CORS preflight
/// responses (Chrome's Private Network Access spec), matching go's
/// `daemon/algod/api/server/v2/dependencies.go` CORS middleware.
static ENABLE_PRIVATE_NETWORK_ACCESS_HEADER: VersionedDefault<bool> =
    VersionedDefault::new(&[(35, || false)]);

/// Go: `RestConnectionsSoftLimit uint64` `version[20]:"1024"`
/// (`localTemplate.go:544`). Wired into the REST router as a
/// `tower::limit::ConcurrencyLimitLayer` bound: once in-flight requests
/// reach this count, further requests wait rather than being admitted
/// immediately (go's soft limit governs a similar admission-queue
/// backpressure point, not an outright rejection).
static REST_CONNECTIONS_SOFT_LIMIT: VersionedDefault<u64> = VersionedDefault::new(&[(20, || 1024)]);

/// Go: `RestConnectionsHardLimit uint64` `version[20]:"2048"`
/// (`localTemplate.go:547`). Wired into `ApiServer::serve`'s accept loop:
/// once concurrently-open connections reach this count, further accepted
/// sockets are closed immediately rather than handed to the router,
/// mirroring go's `limitlistener.RejectingLimitListener`.
static REST_CONNECTIONS_HARD_LIMIT: VersionedDefault<u64> = VersionedDefault::new(&[(20, || 2048)]);

/// Go: `MaxAPIResourcesPerAccount uint64` `version[21]:"100000"`
/// (`localTemplate.go:552`). Wired into `AlgodNodeInterface::
/// max_api_resources_per_account`, replacing the prior hardcoded
/// trait-default-only `100_000` (same value, now genuinely configurable).
static MAX_API_RESOURCES_PER_ACCOUNT: VersionedDefault<u64> =
    VersionedDefault::new(&[(21, || 100_000)]);

/// Go: `EnableUsageLog bool` `version[24]:"false"` (`localTemplate.go:573`).
/// **Documented no-op** (same pattern as `enable_ledger_service`):
/// algod-rust has no 10Hz CPU/RAM usage sampling/logging machinery to gate
/// yet. Round-trips through `config.json` for forward compatibility;
/// wiring is deferred to whichever follow-up issue adds that sampler.
static ENABLE_USAGE_LOG: VersionedDefault<bool> = VersionedDefault::new(&[(24, || false)]);

/// Go: `MaxAPIBoxPerApplication uint64` `version[25]:"100000"`
/// (`localTemplate.go:577`). Same "hardcoded → genuinely configurable"
/// fix as `max_api_resources_per_account`.
static MAX_API_BOX_PER_APPLICATION: VersionedDefault<u64> =
    VersionedDefault::new(&[(25, || 100_000)]);

/// Go: `TxIncomingFilteringFlags uint32` `version[26]:"1"`
/// (`localTemplate.go:584`). **Documented no-op**: algod-rust's gossip
/// transaction-message ingestion has no per-message-hash dedup filtering
/// stage to gate (only pool-level duplicate-transaction rejection exists
/// today). Round-trips through `config.json`; wiring is deferred to
/// whichever follow-up issue adds that filtering layer.
static TX_INCOMING_FILTERING_FLAGS: VersionedDefault<u32> = VersionedDefault::new(&[(26, || 1)]);

/// Go: `txFilterRawMsg = 0x01` (`config/localTemplate.go`, unexported
/// constant next to `TxIncomingFilteringFlags`'s doc comment) -- checked for
/// raw tx message duplicates. See
/// [`Local::tx_filter_raw_msg_enabled`](Local::tx_filter_raw_msg_enabled).
const TX_FILTER_RAW_MSG: u32 = 0x01;

/// Go: `txFilterCanonical = 0x02` -- checked for canonical tx group
/// duplicates. See
/// [`Local::tx_filter_canonical_enabled`](Local::tx_filter_canonical_enabled).
const TX_FILTER_CANONICAL: u32 = 0x02;

/// Go: `EnableExperimentalAPI bool` `version[26]:"false"`
/// (`localTemplate.go:588`). Was previously a hardcoded trait-default
/// `false` with no config wiring at all (unlike `EnableDeveloperAPI`, this
/// one wasn't even conflated with `dev_mode` — it was simply unwireable).
/// Now a genuine, independent config toggle.
static ENABLE_EXPERIMENTAL_API: VersionedDefault<bool> = VersionedDefault::new(&[(26, || false)]);

/// Go: `EnableFollowMode bool` `version[27]:"false"` (`localTemplate.go:598`).
/// **Architectural decision recorded here (issue #751)**: algod-rust keeps
/// its existing separate `algod-rust follow` CLI subcommand
/// (`bin/algod-rust/src/commands/follow.rs`, `cli.rs`'s `Commands::Follow`)
/// rather than unifying follower behavior into a mode flag on
/// `participate`. Investigated whether the two-entry-point split was a
/// deliberate divergence or an accreted implementation choice: found no
/// documented rationale either way, but concluded unification is *not*
/// clearly the right call — `follow` is a genuinely different runtime
/// shape (no agreement service, no participation keys, no pool, a
/// different network-attachment path entirely) built and tested as its own
/// binary entry point, and collapsing it into a `participate --follow`
/// flag would require threading "agreement service absent" through every
/// code path `participate::run` currently assumes has one, for no
/// behavioral gain — `algod-rust follow` already does everything
/// `EnableFollowMode` does. This field therefore round-trips through
/// `config.json` for forward/inspection compatibility only; it is a
/// documented no-op that does not gate any runtime behavior, and the
/// `Follow` subcommand remains the one way to run in follower mode.
static ENABLE_FOLLOW_MODE: VersionedDefault<bool> = VersionedDefault::new(&[(27, || false)]);

/// Go: `EnableTxnEvalTracer bool` `version[27]:"false"` (`localTemplate.go:602`,
/// gates `ledger.go:125`'s attachment of a `logic.EvalTracer` to the
/// *live* `BlockEvaluator`, exposing per-transaction trace data via algod
/// APIs for already-applied blocks). **Documented no-op**: algod-rust's
/// `EvalTracer` machinery (`algo_avm::tracer::EvalTracer`) exists and is
/// already wired for *simulate* (`Simulator::new_with_developer_api`,
/// gated by `EnableDeveloperAPI`), but there is no live block-apply trace
/// capture/API-exposure path to gate — `apply_transaction`'s
/// `Option<&mut dyn EvalTracer>` parameter is always `None` on the real
/// apply path today. Adding that capture/exposure machinery is new
/// functionality, out of scope for a config-knob issue; this field
/// round-trips through `config.json` for forward compatibility.
static ENABLE_TXN_EVAL_TRACER: VersionedDefault<bool> = VersionedDefault::new(&[(27, || false)]);

/// Go: `TxIncomingFilterMaxSize uint64` `version[28]:"500000"`
/// (`localTemplate.go:612`). Same documented-no-op scope as
/// `tx_incoming_filtering_flags` (only relevant once that filtering layer
/// exists).
static TX_INCOMING_FILTER_MAX_SIZE: VersionedDefault<u64> =
    VersionedDefault::new(&[(28, || 500_000)]);

/// Go: `EnableDeveloperAPI bool` `version[9]:"false"` (`localTemplate.go:435`).
/// **Fixes a real conflation bug** (issue #751): `AlgodNodeInterface::
/// enable_developer_api` previously returned `self.dev_mode` directly —
/// the *same* flag that also drives instant-block-production dev mode —
/// rather than reading an independent config value. go's
/// `EnableDeveloperAPI` is a standalone flag: a production relay/
/// participation node can enable the developer API without being in dev
/// mode, and vice versa. Now independently configurable (default `false`,
/// matching go), with `--dev`'s existing convenience behavior of enabling
/// the developer API preserved as an OR (`config value || dev_mode`) —
/// dev mode remains *a* way to turn it on, not the *only* way.
static ENABLE_DEVELOPER_API: VersionedDefault<bool> = VersionedDefault::new(&[(9, || false)]);

// --- Catchup/sync fields (issue #753) ---------------------------------------
//
// Scope decisions recorded here (see issue #753's PR description for the
// full write-up):
//
// - `CatchupParallelBlocks` is the one field in this group with a real
//   behavioral gap, not just missing config plumbing: the live node's
//   periodic catchup path (`algo_ledger::CatchupService::sync_pass`) fetched
//   blocks strictly serially before this issue, with no worker pool at all.
//   That gap is now closed (`CatchupService::start_with_parallelism`); this
//   field supplies the live value.
// - `TxSyncTimeoutSeconds`/`TxSyncIntervalSeconds`/`TxSyncServeResponseSize`
//   have a matching `algo_network::TxSyncerConfig` with the same defaults
//   already. `TxSyncer::start` itself is never invoked anywhere in the live
//   node binary today (only `TxSyncerConfig::default().seen_cache_size` is
//   read, to size an unrelated seen-tx cache) — a real, separate gap tracked
//   by its own follow-up issue rather than absorbed here. These fields still
//   round-trip through `config.json` and are threaded into the
//   `TxSyncerConfig` `participate` constructs at startup.
// - Issue #1191 (split from #1149) triaged the remaining 4
//   `ForceFetchTransactions`/`TransactionSync*` fields:
//   - `ForceFetchTransactions` has a real, live wiring point after all —
//     `algo_network::WebsocketNetworkConfig::force_fetch_transactions`
//     already exists and is fully implemented (pins `wantTXGossip` to "yes"
//     at startup, mirroring go's `wn.relayMessages ||
//     wn.config.ForceFetchTransactions` gate in `network/wsNetwork.go` and
//     `network/p2pNetwork.go`); only the `config.json` plumbing from
//     `Local` into that struct was missing. Now wired the same way as
//     `EnableRequestLogger`/`UseXForwardedForAddressField` (issues
//     #1088/#1157) in `bin/algod-rust/src/commands/{participate,relay}.rs`.
//   - `EnableVerbosedTransactionSyncLogging`/`TransactionSyncDataExchangeRate`/
//     `TransactionSyncSignificantMessageThreshold` remain **not applicable**:
//     investigated and confirmed dead in go-algorand v5.0.1-stable itself —
//     these fields exist only in `config/localTemplate.go`/`local_defaults.go`
//     with zero consumers anywhere in non-test Go source (no `txnsync`
//     package, no adaptive rate-based tx-sync protocol at this pin; that
//     experiment was retired upstream). Now added as **documented no-op**
//     fields (matching the `PeerConnectionsUpdateInterval`-style pattern,
//     issue #1189) so they round-trip through `config.json` like every
//     other field, rather than staying silently absent.
// - The `TxBacklog*RateLimiting*`/congestion-manager group was originally a
//   9-field block judged entirely out of scope here (issue #753). Issue
//   #821 later found a genuine wiring point for the *app*-rate-limiter half
//   of that group — algod-rust's inbound gossip `TxTagHandler` (the
//   architectural analogue of go's `TxHandler.processIncomingTxn`, an
//   unsolicited peer-pushed ingestion path this repo didn't have when the
//   note below was first written) — so 5 of the 9 fields
//   (`TxBacklogServiceRateWindowSeconds`, `TxBacklogAppTxRateLimiterMaxSize`,
//   `TxBacklogAppTxPerSecondRate`, `TxBacklogAppRateLimitingCongestionPct`,
//   `EnableTxBacklogAppRateLimiting`) are now real config-plumbed knobs
//   feeding `algo_pool::AppRateLimiter` via `TxTagHandler::with_app_rate_limiter`
//   in `bin/algod-rust/src/commands/participate.rs`. See
//   `crates/core/algo-pool/src/app_rate_limiter.rs`'s module doc for the
//   full go-algorand trace establishing this as the only legitimate wiring
//   point (and why go's own pull-sync path, the analogue of algod-rust's
//   `tx_syncer.rs`, never applies this gate either).
//
//   The remaining 4 fields (`TxBacklogReservedCapacityPerPeer`,
//   `TxBacklogRateLimitingCongestionPct`, `EnableTxBacklogRateLimiting`,
//   `TxBacklogAppRateLimitingCountERLDrops`) gate go's *separate*
//   `ElasticRateLimiter`/RED congestion manager (`handler.erl`). With issue
//   #1190 `TxBacklogSize`/`TxBacklogReservedCapacityPerPeer`/
//   `EnableTxBacklogRateLimiting` size the backlog queue as in go
//   (`txBacklogSize := Config.TxBacklogSize; if
//   Config.EnableTxBacklogRateLimiting { txBacklogSize +=
//   (Config.IncomingConnectionsLimit * Config.TxBacklogReservedCapacityPerPeer) }`,
//   `data/txHandler.go:154-158`), next to the existing
//   `RestConfig::async_backlog_size`/`TxTagHandler::with_backlog_queue`
//   knobs. Those 3 fields are now real config-plumbed knobs (see
//   [`TX_BACKLOG_SIZE`]'s doc comment); the true per-peer
//   fairness/reservation guarantee (go's `util.NewElasticRateLimiter`) is
//   now also built, as `algo_network::TxBacklogPeerLimiter` (issue #1195),
//   reusing these same 3 fields plus `TxBacklogServiceRateWindowSeconds`
//   (already plumbed above for the app-rate-limiter half).
//   `TxBacklogRateLimitingCongestionPct` and
//   `TxBacklogAppRateLimitingCountERLDrops` configure when that limiter
//   sees congestion and whether the application limiter counts what it drops
//   (issue #2866).
// - `EnableAssembleStats`/`EnableProcessBlockStats`/`MaxBlockHistoryLookback`
//   are telemetry-event toggles / a lookback bound with no existing
//   algod-rust machinery to gate yet (no `AssembleBlockMetrics`/
//   `ProcessBlockMetrics` telemetry events, and the block DB always answers
//   transaction-ID lookback questions across its full retained history) —
//   **documented no-ops**, same pattern as `enable_ledger_service` above.
//   They round-trip through `config.json` for forward compatibility.

/// Go: `CatchupParallelBlocks uint64` `version[3]:"50" version[5]:"16"`
/// (`localTemplate.go:310-313`). Wired into
/// `CatchupService::start_with_parallelism` — see the module-level note
/// above for why this is the one field in this group with real behavioral
/// content, not just config plumbing.
static CATCHUP_PARALLEL_BLOCKS: VersionedDefault<u64> =
    VersionedDefault::new(&[(3, || 50), (5, || 16)]);

/// Go: `CatchupFailurePeerRefreshRate int` `version[0]:"10"`
/// (`localTemplate.go:207-208`). Config-field-only: algod-rust's periodic
/// catchup path does not track consecutive-failure counts per peer set to
/// replace yet (its retry/backoff is per-round, not peer-set-wide — see
/// `CatchupService::backoff_with_jitter`). Round-trips through
/// `config.json` for forward compatibility.
static CATCHUP_FAILURE_PEER_REFRESH_RATE: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 10)]);

/// Go: `CatchupHTTPBlockFetchTimeoutSec int` `version[9]:"4"`
/// (`localTemplate.go:421-422`). Config-field-only: algod-rust's HTTP block
/// fetcher (`HttpBlockFetcher`, `algo-rest-client`) uses a fixed 30-second
/// client timeout rather than a per-relay-then-try-another-relay budget.
/// Round-trips through `config.json` for forward compatibility.
static CATCHUP_HTTP_BLOCK_FETCH_TIMEOUT_SEC: VersionedDefault<i64> =
    VersionedDefault::new(&[(9, || 4)]);

/// Go: `CatchupGossipBlockFetchTimeoutSec int` `version[9]:"4"`
/// (`localTemplate.go:424-425`). Config-field-only, same scope note as
/// `catchup_http_block_fetch_timeout_sec` (algod-rust's `GossipBlockFetcher`
/// already inherits a fixed 4-second per-peer timeout from
/// `GossipBlockSource`, matching this default's value but not yet
/// configurable).
static CATCHUP_GOSSIP_BLOCK_FETCH_TIMEOUT_SEC: VersionedDefault<i64> =
    VersionedDefault::new(&[(9, || 4)]);

/// Go: `CatchupLedgerDownloadRetryAttempts int` `version[9]:"50"`
/// (`localTemplate.go:427-428`). Config-field-only: algod-rust's
/// catchpoint-sync ledger download does not yet cap retries by an explicit
/// attempt count. Round-trips through `config.json` for forward
/// compatibility.
static CATCHUP_LEDGER_DOWNLOAD_RETRY_ATTEMPTS: VersionedDefault<i64> =
    VersionedDefault::new(&[(9, || 50)]);

/// Go: `CatchupBlockDownloadRetryAttempts int` `version[9]:"1000"`
/// (`localTemplate.go:430-431`). Config-field-only, same scope note as
/// `catchup_ledger_download_retry_attempts`.
static CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS: VersionedDefault<i64> =
    VersionedDefault::new(&[(9, || 1_000)]);

/// Go: `TxSyncTimeoutSeconds int64` `version[0]:"30"` (`localTemplate.go:277`).
/// Wired into `algo_network::TxSyncerConfig::sync_timeout` — see the
/// module-level note above on `TxSyncer::start` not being invoked from the
/// live node yet.
static TX_SYNC_TIMEOUT_SECONDS: VersionedDefault<i64> = VersionedDefault::new(&[(0, || 30)]);

/// Go: `TxSyncIntervalSeconds int64` `version[0]:"60"` (`localTemplate.go:280`).
/// See `tx_sync_timeout_seconds`'s note.
static TX_SYNC_INTERVAL_SECONDS: VersionedDefault<i64> = VersionedDefault::new(&[(0, || 60)]);

/// Go: `TxSyncServeResponseSize int` `version[3]:"1000000"`
/// (`localTemplate.go:324-325`). See `tx_sync_timeout_seconds`'s note.
static TX_SYNC_SERVE_RESPONSE_SIZE: VersionedDefault<i64> =
    VersionedDefault::new(&[(3, || 1_000_000)]);

/// Go: `ForceFetchTransactions bool` `version[17]:"false"`
/// (`localTemplate.go:518-521`). Wired into
/// `algo_network::WebsocketNetworkConfig::force_fetch_transactions` (issue
/// #1191) — see that field's doc comment in `ws_network.rs` for the full
/// `wantTXGossip` trace against go's `network/wsNetwork.go`/`p2pNetwork.go`.
static FORCE_FETCH_TRANSACTIONS: VersionedDefault<bool> = VersionedDefault::new(&[(17, || false)]);

/// Go: `EnableVerbosedTransactionSyncLogging bool` `version[17]:"false"`
/// (`localTemplate.go:523-526`). **Documented no-op** (issue #1191):
/// investigated and confirmed dead in go-algorand v5.0.1-stable itself.
/// This field's only intended consumer was the `data/txnsync` package's
/// verbose peer-message-exchange logging; no such package exists at this
/// pin (`grep -rn EnableVerbosedTransactionSyncLogging` across non-test Go
/// source hits only `config/localTemplate.go`/`config/local_defaults.go`).
/// Round-trips through `config.json` for forward compatibility; would gain
/// real meaning only if a future issue reintroduces an equivalent
/// tx-sync-specific logging mode.
static ENABLE_VERBOSED_TRANSACTION_SYNC_LOGGING: VersionedDefault<bool> =
    VersionedDefault::new(&[(17, || false)]);

/// Go: `TransactionSyncDataExchangeRate uint64` `version[17]:"0"`
/// (`localTemplate.go:528-531`). **Documented no-op** (issue #1191), same
/// upstream-dead-code finding as
/// `enable_verbosed_transaction_sync_logging`: this field would override
/// the auto-calculated peer-to-peer bandwidth exchange rate in go's
/// (removed) adaptive `data/txnsync` protocol; no such rate-tracking
/// mechanism exists in this codebase or in the pinned go-algorand tree to
/// override. Round-trips through `config.json` for forward compatibility.
static TRANSACTION_SYNC_DATA_EXCHANGE_RATE: VersionedDefault<u64> =
    VersionedDefault::new(&[(17, || 0)]);

/// Go: `TransactionSyncSignificantMessageThreshold uint64` `version[17]:"0"`
/// (`localTemplate.go:533-536`). **Documented no-op** (issue #1191), same
/// finding as `transaction_sync_data_exchange_rate` — the significance
/// threshold that fed that same removed bandwidth-tracking mechanism.
/// Round-trips through `config.json` for forward compatibility.
static TRANSACTION_SYNC_SIGNIFICANT_MESSAGE_THRESHOLD: VersionedDefault<u64> =
    VersionedDefault::new(&[(17, || 0)]);

/// Go: `TxBacklogServiceRateWindowSeconds int` `version[27]:"10"`
/// (`localTemplate.go:237-238`). Wired into
/// `algo_pool::AppRateLimiter::new`'s `service_rate_window` argument in
/// `bin/algod-rust/src/commands/participate.rs` (issue #821) — the
/// sliding-window duration over which `TxBacklogAppTxPerSecondRate` is
/// enforced.
static TX_BACKLOG_SERVICE_RATE_WINDOW_SECONDS: VersionedDefault<i64> =
    VersionedDefault::new(&[(27, || 10)]);

/// Go: `TxBacklogAppTxRateLimiterMaxSize int` `version[32]:"1048576"`
/// (`localTemplate.go:243-245`). Wired into
/// `algo_pool::AppRateLimiter::new`'s `max_cache_size` argument (issue
/// #821).
static TX_BACKLOG_APP_TX_RATE_LIMITER_MAX_SIZE: VersionedDefault<i64> =
    VersionedDefault::new(&[(32, || 1_048_576)]);

/// Go: `TxBacklogAppTxPerSecondRate int` `version[32]:"100"`
/// (`localTemplate.go:247-248`). Wired into
/// `algo_pool::AppRateLimiter::new`'s `max_app_peer_rate` argument (issue
/// #821).
static TX_BACKLOG_APP_TX_PER_SECOND_RATE: VersionedDefault<i64> =
    VersionedDefault::new(&[(32, || 100)]);

/// Go: `TxBacklogAppRateLimitingCongestionPct int` `version[38]:"10"`
/// (`localTemplate.go:253-254`). Wired into
/// `TxTagHandler::with_app_rate_limiter`'s `congestion_threshold` argument
/// (issue #821): `pool_size * this_pct / 100` pending transactions is the
/// threshold above which the app-rate-limit admission check engages.
static TX_BACKLOG_APP_RATE_LIMITING_CONGESTION_PCT: VersionedDefault<i64> =
    VersionedDefault::new(&[(38, || 10)]);

/// Go: `TxBacklogRateLimitingCongestionPct int` `version[32]:"50"`. The part of
/// the transaction backlog above which it is congested, for the per-address
/// limiter.
static TX_BACKLOG_RATE_LIMITING_CONGESTION_PCT: VersionedDefault<i64> =
    VersionedDefault::new(&[(32, || 50)]);

/// Go: `TxBacklogAppRateLimitingCountERLDrops bool` `version[35]:"false"`.
/// Whether the application limiter counts what the per-address limiter drops.
static TX_BACKLOG_APP_RATE_LIMITING_COUNT_ERL_DROPS: VersionedDefault<bool> =
    VersionedDefault::new(&[(35, || false)]);

/// Go: `EnableTxBacklogAppRateLimiting bool` `version[32]:"true"`
/// (`localTemplate.go:256-257`). Wired into whether
/// `bin/algod-rust/src/commands/participate.rs` attaches an
/// `AppRateLimiter` to its `TxTagHandler`s at all (issue #821).
static ENABLE_TX_BACKLOG_APP_RATE_LIMITING: VersionedDefault<bool> =
    VersionedDefault::new(&[(32, || true)]);

/// Go: `TxBacklogSize int` `version[27]:"26000"` (`localTemplate.go:269-271`)
/// — "the queue size used for receiving transactions. default of 26000 to
/// approximate 1 block of transactions." Issue #1190: wired into
/// [`crate::tx_backlog_queue_capacity`]-style call sites' base capacity —
/// see `bin/algod-rust/src/commands/participate.rs`'s
/// `tx_backlog_queue_capacity_from_local` (feeds
/// `algo_network::TxTagHandler::with_backlog_queue`) and
/// `RestConfig::async_backlog_size`'s doc comment (this field is now the
/// single source of truth for `POST /v2/transactions/async`'s admission
/// window too, with `async_backlog_size` layered on top as an explicit
/// override).
static TX_BACKLOG_SIZE: VersionedDefault<i64> = VersionedDefault::new(&[(27, || 26_000)]);

/// Go: `TxBacklogReservedCapacityPerPeer int` `version[27]:"20"`
/// (`localTemplate.go:240-241`) — "how much dedicated serving capacity the
/// TxBacklog gives each peer." Issue #1190: wired into
/// `tx_backlog_queue_capacity_from_local`'s `IncomingConnectionsLimit *
/// this` addition to the base `TxBacklogSize`, applied only when
/// [`ENABLE_TX_BACKLOG_RATE_LIMITING`] is set — mirrors go's
/// `txBacklogSize := Config.TxBacklogSize; if
/// Config.EnableTxBacklogRateLimiting { txBacklogSize +=
/// (Config.IncomingConnectionsLimit * Config.TxBacklogReservedCapacityPerPeer)
/// }` (`data/txHandler.go:154-158`). This ports the *queue-sizing* half of
/// go's behavior. go's `TxBacklogReservedCapacityPerPeer` also seeds a
/// per-peer fairness guarantee via `util.NewElasticRateLimiter`
/// (`data/txHandler.go:189-199`) — issue #1195 built the algod-rust
/// equivalent, `algo_network::TxBacklogPeerLimiter`, reusing this same
/// field (as its `capacity_per_peer` argument) rather than a second knob.
static TX_BACKLOG_RESERVED_CAPACITY_PER_PEER: VersionedDefault<i64> =
    VersionedDefault::new(&[(27, || 20)]);

/// Go: `EnableTxBacklogRateLimiting bool` `version[27]:"false"
/// version[30]:"true"` (`localTemplate.go:265-267`) — "controls if a rate
/// limiter and congestion manager should be attached to the tx backlog
/// enqueue process." Issue #1190: gates the `TxBacklogReservedCapacityPerPeer`
/// queue-size addition in `tx_backlog_queue_capacity_from_local` (see that
/// static's doc comment for the full go trace and the scope of what is/
/// isn't ported). Note this is a *different* flag from the already-wired
/// `EnableTxBacklogAppRateLimiting` (issue #821) — go itself keeps these as
/// two independent toggles gating two independent mechanisms (an
/// ElasticRateLimiter/RED congestion manager here vs. the per-app rate
/// limiter there).
static ENABLE_TX_BACKLOG_RATE_LIMITING: VersionedDefault<bool> =
    VersionedDefault::new(&[(27, || false), (30, || true)]);

/// Go: `TxPoolSize int` `version[0]:"50000" version[5]:"15000" version[23]:"75000"`
/// (`localTemplate.go:273-274`). Issue #1149: wired into
/// `algo_pool::PoolConfig::pool_size` at the two real node-startup call
/// sites (`bin/algod-rust/src/commands/node.rs`,
/// `bin/algod-rust/src/commands/participate.rs`), which previously always
/// used `PoolConfig::default()`'s hardcoded `75_000` (already matching
/// this field's latest-version default, so the wiring only changes
/// behavior for operators who override it).
static TX_POOL_SIZE: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 50_000), (5, || 15_000), (23, || 75_000)]);

/// Go: `TxPoolExponentialIncreaseFactor uint64` `version[0]:"2"`
/// (`localTemplate.go:231-232`, "should always be 2 in production").
/// Issue #1149: wired into
/// `algo_pool::PoolConfig::exponential_increase_factor` alongside
/// [`TX_POOL_SIZE`].
static TX_POOL_EXPONENTIAL_INCREASE_FACTOR: VersionedDefault<u64> =
    VersionedDefault::new(&[(0, || 2)]);

/// Go: `ProposalAssemblyTime time.Duration` `version[19]:"250000000"
/// version[23]:"500000000"` (`localTemplate.go:538-539`). Nanoseconds (go's
/// raw `time.Duration` JSON encoding), matching
/// [`MAX_CATCHPOINT_DOWNLOAD_DURATION`]'s representation. Issue #1149:
/// wired into `algo_pool::PoolConfig::proposal_assembly_time` at the same
/// two call sites as [`TX_POOL_SIZE`] — previously always
/// `PoolConfig::default()`'s hardcoded 500ms (already matching this
/// field's latest-version default).
static PROPOSAL_ASSEMBLY_TIME: VersionedDefault<i64> =
    VersionedDefault::new(&[(19, || 250_000_000), (23, || 500_000_000)]);

/// Go: `VerifiedTranscationsCacheSize int` `version[14]:"30000"
/// version[23]:"150000"` (`localTemplate.go:475-476`). Issue #1149: wired
/// into `PoolLedgerAdapter`'s verified-transaction-cache capacity
/// (`bin/algod-rust/src/commands/participate.rs`,
/// `bin/algod-rust/src/node_interface_impl.rs`,
/// `bin/algod-rust/src/commands/node.rs`) — previously always the
/// hardcoded `VERIFIED_TXN_CACHE_SIZE = 5000` constant (an interim
/// placeholder chosen before this field existed at all, undersized
/// relative to go's real default). Porting the field now makes the
/// node-startup default match go's `150_000` at the current version,
/// while still letting operators override it via `config.json` like
/// every other versioned field.
static VERIFIED_TRANSCATIONS_CACHE_SIZE: VersionedDefault<i64> =
    VersionedDefault::new(&[(14, || 30_000), (23, || 150_000)]);

// --- Issue #1149: formally-retired fields (documented no-ops) --------------
//
// The 15 fields below all round-trip through `config.json` (matching go's
// exact field name and default) but are deliberately, permanently ignored
// by algod-rust, following issue #1137's `LogFileDir`/`LogArchiveDir`
// precedent. Each doc comment records why: either the underlying go
// subsystem has no algod-rust equivalent by design (a separate Prometheus
// exporter process, go's own deprecated-and-unused fields, a dev/test-only
// bypass algod-rust never exposes), or (for three of them) the field has
// already been *removed* from go-algorand's own `config.Local` as of the
// current `v5.0.1-stable` pin — dead upstream too, not just here.

/// Go: `CatchupBlockValidateMode int` `version[16]:"0"` (`localTemplate.go:488-500`,
/// "a development and testing configuration used by the catchup service").
/// **Formally retired as a no-op** (issue #1149): every bit this field can
/// set (skip certificate verification / skip payset-hash verification /
/// verify transaction signatures / verify apply data) trades correctness
/// for catchup speed during development. algod-rust's catchup service
/// always performs full validation — there is no dev-mode fast-path to
/// gate, and none is planned, since weakening catchup validation is a
/// security-relevant footgun this repo deliberately doesn't expose as a
/// config knob.
static CATCHUP_BLOCK_VALIDATE_MODE: VersionedDefault<i64> = VersionedDefault::new(&[(16, || 0)]);

/// Go: `DeadlockDetection int` `version[1]:"0"` (`localTemplate.go:300-302`).
/// **Formally retired as a no-op** (issue #1149): gates go's
/// `go-deadlock`-based mutex-instrumentation debug build. Rust's ownership
/// model statically prevents the double-lock/use-after-free bug class that
/// tool targets, and algod-rust has no equivalent runtime lock-order
/// tracer (tokio's async `Mutex`/`RwLock` have no comparable
/// instrumentation hook) to wire this into — no near-term plan to add one
/// purely to host a legacy debug knob.
static DEADLOCK_DETECTION: VersionedDefault<i64> = VersionedDefault::new(&[(1, || 0)]);

/// Go: `DeadlockDetectionThreshold int` `version[20]:"30"`
/// (`localTemplate.go:304-305`). **Formally retired as a no-op** — see
/// [`DEADLOCK_DETECTION`]'s doc comment; this is that debug feature's
/// companion threshold-in-seconds field.
static DEADLOCK_DETECTION_THRESHOLD: VersionedDefault<i64> = VersionedDefault::new(&[(20, || 30)]);

/// Go: `EnableBlockServiceFallbackToArchiver bool` (present through at
/// least go-algorand's v27 config snapshot; **no longer exists in
/// `config/localTemplate.go` at the current `v5.0.1-stable` pin** —
/// go-algorand itself removed this field from `config.Local`, so an old
/// `config.json` with this key round-trips through Go's lenient
/// unknown-field JSON decoding the same way it does here). **Formally
/// retired as a no-op** (issue #1149): dead upstream, not just in
/// algod-rust — no live go-algorand behavior remains for it to mirror.
static ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER: VersionedDefault<bool> =
    VersionedDefault::new(&[(0, || true)]);

/// Go: `EnableCatchupFromArchiveServers bool` (present through at least
/// go-algorand's v27 config snapshot; **no longer exists in
/// `config/localTemplate.go` at the current `v5.0.1-stable` pin**).
/// **Formally retired as a no-op** — see
/// [`ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER`]'s doc comment; dead
/// upstream too.
static ENABLE_CATCHUP_FROM_ARCHIVE_SERVERS: VersionedDefault<bool> =
    VersionedDefault::new(&[(0, || false)]);

/// Go: `IsIndexerActive bool` (present through at least go-algorand's v27
/// config snapshot; **no longer exists in `config/localTemplate.go` at the
/// current `v5.0.1-stable` pin**). **Formally retired as a no-op** — see
/// [`ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER`]'s doc comment; dead
/// upstream too. (algod-rust has no built-in indexer to gate in any case —
/// indexing is an external service in this project's architecture, same
/// as go-algorand's.)
static IS_INDEXER_ACTIVE: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

/// Go: `NetworkMessageTraceServer string` `version[13]:""`
/// (`localTemplate.go:472-473`, "a host:port address to report graph
/// propagation trace info to"). **Formally retired as a no-op** (issue
/// #1149): a debug feature that streams gossip propagation traces to a
/// separate trace-collector server. algod-rust has no such trace-collector
/// integration and none is planned — the operational debugging story here
/// is `tracing` spans/logs, not a bespoke wire protocol to a dedicated
/// server.
static NETWORK_MESSAGE_TRACE_SERVER: VersionedDefault<String> =
    VersionedDefault::new(&[(13, || String::new())]);

/// Go: `NodeExporterPath string` `version[0]:"./node_exporter"`
/// (`localTemplate.go:225-226`). **Formally retired as a no-op** (issue
/// #1149): the path to a *separate* Prometheus `node_exporter` binary
/// go-algorand's tooling can spawn alongside itself. algod-rust exposes
/// its own `/metrics` endpoint directly (`algo-rest-api`'s
/// `handlers::metrics`) rather than shelling out to spawn an external
/// exporter process — there is no child-process-launching subsystem here
/// for this field to configure the path of.
static NODE_EXPORTER_PATH: VersionedDefault<String> =
    VersionedDefault::new(&[(0, || "./node_exporter".to_string())]);

/// Go: `NodeExporterListenAddress string` `version[0]:":9100"`
/// (`localTemplate.go:210-211`). **Formally retired as a no-op** — see
/// [`NODE_EXPORTER_PATH`]'s doc comment; this is that external process's
/// listen address, equally inapplicable.
static NODE_EXPORTER_LISTEN_ADDRESS: VersionedDefault<String> =
    VersionedDefault::new(&[(0, || ":9100".to_string())]);

/// Go: `PeerPingPeriodSeconds int` `version[0]:"0"` (`localTemplate.go:70-71`,
/// go's own comment: "PeerPingPeriodSeconds is deprecated and unused").
/// **Formally retired as a no-op** (issue #1149): go-algorand itself has
/// stopped using this field, so there is no live upstream behavior for
/// algod-rust to mirror either.
static PEER_PING_PERIOD_SECONDS: VersionedDefault<i64> = VersionedDefault::new(&[(0, || 0)]);

/// Go: `ReconnectTime time.Duration` `version[0]:"60" version[1]:"60000000000"`
/// (`localTemplate.go:57-58`, go's own comment: "ReconnectTime is
/// deprecated and unused"). Nanoseconds (go's raw `time.Duration` JSON
/// encoding) from version 1 onward. **Formally retired as a no-op** (issue
/// #1149): deprecated-and-unused upstream, same as
/// [`PEER_PING_PERIOD_SECONDS`]; algod-rust's own reconnection logic
/// (`algo_network::reconnect::ExponentialBackoff`) uses its own
/// jittered-exponential-backoff parameters instead of a fixed reconnect
/// interval, matching go's actual (not this stale field's) reconnection
/// behavior.
static RECONNECT_TIME: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 60), (1, || 60_000_000_000)]);

/// Go: `RunHosted bool` `version[3]:"false"` (`localTemplate.go:307-308`,
/// "configures whether to run algod in Hosted mode (under algoh).
/// Observed by `goal` for now."). **Formally retired as a no-op** (issue
/// #1149): `algoh` (the go-algorand host supervisor daemon that manages
/// multiple `algod` instances) has no algod-rust equivalent and none is
/// planned — this repo's process-supervision story is
/// container/systemd-level, not an in-repo hosting daemon.
static RUN_HOSTED: VersionedDefault<bool> = VersionedDefault::new(&[(3, || false)]);

/// Go: `StorageEngine string` `version[28]:"sqlite"` (`localTemplate.go:604-608`,
/// "allows to control which type of storage to use for the ledger").
/// **Formally retired as a no-op** (issue #1149): algod-rust's ledger has
/// exactly one storage backend (`SqliteLedger`) with no pluggable-engine
/// abstraction — there is nothing for this field to select between. If a
/// second backend is ever added, this field should be revisited as a real
/// selector at that point rather than spending the effort on the
/// abstraction now.
static STORAGE_ENGINE: VersionedDefault<String> =
    VersionedDefault::new(&[(28, || "sqlite".to_string())]);

/// **algod-rust-only** (no go-algorand equivalent; the first such field —
/// see `docs/DIVERGENCES.md` `DIV-001`). Selects the Falcon-1024 `det1024`
/// implementation: `"rust"` (the pure-Rust port) or `"c"` (the vendored
/// `github.com/algorand/falcon` C library go-algorand itself links). The
/// default is a literal, deliberately independent of cargo features:
/// `"rust"` since the port was proven bit-identical in Phase 21 stage 11
/// (#1937; it was `"c"` while the port was being landed, and operators who
/// never set the field followed the flip because a minimized `config.json`
/// only stores non-default values). Applied once at startup by
/// `bin/algod-rust`'s `apply_falcon_backend`; an unknown value, or `"c"` in
/// a build without the C backend, is a startup error. Single version-0
/// entry per the rust-only-field rule.
///
/// DIVERGENCE DIV-001: configuration selector for the Rust Falcon port.
static FALCON_BACKEND: VersionedDefault<String> =
    VersionedDefault::new(&[(0, || "rust".to_string())]);

/// Go: `SuggestedFeeBlockHistory int` `version[0]:"3"` (`localTemplate.go:234-235`,
/// go's own comment: "SuggestedFeeBlockHistory is deprecated and unused").
/// **Formally retired as a no-op** (issue #1149): deprecated-and-unused
/// upstream. algod-rust's suggested-fee logic (`algo-rest-api`) doesn't
/// use a block-history window at all.
static SUGGESTED_FEE_BLOCK_HISTORY: VersionedDefault<i64> = VersionedDefault::new(&[(0, || 3)]);

/// Go: `SuggestedFeeSlidingWindowSize uint32` `version[3]:"50"`
/// (`localTemplate.go:321-322`, go's own comment: "SuggestedFeeSlidingWindowSize
/// is deprecated and unused"). **Formally retired as a no-op** (issue
/// #1149): deprecated-and-unused upstream, same as
/// [`SUGGESTED_FEE_BLOCK_HISTORY`].
static SUGGESTED_FEE_SLIDING_WINDOW_SIZE: VersionedDefault<u32> =
    VersionedDefault::new(&[(3, || 50)]);

/// Go: `EnableAssembleStats bool` `version[0]:""` (`localTemplate.go:315-316`).
/// **Documented no-op** — see the module-level note above.
static ENABLE_ASSEMBLE_STATS: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

/// Go: `EnableProcessBlockStats bool` `version[0]:""` (`localTemplate.go:318-319`).
/// **Documented no-op** — see the module-level note above.
static ENABLE_PROCESS_BLOCK_STATS: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

/// Go: `MaxBlockHistoryLookback uint64` `version[31]:"0"` (`localTemplate.go:568-569`).
/// **Documented no-op** — see the module-level note above.
static MAX_BLOCK_HISTORY_LOOKBACK: VersionedDefault<u64> = VersionedDefault::new(&[(31, || 0)]);

// --- Agreement-protocol fields (issue #755) ---------------------------------
//
// Scope decisions recorded here (see issue #755's PR description for the
// full write-up):
//
// - `AgreementIncomingVotesQueueLength`/`...ProposalsQueueLength`/
//   `...BundlesQueueLength` are wired into
//   `algo_network::AgreementNetworkConfig` (`vote_queue_len`/
//   `proposal_queue_len`/`bundle_queue_len`), which sizes the bounded
//   channels `AgreementNetworkBridge` uses to buffer incoming gossip
//   messages by tag. This also **fixes a real stale-default bug**: the
//   proposal/bundle constants in `algo-network` were still go's pre-v27
//   values (25/7) even though go bumped both at version 27 (to 50/15) --
//   see `crates/node/algo-network/src/agreement_network.rs`'s
//   `DEFAULT_PROPOSAL_QUEUE_LEN`/`DEFAULT_BUNDLE_QUEUE_LEN`.
// - `MaxAcctLookback` is wired into `SqliteLedger::set_delta_cache_window`
//   as a *floor* on top of `crate::delta_cache::DEFAULT_WINDOW_SIZE` (320
//   rounds), never below it. An earlier version of this change set
//   `DEFAULT_WINDOW_SIZE` itself to go's literal default of 4
//   (`ledger/acctupdates.go:294`), reasoning that 320 -- 80x go's default
//   -- had no algod-rust architectural justification (the *unrelated*
//   balance/seed-lookback constant that happens to also equal 320,
//   `BALANCE_LOOKBACK` in `algo-ledger/src/apply.rs`, governs online
//   participation/stake accounting, not delta-cache retention). **CI's
//   live dual-node parity suite caught a real regression from that**:
//   go's `MaxAcctLookback` is documented as a *minimum* beneath a
//   lazily-batched commit process (`ledger/acctupdates.go:224`,
//   `accountUpdates.produceCommittingTask`), so go's real retained depth
//   is routinely much larger than 4 in practice; algod-rust's `DeltaCache`
//   has no equivalent lazy-commit-lag mechanism and is a hard ceiling, so
//   matching go's literal minimum evicted deltas go itself still served.
//   Reverted `DEFAULT_WINDOW_SIZE` to 320 and instead apply this field as
//   a floor (`window_size.max(DEFAULT_WINDOW_SIZE)`), faithful to go's own
//   "minimum" framing without algod-rust's differently-shaped cache
//   inheriting go's differently-shaped safety margin. See
//   `algo_ledger::delta_cache::DEFAULT_WINDOW_SIZE`'s doc comment for the
//   full writeup.
// - `EnableAgreementReporting`/`EnableAgreementTimeMetrics` are wired into
//   `algo_agreement::Tracer::new` via `Service::with_tracer`, constructed
//   from these two config bools at agreement-service startup
//   (`bin/algod-rust/src/commands/participate.rs`). The tracer's
//   `log_event_in`/`log_actions` calls are invoked from
//   `RootRouter::submit_top` (mirroring go's `rootRouter.submitTop`
//   calling `t.ainTop`/`t.aoutTop` at the same dispatch point,
//   `agreement/router.go:175-188`) -- a single, low-risk call site rather
//   than threading a tracer parameter through every internal dispatch
//   function in the state-machine tree.

/// Go: `AgreementIncomingVotesQueueLength uint64` `version[21]:"10000"
/// version[27]:"20000"` (`localTemplate.go:554-555`). Wired into
/// `algo_network::AgreementNetworkConfig::vote_queue_len`.
static AGREEMENT_INCOMING_VOTES_QUEUE_LENGTH: VersionedDefault<u64> =
    VersionedDefault::new(&[(21, || 10_000), (27, || 20_000)]);

/// Go: `AgreementIncomingProposalsQueueLength uint64` `version[21]:"25"
/// version[27]:"50"` (`localTemplate.go:557-558`). Wired into
/// `algo_network::AgreementNetworkConfig::proposal_queue_len`. See the
/// module-level note above -- algod-rust's own constant for this was stale
/// at the pre-v27 value before this issue.
static AGREEMENT_INCOMING_PROPOSALS_QUEUE_LENGTH: VersionedDefault<u64> =
    VersionedDefault::new(&[(21, || 25), (27, || 50)]);

/// Go: `AgreementIncomingBundlesQueueLength uint64` `version[21]:"7"
/// version[27]:"15"` (`localTemplate.go:560-561`). Wired into
/// `algo_network::AgreementNetworkConfig::bundle_queue_len`. See the
/// module-level note above -- algod-rust's own constant for this was stale
/// at the pre-v27 value before this issue.
static AGREEMENT_INCOMING_BUNDLES_QUEUE_LENGTH: VersionedDefault<u64> =
    VersionedDefault::new(&[(21, || 7), (27, || 15)]);

/// Go: `MaxAcctLookback uint64` `version[23]:"4"` (`localTemplate.go:563-565`).
/// Wired into `SqliteLedger::set_delta_cache_window` as a floor, not a
/// ceiling -- see the module-level note above.
static MAX_ACCT_LOOKBACK: VersionedDefault<u64> = VersionedDefault::new(&[(23, || 4)]);

/// Go: `EnableAgreementReporting bool` `version[3]:"false"`
/// (`localTemplate.go:219-220`). Wired into `Tracer::new`'s first argument
/// via `Service::with_tracer` -- see the module-level note above.
static ENABLE_AGREEMENT_REPORTING: VersionedDefault<bool> = VersionedDefault::new(&[(3, || false)]);

/// Go: `EnableAgreementTimeMetrics bool` `version[3]:"false"`
/// (`localTemplate.go:222-223`). Wired into `Tracer::new`'s second argument
/// via `Service::with_tracer` -- see the module-level note above.
static ENABLE_AGREEMENT_TIME_METRICS: VersionedDefault<bool> =
    VersionedDefault::new(&[(3, || false)]);

// --- Logging / telemetry / profiling fields (issue #756) --------------------
//
// See issue #756's disposition write-up (also `docs/PHASE16_PROPOSAL.md`'s
// "Remote telemetry-reporting is a deliberate non-goal" section) for the
// full reasoning. Two categories below:
//
// 1. Fields that round-trip through `config.json` with a real (if
//    currently no-op) meaning, added here: `TelemetryToLog`,
//    `BaseLoggerDebugLevel`, `CadaverSizeTarget`/`CadaverDirectory`,
//    `LogSizeLimit`/`LogArchiveName`/`LogArchiveMaxAge`, `EnableProfiler`,
//    `EnableTopAccountsReporting`.
// 2. Fields deliberately NOT added at all (as of #756): `EnableAccountUpdatesStats`,
//    `AccountUpdatesStatsInterval`. Each one's *only* upstream effect is
//    feeding the remote-telemetry-reporting pipeline this issue declines to
//    build (`ledger/acctupdates.go:2291` calls
//    `au.log.Metrics(telemetryspec.Accounts, ...)`, telemetry-event emission
//    gated on a telemetry subsystem algod-rust doesn't have). Since
//    algod-rust has no telemetry client for these to govern, adding them as
//    inert round-trip fields would misrepresent them as "will matter once
//    you set them" — unlike the fields above (which have *some* independent
//    local meaning: log verbosity, cadaver file rotation, etc.), these two
//    have none. Same disposition pattern as the networking fields already
//    excluded in the module docs above (message-hash-bucket dedup
//    filtering, etc.).
//
// `PeerConnectionsUpdateInterval`/`HeartbeatUpdateInterval` were also in
// category 2 as of #756, but issue #1189 (part of the from-scratch #830
// field-by-field audit, independent of #756's own scope decision) revisited
// them: every `config.Local` field must at least round-trip through
// `config.json` for an operator's real file (category 1's bar), even one
// whose *only* upstream effect remains the same no-op-for-algod-rust
// telemetry pipeline #756 already declined to build. They're added below as
// documented no-ops with that rationale spelled out per field, rather than
// left entirely absent from `Local`.

/// Go: `TelemetryToLog bool` `version[5]:"true"` (`localTemplate.go:374-375`).
/// **Documented no-op**: controls whether telemetry-tagged log lines are
/// *also* mirrored into local `node.log` — distinct from (and independent
/// of) the remote-telemetry-reporting client itself, which is a deliberate
/// non-goal (see module note above). algod-rust's tracing output has no
/// concept of a "telemetry-tagged" log line to mirror, since there is no
/// telemetry event-emission subsystem producing them. Round-trips through
/// `config.json` for forward compatibility; would gain real meaning only if
/// a future issue adds telemetry-tagged tracing events independent of the
/// remote-reporting client.
static TELEMETRY_TO_LOG: VersionedDefault<bool> = VersionedDefault::new(&[(5, || true)]);

/// Go: `BaseLoggerDebugLevel uint32` `version[0]:"1" version[1]:"4"`
/// (`localTemplate.go:79-80`). go's `logging.Level`: 0=Panic, 1=Fatal,
/// 2=Error, 3=Warn, 4=Info, 5=Debug. [`base_logger_debug_level_to_filter_directive`]
/// converts this into a `tracing_subscriber::EnvFilter` directive string.
/// **Not wired into the CLI's global subscriber**: `bin/algod-rust/src/
/// main.rs` initializes the process-wide tracing subscriber (from
/// `RUST_LOG`, defaulting to `"info"`) before any subcommand parses its
/// `--data-dir` and loads that directory's `config.json` — restructuring
/// every subcommand's startup order to load config before installing the
/// logger is a cross-cutting change out of scope for this config-audit
/// issue. The conversion helper exists so that restructuring, whenever it
/// happens, has a ready-made and independently tested go-level -> directive
/// mapping to call.
static BASE_LOGGER_DEBUG_LEVEL: VersionedDefault<u32> =
    VersionedDefault::new(&[(0, || 1), (1, || 4)]);

/// Go: `CadaverSizeTarget uint64` `version[0]:"1073741824" version[24]:"0"`
/// (`localTemplate.go:82-83`). `0` disables cadaver tracing entirely (go's
/// `agreement/trace.go:84-85` `makeTracer`'s `fileSizeTarget == 0` branch).
/// [`crate::trace`] --- see `algo_agreement::trace::resolve_cadaver_config`
/// for the real conversion into a [`CadaverConfig`]-shaped writer
/// configuration (that function lives in `algo-agreement` since
/// [`CadaverConfig`] is defined there, not in this crate).
///
/// [`CadaverConfig`]: https://docs.rs/algo-agreement (see
/// `algo_agreement::trace::CadaverConfig`)
static CADAVER_SIZE_TARGET: VersionedDefault<u64> =
    VersionedDefault::new(&[(0, || 1_073_741_824), (24, || 0)]);

/// Go: `CadaverDirectory string` `version[27]:""` (`localTemplate.go:86`).
/// Empty string means "use the fallback directory" — go falls back to
/// `ColdDataDir` (`agreement/service.go:111-114`), which algod-rust doesn't
/// have (see [`CATCHPOINT_DIR`]'s doc comment for that architectural
/// non-goal); the caller-supplied default directory in
/// `resolve_cadaver_config` stands in for it instead.
static CADAVER_DIRECTORY: VersionedDefault<String> =
    VersionedDefault::new(&[(27, || String::new())]);

/// Go: `LogSizeLimit uint64` `version[0]:"1073741824"` (`localTemplate.go:190-191`).
/// **Documented no-op**: algod-rust's process logging always writes to
/// stdout via `tracing_subscriber` (`bin/algod-rust/src/main.rs`) — there is
/// no file-based `node.log` writer to size-limit or rotate. Round-trips
/// through `config.json` for forward compatibility; would gain real meaning
/// only if a future issue adds a file-backed rotating log writer (go itself
/// treats `0` as "write to stdout instead", so a from-scratch writer would
/// need to replicate that same escape hatch).
static LOG_SIZE_LIMIT: VersionedDefault<u64> = VersionedDefault::new(&[(0, || 1_073_741_824)]);

/// Go: `LogArchiveName string` `version[4]:"node.archive.log"`
/// (`localTemplate.go:193-201`). Same documented-no-op scope as
/// `log_size_limit` — the archive filename template has nothing to name
/// without a rotating file-backed log writer.
static LOG_ARCHIVE_NAME: VersionedDefault<String> =
    VersionedDefault::new(&[(4, || "node.archive.log".to_string())]);

/// Go: `LogArchiveMaxAge string` `version[4]:""` (`localTemplate.go:203-205`).
/// Same documented-no-op scope as `log_size_limit`.
static LOG_ARCHIVE_MAX_AGE: VersionedDefault<String> =
    VersionedDefault::new(&[(4, || String::new())]);

/// Go: `EnableProfiler bool` `version[0]:"false"` (`localTemplate.go:364-366`).
/// Gates go's `net/http/pprof` debug endpoints
/// (`daemon/algod/api/server/router.go:126`, `daemon/algod/server.go:26`) —
/// distinct from the always-available `/debug/settings/pprof` mutex/block
/// sample-rate admin endpoint algod-rust already has
/// (`crates/node/algo-rest-api/src/handlers.rs::get_debug_settings_prof`,
/// unconditional in both implementations). **Documented no-op**: algod-rust
/// has no equivalent embedded CPU/heap-profiling HTTP endpoint to gate —
/// Rust's profiling conventions favor external tooling (`perf`,
/// `cargo flamegraph`, `tokio-console`) over an in-process pprof server, so
/// building one is a from-scratch feature, not a config-gating fix, and is
/// out of scope for this config-audit issue. Round-trips through
/// `config.json` for forward compatibility.
static ENABLE_PROFILER: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

/// Go: `EnableTopAccountsReporting bool` `version[0]:"false"`
/// (`localTemplate.go:216-217`). go's own doc comment: "Deprecated, do not
/// use." **Documented not-applicable**, matching upstream's own
/// deprecation — round-trips through `config.json` for forward
/// compatibility (an operator's existing file may still carry this key),
/// but is never read for any behavior.
static ENABLE_TOP_ACCOUNTS_REPORTING: VersionedDefault<bool> =
    VersionedDefault::new(&[(0, || false)]);

/// Go: `PeerConnectionsUpdateInterval int` `version[5]:"3600"`
/// (`localTemplate.go:358`). **Documented no-op** (issue #1189, see the
/// category-2 note above): its only upstream consumer is
/// `network/wsNetwork.go`'s `peerConnectionStater.sendPeerConnectionsTelemetryStatus`
/// (also `network/p2pNetwork.go:260`'s identical wiring for the P2P
/// transport), which returns immediately when `!log.GetTelemetryEnabled()`
/// and otherwise periodically emits a `telemetryspec.PeerConnectionsEvent`
/// to the remote-telemetry-reporting pipeline #756 already declined to
/// build. Round-trips through `config.json` for forward compatibility;
/// would gain real meaning only if a future issue adds that pipeline.
static PEER_CONNECTIONS_UPDATE_INTERVAL: VersionedDefault<i64> =
    VersionedDefault::new(&[(5, || 3_600)]);

/// Go: `HeartbeatUpdateInterval int` `version[27]:"600"` (`localTemplate.go:362`).
/// **Documented no-op** (issue #1189, see the category-2 note above):
/// despite the name, this does not gate the AVM-level participation
/// heartbeat-transaction machinery algod-rust already has
/// (`crates/core/algo-ledger/src/heartbeat.rs`,
/// `bin/algod-rust/src/commands/heartbeat_service.rs`) — go's own
/// consensus-level heartbeat-challenge cadence is derived from
/// `ConsensusParams.HeartbeatInterval`, an unrelated field. This config
/// knob's only consumer is `cmd/algod/main.go`'s "Send a heartbeat event
/// every 10 minutes as a sign of life" goroutine, which calls
/// `log.EventWithDetails` on a ticker — pure remote-telemetry-reporting
/// emission, the same pipeline #756 already declined to build. Round-trips
/// through `config.json` for forward compatibility; would gain real meaning
/// only if a future issue adds that pipeline.
static HEARTBEAT_UPDATE_INTERVAL: VersionedDefault<i64> = VersionedDefault::new(&[(27, || 600)]);

/// Go: `ParticipationKeysRefreshInterval time.Duration` `version[16]:"60000000000"`
/// (`localTemplate.go:510`, 60s in nanoseconds). **Documented no-op**
/// (issue #1189): unlike every other field in this no-op group, this one
/// has no consumer anywhere in go-algorand's `v5.0.1-stable` production
/// code at all -- not even a telemetry-gated one. (`grep -rn
/// ParticipationKeysRefreshInterval` across the pinned go-algorand tree
/// turns up only its own struct-tag/default-value declarations, test files
/// that set it directly on a `config.Local` struct literal bypassing
/// `config.json` entirely, and installer/testdata config fixtures -- no
/// `node/`, `data/account/`, or daemon code path ever reads it.) It is
/// genuinely vestigial upstream, not merely telemetry-gated; round-trips
/// through `config.json` for forward compatibility only, matching go's own
/// (non-)behavior exactly.
static PARTICIPATION_KEYS_REFRESH_INTERVAL: VersionedDefault<i64> =
    VersionedDefault::new(&[(16, || 60_000_000_000)]);

/// Go: `EnablePingHandler bool` `version[6]:"true"` (`localTemplate.go:388`,
/// "controls whether the gossip node would respond to ping messages with a
/// pong message."). **Documented no-op** (issue #1189): like
/// `ParticipationKeysRefreshInterval`, this field has no consumer anywhere
/// in go-algorand's `v5.0.1-stable` production code -- `grep -rn
/// PingHandler` across the pinned tree turns up only the struct-tag/default
/// declarations and `network/wsNetwork_test.go` setting it directly on a
/// `WebsocketNetwork.config` struct field in-process (never through
/// `config.json`). go's gorilla/websocket connections never call
/// `SetPingHandler` to install a custom handler gated on this flag --
/// gorilla's *default* automatic pong response applies unconditionally
/// regardless of this field's value, so real go-algorand nodes always
/// answer WS-protocol pings the same way no matter what this is set to.
/// Actually wiring `algo_network::ws_peer` to suppress
/// `tokio-tungstenite`'s automatic pong below this flag (as originally
/// proposed) would therefore make algod-rust *diverge* from go's real
/// behavior, not match it. Round-trips through `config.json` for forward
/// compatibility, matching go's own (non-)behavior exactly.
static ENABLE_PING_HANDLER: VersionedDefault<bool> = VersionedDefault::new(&[(6, || true)]);

// --- Metrics fields (issue #776, follow-up to #756) -------------------------
//
// #756's investigation found algod-rust's `/metrics` Prometheus registry had
// zero runtime- or netdev-style counters to gate, so it split these two
// fields off rather than build brand-new metrics infrastructure inside a
// config-audit issue. This issue adds that infrastructure
// (`algo_rest_api::process_metrics`) and wires both flags to it for real —
// see that module's doc comment for the Go-runtime -> Rust mapping decision.

/// Go: `EnableRuntimeMetrics bool` `version[22]:"false"` (`localTemplate.go:368-369`).
/// Introduced by go-algorand commit `c516ac37e` ("metrics: collect and report
/// Go runtime.metrics (#4041)"). Gates `daemon/algod/server.go:338-340`'s
/// registration of `metrics.NewRuntimeMetrics()` into the process-wide
/// Prometheus registry. Wired into
/// `AlgodNodeInterface::metrics_exposition` — see
/// `algo_rest_api::process_metrics::RuntimeMetricsSnapshot`.
static ENABLE_RUNTIME_METRICS: VersionedDefault<bool> = VersionedDefault::new(&[(22, || false)]);

/// Go: `EnableNetDevMetrics bool` `version[34]:"false"` (`localTemplate.go:371-372`).
/// Introduced by go-algorand commit `e14fea6b3` ("metrics: collect total
/// netdev sent/received bytes (#6108)"). Gates
/// `daemon/algod/server.go:342-344`'s registration of `metrics.NetDevMetrics`
/// into the process-wide Prometheus registry. Wired into
/// `AlgodNodeInterface::metrics_exposition` — see
/// `algo_rest_api::process_metrics::NetDevMetricsSnapshot`.
static ENABLE_NET_DEV_METRICS: VersionedDefault<bool> = VersionedDefault::new(&[(34, || false)]);

/// Go: `EnableMetricReporting bool` `version[0]:"false"` (`localTemplate.go:213-214`,
/// "determines if the metrics service for a node is to be enabled...").
/// **Formally retired as a no-op** (issue #1188, split from #1149) —
/// investigated against `daemon/algod/server.go:346-352` and
/// `util/metrics/service.go`/`reporter.go`: this flag does **not** gate
/// `/metrics` route registration (unconditional in both go-algorand's API
/// server and algod-rust's) nor counter population (that's
/// `EnableRuntimeMetrics`/`EnableNetDevMetrics`, issue #776, wired into
/// `algo_rest_api::process_metrics` for real). It gates a third, distinct
/// thing: whether go-algorand starts `metrics.MetricService`'s
/// `ReporterLoop`, a background goroutine that POSTs the process's
/// Prometheus registry to `NodeExporterListenAddress` and, on failure,
/// shells out to spawn the external `NodeExporterPath` binary
/// (`util/metrics/reporter.go`'s `tryInvokeNodeExporter`). Both of those
/// config fields were already formally retired in #1149 — algod-rust
/// exposes `/metrics` directly rather than shelling out to a
/// child-process node_exporter — so the loop this flag would gate has no
/// counterpart subsystem here either. Round-trips through `config.json`
/// for forward/backward compatibility, matching the other retired fields'
/// precedent (issue #1137).
static ENABLE_METRIC_REPORTING: VersionedDefault<bool> = VersionedDefault::new(&[(0, || false)]);

// --- Remaining networking fields (issue #768, follow-up to #748) -----------
//
// #748 scoped down `config.Local`'s full networking-field enumeration to
// what could be wired with real behavioral impact in one PR. This issue
// closes the rest of the enumerated gap. Per-field disposition (see issue
// #768's body for the full table):
//
// - `public_address`/`p2p_hybrid_net_address`: round-trip only. Go gates
//   `P2PHybridNetAddress`-driven hybrid-mode validation
//   (`ValidateP2PHybridConfig`, `localTemplate.go:800-812`) on
//   `PublicAddress` being set; algod-rust has no hybrid-mode
//   listen-address validation path to gate yet (`enable_p2p_hybrid_mode`
//   is itself a round-trip-only field already — see its doc comment).
// - `announce_participation_key`: whether the node answers a relay's
//   priority challenge with its participation key (issue #2838).
// - `reserved_fds`: round-trip only, no FD-accounting subsystem exists.
// - `priority_peers`: round-trip only (no per-IP peer-priority scheduling
//   in the phonebook/mesh yet), but demonstrates the non-`Copy`
//   `VersionedDefault<BTreeMap<String, bool>>` shape end-to-end.
// - The four message-filter fields plus `enable_outgoing_network_message_filtering`/
//   `enable_incoming_message_filter`: wired into `algo_network`'s existing
//   `MessageFilter` bucket construction (`message_filter.rs`), which
//   previously hardcoded a single bucket-size constant with no
//   bucket-count knob and no incoming/outgoing split at all.
// - `network_protocol_version`: wired into `algo_network`'s handshake layer
//   (issue #1320) — `handshake::effective_protocol_versions` overrides
//   `SUPPORTED_PROTOCOL_VERSIONS` at all four handshake call sites (outgoing
//   `set_headers`/`ConnectConfig`, `try_connect_inner`'s server-response
//   check, and `ws_network.rs`'s `validate_incoming_connection`/
//   `gossip_upgrade_handler` accept-version echo) when set, matching go's
//   `wsNetwork.go:665-669`/`p2pNetwork.go:289-290` override. Not previously
//   accurate to call this round-trip-only despite this comment's earlier
//   claim otherwise — corrected alongside the fix, following the same
//   pattern as the `block_service_custom_fallback_endpoints`/
//   `enable_request_logger` correction in issue #1312.
// - `disable_outgoing_connection_throttling`: wired into
//   `WebsocketNetwork::new`'s `throttled_outgoing_connections` seeding
//   (issue #1316) — forces the seed to `0` (opting out of the
//   performance-based "disconnect the worst throttled outgoing peer"
//   mesh-maintenance behavior, issue #1105) exactly like go's `Start()`
//   post-seed override.
// - `dns_security_flags`: its SRV-enforcement bit is decoded by
//   [`Local::dns_security_srv_enforced`] and wired into `participate`'s
//   `HickorySrvResolver` construction (issue #1314) — the other three bits
//   (`DNSSecurityRelayAddrEnforced`/`DNSSecurityTelemetryAddrEnforced`/
//   `DNSSecurityTXTEnforced`) gate architecturally separate go subsystems
//   (relay-hostname resolution, telemetry, p2p `dnsaddr` TXT resolution)
//   that algod-rust has no equivalent production code path for yet, so
//   they stay unconsumed.
// - `block_service_custom_fallback_endpoints`/`enable_request_logger`: wired
//   into `relay`'s block-service/HTTP-server construction (`relay.rs`'s
//   `.with_custom_fallback_endpoints`/`enable_request_logger` fields) —
//   not actually round-trip-only despite this comment previously grouping
//   them with the fields above; corrected alongside the
//   `fallback_dns_resolver_address` fix below (issue #1312).
// - `fallback_dns_resolver_address`: wired into `participate`'s DNS-bootstrap
//   SRV resolver construction (issue #1312) via
//   `network_common::resolve_fallback_dns_resolver` —
//   `algo_network::HickorySrvResolver` already implements go's system ->
//   configured-fallback -> default resolver chain
//   (`tools/network/bootstrap.go`'s `readFromSRV`); this field just needed
//   threading from the loaded config into the one production call site that
//   has it in scope (`observe`/`sync` have no loaded `Local` config at all,
//   so their own `HickorySrvResolver::new(None)` call sites are unaffected).
// - `use_x_forwarded_for_address_field`: wired into `algo_network`'s
//   inbound connection tracker (issue #1157) — see
//   `algo_network::request_tracker::get_forwarded_connection_address` and
//   `WebsocketNetworkConfig::use_x_forwarded_for_address_field`.
// - `disable_localhost_connection_rate_limit`: wired into the inbound
//   connection-rate limiter (`algo_network::ConnectionTracker`) as a
//   real behavioral fix — localhost connections previously got no
//   exemption from the same per-IP rate limiter as everything else.
// - `p2p_private_key_location`: wired as a custom-path override alongside
//   the existing `--p2p-persist-peer-id` boolean flag.
// - `enable_dht_providers`/`dht_mode`: wired into `algo_p2p::dht`'s
//   existing (previously config-less) DHT construction.
// - `EnableVoteCompression`: added by issue #1239, reversing issue #768's
//   original "deliberately NOT added" disposition for this one field —
//   `algo_network::peer_features::advertise_vote_compression` and
//   `ws_network.rs`'s stateful/stateless vpack negotiation are now fully
//   implemented, so a no-op-knob objection no longer applies. See
//   [`ENABLE_VOTE_COMPRESSION`]'s doc comment.
// - `StatefulVoteCompressionTableSize`/`EnableBatchVerification` remain
//   **deliberately NOT added** here, per issue #768's original reasoning
//   (re-confirmed by issue #1239): `StatefulVoteCompressionTableSize`
//   stays hardcoded (`DEFAULT_VOTE_COMPRESSION_TABLE_SIZE`) rather than a
//   real per-node knob, and `algo_validate::signature` still documents "no
//   ed25519 batch verifier" — a no-op knob for a nonexistent feature is
//   worse than no knob (same precedent #748 set). Add them only once a
//   future issue actually builds the underlying feature.

/// Go: `PublicAddress string` `version[0]:""` (`localTemplate.go:65`).
/// Round-trip only — see the module note above.
static PUBLIC_ADDRESS: VersionedDefault<String> = VersionedDefault::new(&[(0, String::new)]);

/// Go: `P2PHybridNetAddress string` `version[34]:""` (`localTemplate.go:627`).
/// Round-trip only — see the module note above.
static P2P_HYBRID_NET_ADDRESS: VersionedDefault<String> =
    VersionedDefault::new(&[(34, String::new)]);

/// Go: `AnnounceParticipationKey bool` `version[4]:"true"`
/// (`localTemplate.go:155`).
static ANNOUNCE_PARTICIPATION_KEY: VersionedDefault<bool> = VersionedDefault::new(&[(4, || true)]);

/// Go: `PriorityPeers map[string]bool` `version[4]:""` (`localTemplate.go:159`).
/// Round-trip only — demonstrates the non-`Copy`
/// `VersionedDefault<BTreeMap<String, bool>>` shape (`T` only needs
/// `Default`, not `Copy` — see [`VersionedDefault::at`]'s doc comment).
static PRIORITY_PEERS: VersionedDefault<BTreeMap<String, bool>> =
    VersionedDefault::new(&[(4, BTreeMap::new)]);

/// Go: `ReservedFDs uint64` `version[2]:"256"` (`localTemplate.go:167`).
/// Round-trip only — see the module note above.
static RESERVED_FDS: VersionedDefault<u64> = VersionedDefault::new(&[(2, || 256)]);

/// Go: `IncomingMessageFilterBucketCount int` `version[0]:"5"`
/// (`localTemplate.go:283`). Wired into `algo_network`'s incoming
/// `MessageFilter` bucket construction.
static INCOMING_MESSAGE_FILTER_BUCKET_COUNT: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 5)]);

/// Go: `IncomingMessageFilterBucketSize int` `version[0]:"512"`
/// (`localTemplate.go:286`). Wired into `algo_network`'s incoming
/// `MessageFilter` bucket construction — algod-rust's prior hardcoded
/// bucket capacity (`MESSAGE_FILTER_SIZE`, 5000) was actually go's
/// unrelated `messageFilterSize` large-message-notification threshold,
/// not a bucket-size default at all; this field supplies the real one.
static INCOMING_MESSAGE_FILTER_BUCKET_SIZE: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 512)]);

/// Go: `OutgoingMessageFilterBucketCount int` `version[0]:"3"`
/// (`localTemplate.go:289`). Wired into `algo_network`'s outgoing
/// `MessageFilter` bucket construction.
static OUTGOING_MESSAGE_FILTER_BUCKET_COUNT: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 3)]);

/// Go: `OutgoingMessageFilterBucketSize int` `version[0]:"128"`
/// (`localTemplate.go:292`). Wired into `algo_network`'s outgoing
/// `MessageFilter` bucket construction.
static OUTGOING_MESSAGE_FILTER_BUCKET_SIZE: VersionedDefault<i64> =
    VersionedDefault::new(&[(0, || 128)]);

/// Go: `EnableOutgoingNetworkMessageFiltering bool` `version[0]:"true"`
/// (`localTemplate.go:295`). Wired: gates whether an outgoing
/// `MessageFilter` is constructed at all.
static ENABLE_OUTGOING_NETWORK_MESSAGE_FILTERING: VersionedDefault<bool> =
    VersionedDefault::new(&[(0, || true)]);

/// Go: `EnableIncomingMessageFilter bool` `version[0]:"false"`
/// (`localTemplate.go:298`). Wired: gates whether an incoming
/// `MessageFilter` is constructed at all.
static ENABLE_INCOMING_MESSAGE_FILTER: VersionedDefault<bool> =
    VersionedDefault::new(&[(0, || false)]);

/// Go: `DNSSecurityFlags uint32` `version[6]:"1" version[34]:"9"`
/// (`localTemplate.go:385`). Round-trip only — see the module note above.
static DNS_SECURITY_FLAGS: VersionedDefault<u32> = VersionedDefault::new(&[(6, || 1), (34, || 9)]);

/// Go: `NetworkProtocolVersion string` `version[6]:""` (`localTemplate.go:395`).
/// Wired into `algo_network`'s handshake layer (issue #1320): when non-empty,
/// `handshake::effective_protocol_versions` pins outgoing/incoming protocol
/// version negotiation to exactly this one value instead of the full
/// built-in `SUPPORTED_PROTOCOL_VERSIONS` list — matching go's
/// `wsNetwork.go:665-669`/`p2pNetwork.go:289-290` override. An empty value
/// (the default) round-trips through `config.json` and falls back to the
/// built-in list unchanged.
static NETWORK_PROTOCOL_VERSION: VersionedDefault<String> =
    VersionedDefault::new(&[(6, String::new)]);

/// Go: `UseXForwardedForAddressField string` `version[0]:""`
/// (`localTemplate.go:337`). Wired into `algo_network`'s inbound connection
/// tracker (issue #1157): when non-empty, names the HTTP header trusted for
/// the client's real address behind a reverse proxy/load balancer — see
/// `algo_network::request_tracker::get_forwarded_connection_address` and
/// `WebsocketNetworkConfig::use_x_forwarded_for_address_field`.
static USE_X_FORWARDED_FOR_ADDRESS_FIELD: VersionedDefault<String> =
    VersionedDefault::new(&[(0, String::new)]);

/// Go: `DisableOutgoingConnectionThrottling bool` `version[5]:"false"`
/// (`localTemplate.go:392`). Round-trip only — see the module note above.
static DISABLE_OUTGOING_CONNECTION_THROTTLING: VersionedDefault<bool> =
    VersionedDefault::new(&[(5, || false)]);

/// Go: `DisableLocalhostConnectionRateLimit bool` `version[16]:"true"`
/// (`localTemplate.go:481`). Wired into `algo_network::ConnectionTracker`:
/// when `true` (go's real default), loopback addresses are exempted from
/// the inbound per-IP connection-rate limiter.
static DISABLE_LOCALHOST_CONNECTION_RATE_LIMIT: VersionedDefault<bool> =
    VersionedDefault::new(&[(16, || true)]);

/// Go: `BlockServiceCustomFallbackEndpoints string` `version[16]:""`
/// (`localTemplate.go:486`). Round-trip only — see the module note above.
static BLOCK_SERVICE_CUSTOM_FALLBACK_ENDPOINTS: VersionedDefault<String> =
    VersionedDefault::new(&[(16, String::new)]);

/// Go: `EnableRequestLogger bool` `version[4]:"false"` (`localTemplate.go:354`).
/// Round-trip only — see the module note above.
static ENABLE_REQUEST_LOGGER: VersionedDefault<bool> = VersionedDefault::new(&[(4, || false)]);

/// Go: `FallbackDNSResolverAddress string` `version[0]:""`
/// (`localTemplate.go:229`). Round-trip only — see the module note above.
static FALLBACK_DNS_RESOLVER_ADDRESS: VersionedDefault<String> =
    VersionedDefault::new(&[(0, String::new)]);

/// Go: `P2PPrivateKeyLocation string` `version[29]:""`
/// (`localTemplate.go:647`). Wired as a custom-path override for the
/// P2P peer-ID private key file, alongside the existing
/// `p2p_persist_peer_id` boolean flag.
static P2P_PRIVATE_KEY_LOCATION: VersionedDefault<String> =
    VersionedDefault::new(&[(29, String::new)]);

/// Go: `EnableDHTProviders bool` `version[34]:"false"` (`localTemplate.go:630`).
/// Wired into `algo_p2p::dht`'s DHT construction.
static ENABLE_DHT_PROVIDERS: VersionedDefault<bool> = VersionedDefault::new(&[(34, || false)]);

/// Go: `DHTMode string` `version[38]:""` (`localTemplate.go:638`).
/// Wired into `algo_p2p::dht`'s DHT construction.
static DHT_MODE: VersionedDefault<String> = VersionedDefault::new(&[(38, String::new)]);

/// Go: `EnableVoteCompression bool` `version[36]:"true"`
/// (`localTemplate.go:657`, "controls whether vote compression is enabled
/// for websocket networks"). Wired into `algo_network`'s
/// stateless/stateful vpack vote-compression feature negotiation (issue
/// #1239) — see `advertise_vote_compression`'s call sites in
/// `algo_network::ws_network` and `bin/algod-rust`'s
/// `commands::p2p_transport`. Previously deliberately omitted (issue
/// #768) because no vote-compression code existed anywhere in this crate
/// at the time; that has since changed and this flag now has a real
/// effect (`StatefulVoteCompressionTableSize` remains hardcoded — see
/// `DEFAULT_VOTE_COMPRESSION_TABLE_SIZE`'s doc comment — and
/// `EnableBatchVerification` remains genuinely unimplemented, so neither
/// is added here).
static ENABLE_VOTE_COMPRESSION: VersionedDefault<bool> = VersionedDefault::new(&[(36, || true)]);

/// Go: `EnableAccountUpdatesStats bool` `version[16]:"false"`
/// (`localTemplate.go:503-504`, "specifies whether or not to emit the
/// AccountUpdates telemetry event"). Gates go's periodic
/// `telemetryspec.AccountsUpdateMetrics` event
/// (`ledger/acctupdates.go`'s `prepareCommit`/`postCommit`). Wired into
/// `SqliteLedger::configure_account_updates_stats` (issue #1187) — see
/// `algo_ledger::acctupdates_stats`'s module doc comment for the full
/// go-parity mapping of algod-rust's periodic `tracing` event.
static ENABLE_ACCOUNT_UPDATES_STATS: VersionedDefault<bool> =
    VersionedDefault::new(&[(16, || false)]);

/// Go: `AccountUpdatesStatsInterval time.Duration` `version[16]:"5000000000"`
/// (`localTemplate.go:506-507`, 5s in nanoseconds; "the time interval
/// in nanoseconds between two consecutive accountUpdates telemetry
/// events"). Nanoseconds (go's raw `time.Duration` JSON encoding), matching
/// [`MAX_CATCHPOINT_DOWNLOAD_DURATION`]'s representation. Wired alongside
/// [`ENABLE_ACCOUNT_UPDATES_STATS`] into
/// `SqliteLedger::configure_account_updates_stats` (issue #1187).
static ACCOUNT_UPDATES_STATS_INTERVAL: VersionedDefault<i64> =
    VersionedDefault::new(&[(16, || 5_000_000_000)]);

fn default_version() -> u32 {
    // Mirrors go's explicit `c.Version = 0 // Reset to 0 so we get the
    // version from the loaded file` (config.go:124) — a `version` key
    // absent from the JSON means "this file predates versioning", not
    // "assume the latest version".
    0
}
fn default_max_connections_per_ip() -> i64 {
    MAX_CONNECTIONS_PER_IP.at(LATEST_VERSION)
}
fn default_incoming_connections_limit() -> i64 {
    INCOMING_CONNECTIONS_LIMIT.at(LATEST_VERSION)
}
fn default_enable_p2p() -> bool {
    ENABLE_P2P.at(LATEST_VERSION)
}
fn default_enable_p2p_hybrid_mode() -> bool {
    ENABLE_P2P_HYBRID_MODE.at(LATEST_VERSION)
}
fn default_p2p_hybrid_incoming_connections_limit() -> i64 {
    P2P_HYBRID_INCOMING_CONNECTIONS_LIMIT.at(LATEST_VERSION)
}
fn default_p2p_persist_peer_id() -> bool {
    P2P_PERSIST_PEER_ID.at(LATEST_VERSION)
}
fn default_gossip_fanout() -> i64 {
    GOSSIP_FANOUT.at(LATEST_VERSION)
}
fn default_broadcast_connections_limit() -> i64 {
    BROADCAST_CONNECTIONS_LIMIT.at(LATEST_VERSION)
}
fn default_connections_rate_limiting_count() -> u64 {
    CONNECTIONS_RATE_LIMITING_COUNT.at(LATEST_VERSION)
}
fn default_connections_rate_limiting_window_seconds() -> u64 {
    CONNECTIONS_RATE_LIMITING_WINDOW_SECONDS.at(LATEST_VERSION)
}
fn default_tls_cert_file() -> String {
    TLS_CERT_FILE.at(LATEST_VERSION)
}
fn default_tls_key_file() -> String {
    TLS_KEY_FILE.at(LATEST_VERSION)
}
fn default_disable_api_auth() -> bool {
    DISABLE_API_AUTH.at(LATEST_VERSION)
}
fn default_enable_gossip_service() -> bool {
    ENABLE_GOSSIP_SERVICE.at(LATEST_VERSION)
}
fn default_disable_networking() -> bool {
    DISABLE_NETWORKING.at(LATEST_VERSION)
}
fn default_enable_ledger_service() -> bool {
    ENABLE_LEDGER_SERVICE.at(LATEST_VERSION)
}
fn default_enable_block_service() -> bool {
    ENABLE_BLOCK_SERVICE.at(LATEST_VERSION)
}
fn default_enable_gossip_block_service() -> bool {
    ENABLE_GOSSIP_BLOCK_SERVICE.at(LATEST_VERSION)
}
fn default_block_service_mem_cap() -> u64 {
    BLOCK_SERVICE_MEM_CAP.at(LATEST_VERSION)
}
fn default_force_relay_messages() -> bool {
    FORCE_RELAY_MESSAGES.at(LATEST_VERSION)
}
fn default_dns_bootstrap_id() -> String {
    DNS_BOOTSTRAP_ID.at(LATEST_VERSION)
}
fn default_catchpoint_dir() -> String {
    CATCHPOINT_DIR.at(LATEST_VERSION)
}
fn default_stateproof_dir() -> String {
    STATEPROOF_DIR.at(LATEST_VERSION)
}
fn default_hot_data_dir() -> String {
    HOT_DATA_DIR.at(LATEST_VERSION)
}
fn default_cold_data_dir() -> String {
    COLD_DATA_DIR.at(LATEST_VERSION)
}
fn default_tracker_db_dir() -> String {
    TRACKER_DB_DIR.at(LATEST_VERSION)
}
fn default_block_db_dir() -> String {
    BLOCK_DB_DIR.at(LATEST_VERSION)
}
fn default_crash_db_dir() -> String {
    CRASH_DB_DIR.at(LATEST_VERSION)
}
fn default_log_file_dir() -> String {
    LOG_FILE_DIR.at(LATEST_VERSION)
}
fn default_log_archive_dir() -> String {
    LOG_ARCHIVE_DIR.at(LATEST_VERSION)
}
fn default_catchpoint_interval() -> u64 {
    CATCHPOINT_INTERVAL.at(LATEST_VERSION)
}
fn default_catchpoint_file_history_length() -> i64 {
    CATCHPOINT_FILE_HISTORY_LENGTH.at(LATEST_VERSION)
}
fn default_catchpoint_tracking() -> i64 {
    CATCHPOINT_TRACKING.at(LATEST_VERSION)
}
fn default_archival() -> bool {
    ARCHIVAL.at(LATEST_VERSION)
}
fn default_optimize_accounts_database_on_startup() -> bool {
    OPTIMIZE_ACCOUNTS_DATABASE_ON_STARTUP.at(LATEST_VERSION)
}
fn default_ledger_synchronous_mode() -> i64 {
    LEDGER_SYNCHRONOUS_MODE.at(LATEST_VERSION)
}
fn default_accounts_rebuild_synchronous_mode() -> i64 {
    ACCOUNTS_REBUILD_SYNCHRONOUS_MODE.at(LATEST_VERSION)
}
fn default_max_catchpoint_download_duration() -> i64 {
    MAX_CATCHPOINT_DOWNLOAD_DURATION.at(LATEST_VERSION)
}
fn default_min_catchpoint_file_download_bytes_per_second() -> u64 {
    MIN_CATCHPOINT_FILE_DOWNLOAD_BYTES_PER_SECOND.at(LATEST_VERSION)
}
fn default_disable_ledger_lru_cache() -> bool {
    DISABLE_LEDGER_LRU_CACHE.at(LATEST_VERSION)
}
fn default_endpoint_address() -> String {
    ENDPOINT_ADDRESS.at(LATEST_VERSION)
}
fn default_rest_read_timeout_seconds() -> i64 {
    REST_READ_TIMEOUT_SECONDS.at(LATEST_VERSION)
}
fn default_rest_write_timeout_seconds() -> i64 {
    REST_WRITE_TIMEOUT_SECONDS.at(LATEST_VERSION)
}
fn default_enable_private_network_access_header() -> bool {
    ENABLE_PRIVATE_NETWORK_ACCESS_HEADER.at(LATEST_VERSION)
}
fn default_rest_connections_soft_limit() -> u64 {
    REST_CONNECTIONS_SOFT_LIMIT.at(LATEST_VERSION)
}
fn default_rest_connections_hard_limit() -> u64 {
    REST_CONNECTIONS_HARD_LIMIT.at(LATEST_VERSION)
}
fn default_max_api_resources_per_account() -> u64 {
    MAX_API_RESOURCES_PER_ACCOUNT.at(LATEST_VERSION)
}
fn default_enable_usage_log() -> bool {
    ENABLE_USAGE_LOG.at(LATEST_VERSION)
}
fn default_max_api_box_per_application() -> u64 {
    MAX_API_BOX_PER_APPLICATION.at(LATEST_VERSION)
}
fn default_tx_incoming_filtering_flags() -> u32 {
    TX_INCOMING_FILTERING_FLAGS.at(LATEST_VERSION)
}
fn default_enable_experimental_api() -> bool {
    ENABLE_EXPERIMENTAL_API.at(LATEST_VERSION)
}
fn default_enable_follow_mode() -> bool {
    ENABLE_FOLLOW_MODE.at(LATEST_VERSION)
}
fn default_enable_txn_eval_tracer() -> bool {
    ENABLE_TXN_EVAL_TRACER.at(LATEST_VERSION)
}
fn default_tx_incoming_filter_max_size() -> u64 {
    TX_INCOMING_FILTER_MAX_SIZE.at(LATEST_VERSION)
}
fn default_enable_developer_api() -> bool {
    ENABLE_DEVELOPER_API.at(LATEST_VERSION)
}
fn default_catchup_parallel_blocks() -> u64 {
    CATCHUP_PARALLEL_BLOCKS.at(LATEST_VERSION)
}
fn default_catchup_failure_peer_refresh_rate() -> i64 {
    CATCHUP_FAILURE_PEER_REFRESH_RATE.at(LATEST_VERSION)
}
fn default_catchup_http_block_fetch_timeout_sec() -> i64 {
    CATCHUP_HTTP_BLOCK_FETCH_TIMEOUT_SEC.at(LATEST_VERSION)
}
fn default_catchup_gossip_block_fetch_timeout_sec() -> i64 {
    CATCHUP_GOSSIP_BLOCK_FETCH_TIMEOUT_SEC.at(LATEST_VERSION)
}
fn default_catchup_ledger_download_retry_attempts() -> i64 {
    CATCHUP_LEDGER_DOWNLOAD_RETRY_ATTEMPTS.at(LATEST_VERSION)
}
fn default_catchup_block_download_retry_attempts() -> i64 {
    CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS.at(LATEST_VERSION)
}
fn default_tx_sync_timeout_seconds() -> i64 {
    TX_SYNC_TIMEOUT_SECONDS.at(LATEST_VERSION)
}
fn default_tx_sync_interval_seconds() -> i64 {
    TX_SYNC_INTERVAL_SECONDS.at(LATEST_VERSION)
}
fn default_tx_sync_serve_response_size() -> i64 {
    TX_SYNC_SERVE_RESPONSE_SIZE.at(LATEST_VERSION)
}
fn default_force_fetch_transactions() -> bool {
    FORCE_FETCH_TRANSACTIONS.at(LATEST_VERSION)
}
fn default_enable_verbosed_transaction_sync_logging() -> bool {
    ENABLE_VERBOSED_TRANSACTION_SYNC_LOGGING.at(LATEST_VERSION)
}
fn default_transaction_sync_data_exchange_rate() -> u64 {
    TRANSACTION_SYNC_DATA_EXCHANGE_RATE.at(LATEST_VERSION)
}
fn default_transaction_sync_significant_message_threshold() -> u64 {
    TRANSACTION_SYNC_SIGNIFICANT_MESSAGE_THRESHOLD.at(LATEST_VERSION)
}
fn default_tx_backlog_service_rate_window_seconds() -> i64 {
    TX_BACKLOG_SERVICE_RATE_WINDOW_SECONDS.at(LATEST_VERSION)
}
fn default_tx_backlog_app_tx_rate_limiter_max_size() -> i64 {
    TX_BACKLOG_APP_TX_RATE_LIMITER_MAX_SIZE.at(LATEST_VERSION)
}
fn default_tx_backlog_app_tx_per_second_rate() -> i64 {
    TX_BACKLOG_APP_TX_PER_SECOND_RATE.at(LATEST_VERSION)
}
fn default_tx_backlog_app_rate_limiting_congestion_pct() -> i64 {
    TX_BACKLOG_APP_RATE_LIMITING_CONGESTION_PCT.at(LATEST_VERSION)
}
fn default_tx_backlog_rate_limiting_congestion_pct() -> i64 {
    TX_BACKLOG_RATE_LIMITING_CONGESTION_PCT.at(LATEST_VERSION)
}
fn default_tx_backlog_app_rate_limiting_count_erl_drops() -> bool {
    TX_BACKLOG_APP_RATE_LIMITING_COUNT_ERL_DROPS.at(LATEST_VERSION)
}
fn default_enable_tx_backlog_app_rate_limiting() -> bool {
    ENABLE_TX_BACKLOG_APP_RATE_LIMITING.at(LATEST_VERSION)
}
fn default_tx_backlog_size() -> i64 {
    TX_BACKLOG_SIZE.at(LATEST_VERSION)
}
fn default_tx_backlog_reserved_capacity_per_peer() -> i64 {
    TX_BACKLOG_RESERVED_CAPACITY_PER_PEER.at(LATEST_VERSION)
}
fn default_enable_tx_backlog_rate_limiting() -> bool {
    ENABLE_TX_BACKLOG_RATE_LIMITING.at(LATEST_VERSION)
}
fn default_tx_pool_size() -> i64 {
    TX_POOL_SIZE.at(LATEST_VERSION)
}
fn default_tx_pool_exponential_increase_factor() -> u64 {
    TX_POOL_EXPONENTIAL_INCREASE_FACTOR.at(LATEST_VERSION)
}
fn default_proposal_assembly_time() -> i64 {
    PROPOSAL_ASSEMBLY_TIME.at(LATEST_VERSION)
}
fn default_verified_transcations_cache_size() -> i64 {
    VERIFIED_TRANSCATIONS_CACHE_SIZE.at(LATEST_VERSION)
}
fn default_catchup_block_validate_mode() -> i64 {
    CATCHUP_BLOCK_VALIDATE_MODE.at(LATEST_VERSION)
}
fn default_deadlock_detection() -> i64 {
    DEADLOCK_DETECTION.at(LATEST_VERSION)
}
fn default_deadlock_detection_threshold() -> i64 {
    DEADLOCK_DETECTION_THRESHOLD.at(LATEST_VERSION)
}
fn default_enable_block_service_fallback_to_archiver() -> bool {
    ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER.at(LATEST_VERSION)
}
fn default_enable_catchup_from_archive_servers() -> bool {
    ENABLE_CATCHUP_FROM_ARCHIVE_SERVERS.at(LATEST_VERSION)
}
fn default_is_indexer_active() -> bool {
    IS_INDEXER_ACTIVE.at(LATEST_VERSION)
}
fn default_network_message_trace_server() -> String {
    NETWORK_MESSAGE_TRACE_SERVER.at(LATEST_VERSION)
}
fn default_node_exporter_path() -> String {
    NODE_EXPORTER_PATH.at(LATEST_VERSION)
}
fn default_node_exporter_listen_address() -> String {
    NODE_EXPORTER_LISTEN_ADDRESS.at(LATEST_VERSION)
}
fn default_peer_ping_period_seconds() -> i64 {
    PEER_PING_PERIOD_SECONDS.at(LATEST_VERSION)
}
fn default_reconnect_time() -> i64 {
    RECONNECT_TIME.at(LATEST_VERSION)
}
fn default_run_hosted() -> bool {
    RUN_HOSTED.at(LATEST_VERSION)
}
fn default_storage_engine() -> String {
    STORAGE_ENGINE.at(LATEST_VERSION)
}
fn default_falcon_backend() -> String {
    FALCON_BACKEND.at(LATEST_VERSION)
}
fn default_suggested_fee_block_history() -> i64 {
    SUGGESTED_FEE_BLOCK_HISTORY.at(LATEST_VERSION)
}
fn default_suggested_fee_sliding_window_size() -> u32 {
    SUGGESTED_FEE_SLIDING_WINDOW_SIZE.at(LATEST_VERSION)
}
fn default_enable_assemble_stats() -> bool {
    ENABLE_ASSEMBLE_STATS.at(LATEST_VERSION)
}
fn default_enable_process_block_stats() -> bool {
    ENABLE_PROCESS_BLOCK_STATS.at(LATEST_VERSION)
}
fn default_max_block_history_lookback() -> u64 {
    MAX_BLOCK_HISTORY_LOOKBACK.at(LATEST_VERSION)
}
fn default_agreement_incoming_votes_queue_length() -> u64 {
    AGREEMENT_INCOMING_VOTES_QUEUE_LENGTH.at(LATEST_VERSION)
}
fn default_agreement_incoming_proposals_queue_length() -> u64 {
    AGREEMENT_INCOMING_PROPOSALS_QUEUE_LENGTH.at(LATEST_VERSION)
}
fn default_agreement_incoming_bundles_queue_length() -> u64 {
    AGREEMENT_INCOMING_BUNDLES_QUEUE_LENGTH.at(LATEST_VERSION)
}
fn default_max_acct_lookback() -> u64 {
    MAX_ACCT_LOOKBACK.at(LATEST_VERSION)
}
fn default_enable_agreement_reporting() -> bool {
    ENABLE_AGREEMENT_REPORTING.at(LATEST_VERSION)
}
fn default_enable_agreement_time_metrics() -> bool {
    ENABLE_AGREEMENT_TIME_METRICS.at(LATEST_VERSION)
}
fn default_telemetry_to_log() -> bool {
    TELEMETRY_TO_LOG.at(LATEST_VERSION)
}
fn default_base_logger_debug_level() -> u32 {
    BASE_LOGGER_DEBUG_LEVEL.at(LATEST_VERSION)
}
fn default_cadaver_size_target() -> u64 {
    CADAVER_SIZE_TARGET.at(LATEST_VERSION)
}
fn default_cadaver_directory() -> String {
    CADAVER_DIRECTORY.at(LATEST_VERSION)
}
fn default_log_size_limit() -> u64 {
    LOG_SIZE_LIMIT.at(LATEST_VERSION)
}
fn default_log_archive_name() -> String {
    LOG_ARCHIVE_NAME.at(LATEST_VERSION)
}
fn default_log_archive_max_age() -> String {
    LOG_ARCHIVE_MAX_AGE.at(LATEST_VERSION)
}
fn default_enable_profiler() -> bool {
    ENABLE_PROFILER.at(LATEST_VERSION)
}
fn default_enable_top_accounts_reporting() -> bool {
    ENABLE_TOP_ACCOUNTS_REPORTING.at(LATEST_VERSION)
}
fn default_peer_connections_update_interval() -> i64 {
    PEER_CONNECTIONS_UPDATE_INTERVAL.at(LATEST_VERSION)
}
fn default_heartbeat_update_interval() -> i64 {
    HEARTBEAT_UPDATE_INTERVAL.at(LATEST_VERSION)
}
fn default_participation_keys_refresh_interval() -> i64 {
    PARTICIPATION_KEYS_REFRESH_INTERVAL.at(LATEST_VERSION)
}
fn default_enable_ping_handler() -> bool {
    ENABLE_PING_HANDLER.at(LATEST_VERSION)
}
fn default_public_address() -> String {
    PUBLIC_ADDRESS.at(LATEST_VERSION)
}
fn default_p2p_hybrid_net_address() -> String {
    P2P_HYBRID_NET_ADDRESS.at(LATEST_VERSION)
}
fn default_announce_participation_key() -> bool {
    ANNOUNCE_PARTICIPATION_KEY.at(LATEST_VERSION)
}
fn default_priority_peers() -> BTreeMap<String, bool> {
    PRIORITY_PEERS.at(LATEST_VERSION)
}
fn default_reserved_fds() -> u64 {
    RESERVED_FDS.at(LATEST_VERSION)
}
fn default_incoming_message_filter_bucket_count() -> i64 {
    INCOMING_MESSAGE_FILTER_BUCKET_COUNT.at(LATEST_VERSION)
}
fn default_incoming_message_filter_bucket_size() -> i64 {
    INCOMING_MESSAGE_FILTER_BUCKET_SIZE.at(LATEST_VERSION)
}
fn default_outgoing_message_filter_bucket_count() -> i64 {
    OUTGOING_MESSAGE_FILTER_BUCKET_COUNT.at(LATEST_VERSION)
}
fn default_outgoing_message_filter_bucket_size() -> i64 {
    OUTGOING_MESSAGE_FILTER_BUCKET_SIZE.at(LATEST_VERSION)
}
fn default_enable_outgoing_network_message_filtering() -> bool {
    ENABLE_OUTGOING_NETWORK_MESSAGE_FILTERING.at(LATEST_VERSION)
}
fn default_enable_incoming_message_filter() -> bool {
    ENABLE_INCOMING_MESSAGE_FILTER.at(LATEST_VERSION)
}
fn default_dns_security_flags() -> u32 {
    DNS_SECURITY_FLAGS.at(LATEST_VERSION)
}
fn default_network_protocol_version() -> String {
    NETWORK_PROTOCOL_VERSION.at(LATEST_VERSION)
}
fn default_use_x_forwarded_for_address_field() -> String {
    USE_X_FORWARDED_FOR_ADDRESS_FIELD.at(LATEST_VERSION)
}
fn default_disable_outgoing_connection_throttling() -> bool {
    DISABLE_OUTGOING_CONNECTION_THROTTLING.at(LATEST_VERSION)
}
fn default_disable_localhost_connection_rate_limit() -> bool {
    DISABLE_LOCALHOST_CONNECTION_RATE_LIMIT.at(LATEST_VERSION)
}
fn default_block_service_custom_fallback_endpoints() -> String {
    BLOCK_SERVICE_CUSTOM_FALLBACK_ENDPOINTS.at(LATEST_VERSION)
}
fn default_enable_request_logger() -> bool {
    ENABLE_REQUEST_LOGGER.at(LATEST_VERSION)
}
fn default_fallback_dns_resolver_address() -> String {
    FALLBACK_DNS_RESOLVER_ADDRESS.at(LATEST_VERSION)
}
fn default_p2p_private_key_location() -> String {
    P2P_PRIVATE_KEY_LOCATION.at(LATEST_VERSION)
}
fn default_enable_dht_providers() -> bool {
    ENABLE_DHT_PROVIDERS.at(LATEST_VERSION)
}
fn default_dht_mode() -> String {
    DHT_MODE.at(LATEST_VERSION)
}
fn default_enable_vote_compression() -> bool {
    ENABLE_VOTE_COMPRESSION.at(LATEST_VERSION)
}
fn default_enable_runtime_metrics() -> bool {
    ENABLE_RUNTIME_METRICS.at(LATEST_VERSION)
}
fn default_enable_netdev_metrics() -> bool {
    ENABLE_NET_DEV_METRICS.at(LATEST_VERSION)
}
fn default_enable_metric_reporting() -> bool {
    ENABLE_METRIC_REPORTING.at(LATEST_VERSION)
}
fn default_enable_account_updates_stats() -> bool {
    ENABLE_ACCOUNT_UPDATES_STATS.at(LATEST_VERSION)
}
fn default_account_updates_stats_interval() -> i64 {
    ACCOUNT_UPDATES_STATS_INTERVAL.at(LATEST_VERSION)
}

/// Convert go's `BaseLoggerDebugLevel` (`config.Local`, go's `logging.Level`
/// in `../go-algorand/logging/log.go:51-75`: 0=Panic, 1=Fatal, 2=Error,
/// 3=Warn, 4=Info, 5=Debug) into a `tracing_subscriber::EnvFilter` directive
/// string. algod-rust's `tracing` crate has no distinct Panic/Fatal
/// severities (both terminate the process without a dedicated log level
/// below Error), so levels 0 and 1 both map to `"error"` — the closest
/// applicable severity, matching that go's Panic/Fatal logger calls still
/// emit an error-severity message before terminating. Any level above 5
/// (an operator-supplied out-of-range value) also maps to `"debug"`, go's
/// own most-verbose level, rather than panicking on an unrecognized input.
pub fn base_logger_debug_level_to_filter_directive(level: u32) -> &'static str {
    match level {
        0..=2 => "error",
        3 => "warn",
        4 => "info",
        _ => "debug",
    }
}

/// `config.Local`-equivalent node configuration, loaded from `config.json`
/// as a partial overlay onto version-tagged defaults. See the module docs
/// for the mechanism and how to add a field.
///
/// Field-level `#[serde(default = "...")]` (rather than a struct-level
/// `#[serde(default)]`) is what gives every field its own correct
/// "value when absent from the JSON" — each one falls back to its own
/// latest-version default, except `version` itself, which falls back to
/// `0`, matching go's explicit reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Local {
    /// Tracks which version of the defaults this config was last migrated
    /// to. Go: `Local.Version` (`localTemplate.go:46`).
    #[serde(rename = "Version", default = "default_version")]
    pub version: u32,

    /// Go: `MaxConnectionsPerIP`. Wired into `algo-network`'s
    /// `WebsocketNetworkConfig::max_connections_per_ip` on both `relay` and
    /// `participate` (issue #748).
    #[serde(
        rename = "MaxConnectionsPerIP",
        default = "default_max_connections_per_ip"
    )]
    pub max_connections_per_ip: i64,

    /// Go: `IncomingConnectionsLimit`. Wired into
    /// `WebsocketNetworkConfig::incoming_connections_limit` — see
    /// `max_connections_per_ip`'s note.
    #[serde(
        rename = "IncomingConnectionsLimit",
        default = "default_incoming_connections_limit"
    )]
    pub incoming_connections_limit: i64,

    /// Go: `EnableP2P`.
    #[serde(rename = "EnableP2P", default = "default_enable_p2p")]
    pub enable_p2p: bool,

    /// Go: `EnableP2PHybridMode`.
    #[serde(
        rename = "EnableP2PHybridMode",
        default = "default_enable_p2p_hybrid_mode"
    )]
    pub enable_p2p_hybrid_mode: bool,

    /// Go: `P2PHybridIncomingConnectionsLimit`. Wired into
    /// [`Local::adjust_connection_limits`]'s FD-pressure rebalancing
    /// (issue #949).
    #[serde(
        rename = "P2PHybridIncomingConnectionsLimit",
        default = "default_p2p_hybrid_incoming_connections_limit"
    )]
    pub p2p_hybrid_incoming_connections_limit: i64,

    /// Go: `P2PPersistPeerID`.
    #[serde(rename = "P2PPersistPeerID", default = "default_p2p_persist_peer_id")]
    pub p2p_persist_peer_id: bool,

    /// Go: `GossipFanout`. Target number of outgoing gossip peers.
    #[serde(rename = "GossipFanout", default = "default_gossip_fanout")]
    pub gossip_fanout: i64,

    /// Go: `BroadcastConnectionsLimit`. `-1` means unbounded. Wired into
    /// `WebsocketNetworkConfig::broadcast_connections_limit` (issue #748
    /// fixed algod-rust's prior hardcoded `35` default, which diverged
    /// from go's real unbounded-by-default behavior).
    #[serde(
        rename = "BroadcastConnectionsLimit",
        default = "default_broadcast_connections_limit"
    )]
    pub broadcast_connections_limit: i64,

    /// Go: `ConnectionsRateLimitingCount`. New connections and HTTP requests that
    /// one host may make per `ConnectionsRateLimitingWindowSeconds`, and
    /// connections it may hold open.
    #[serde(
        rename = "ConnectionsRateLimitingCount",
        default = "default_connections_rate_limiting_count"
    )]
    pub connections_rate_limiting_count: u64,

    /// Go: `ConnectionsRateLimitingWindowSeconds`. Previously entirely
    /// absent from algod-rust, which only modeled the *count* half of this
    /// pair (issue #748).
    #[serde(
        rename = "ConnectionsRateLimitingWindowSeconds",
        default = "default_connections_rate_limiting_window_seconds"
    )]
    pub connections_rate_limiting_window_seconds: u64,

    /// Go: `TLSCertFile`. Wired into both `relay` and `participate` (the
    /// latter previously had no TLS knob at all — issue #748).
    #[serde(rename = "TLSCertFile", default = "default_tls_cert_file")]
    pub tls_cert_file: String,

    /// Go: `TLSKeyFile`. See `tls_cert_file`'s note.
    #[serde(rename = "TLSKeyFile", default = "default_tls_key_file")]
    pub tls_key_file: String,

    /// Go: `DisableAPIAuth`. Wired into `algo-rest-api`'s router: when set,
    /// the public (non-admin) API token check is skipped, matching go's own
    /// "non-admin only" scope for this knob — admin endpoints still always
    /// require the admin token.
    #[serde(rename = "DisableAPIAuth", default = "default_disable_api_auth")]
    pub disable_api_auth: bool,

    /// Go: `EnableGossipService`. Wired: when `false`, the gossip WS
    /// listener is not opened even if a listen address is configured.
    #[serde(
        rename = "EnableGossipService",
        default = "default_enable_gossip_service"
    )]
    pub enable_gossip_service: bool,

    /// Go: `DisableNetworking`. Wired: when `true`, `relay`/`participate`
    /// skip opening the WS-gossip listener, dialing/DNS-discovering WS-gossip
    /// peers, and starting the libp2p P2P transport, plus `relay`'s
    /// block-catchup loop — see [`DISABLE_NETWORKING`]'s doc comment and
    /// `bin/algod-rust/src/commands/network_common.rs::networking_active`.
    #[serde(rename = "DisableNetworking", default = "default_disable_networking")]
    pub disable_networking: bool,

    /// Go: `EnableLedgerService`. **Documented no-op**: algod-rust has no
    /// ledger-serving HTTP service to gate yet (see this field's
    /// `VersionedDefault` doc comment). Round-trips through `config.json`
    /// for forward compatibility; wiring is deferred to whichever follow-up
    /// issue implements the underlying service.
    #[serde(
        rename = "EnableLedgerService",
        default = "default_enable_ledger_service"
    )]
    pub enable_ledger_service: bool,

    /// Go: `EnableBlockService`. **Deliberately not wired to gate the HTTP
    /// block-fetch route** (`/v{n}/{genesisID}/block/{round}`), unlike go
    /// where this route is a secondary/archival path: in algod-rust's
    /// actual architecture that same route is the primary relay-to-relay
    /// and `sync`-to-relay catchup mechanism (`bin/algod-rust/src/
    /// commands/{relay,sync}.rs`), so honoring go's real default (`false`)
    /// would silently break block catchup for anyone who didn't know to
    /// flip this on — a regression risk judged not worth taking for a
    /// config-parity field alone (issue #748). The field still round-trips
    /// through `config.json` for forward compatibility. `EnableGossipService`/
    /// `EnableGossipBlockService` below are the fields actually wired to
    /// gate real behavior. On the P2P transport the block route does follow
    /// go: `participate` serves it there when this is true or a
    /// `NetAddress` is set (go's `enrichNetworkingConfig`), issue #2745.
    #[serde(
        rename = "EnableBlockService",
        default = "default_enable_block_service"
    )]
    pub enable_block_service: bool,

    /// Go: `EnableGossipBlockService`. Wired: gates whether the
    /// `UniEnsBlockReq` gossip-tag handler is registered.
    #[serde(
        rename = "EnableGossipBlockService",
        default = "default_enable_gossip_block_service"
    )]
    pub enable_gossip_block_service: bool,

    /// Go: `BlockServiceMemCap`. Wired into
    /// `WebsocketNetworkConfig::block_service_mem_cap`'s default (issue
    /// #748 fixed a prior binary-MiB-vs-decimal-byte-count divergence).
    #[serde(
        rename = "BlockServiceMemCap",
        default = "default_block_service_mem_cap"
    )]
    pub block_service_mem_cap: u64,

    /// Go: `ForceRelayMessages`: relay (forward) gossip messages even when
    /// no listen address is configured. Wired into
    /// `WebsocketNetworkConfig::relay_messages` alongside the existing
    /// `--relay-messages` CLI flag on `participate` (issue #748 also fixed
    /// a related bug: the WS listener previously refused to bind when a
    /// listen address was set but this flag was `false`, which does not
    /// match go's `IsListenServer`-only listener gating).
    #[serde(
        rename = "ForceRelayMessages",
        default = "default_force_relay_messages"
    )]
    pub force_relay_messages: bool,

    /// Go: `DNSBootstrapID`. Wired into `relay`/`participate`/`sync
    /// --gossip`, generalizing the DNS-bootstrap template beyond the
    /// `observe` subcommand it was previously confined to (issue #748).
    #[serde(rename = "DNSBootstrapID", default = "default_dns_bootstrap_id")]
    pub dns_bootstrap_id: String,

    /// Go: `CatchpointDir`. Wired into `algod-rust catchpoint export`/
    /// `download`'s default output directory when `--output` is omitted
    /// (issue #749). Empty string means "no override" (caller must supply
    /// an explicit output path), matching go's "falls back to
    /// ColdDataDir/datadir" semantics adapted to algod-rust's simpler
    /// one-shot-CLI catchpoint model.
    #[serde(rename = "CatchpointDir", default = "default_catchpoint_dir")]
    pub catchpoint_dir: String,

    /// Go: `StateproofDir`. **Documented no-op** — see this field's
    /// `VersionedDefault` doc comment. Round-trips through `config.json`
    /// for forward compatibility.
    #[serde(rename = "StateproofDir", default = "default_stateproof_dir")]
    pub stateproof_dir: String,

    /// Go: `HotDataDir`. Issue #953. Wired into `algod-rust participate`'s
    /// ledger/crash-db path resolution — see this field's `VersionedDefault`
    /// doc comment.
    #[serde(rename = "HotDataDir", default = "default_hot_data_dir")]
    pub hot_data_dir: String,

    /// Go: `ColdDataDir`. Issue #953. Wired into `algod-rust participate`'s
    /// ledger path resolution — see this field's `VersionedDefault` doc
    /// comment.
    #[serde(rename = "ColdDataDir", default = "default_cold_data_dir")]
    pub cold_data_dir: String,

    /// Go: `TrackerDBDir`. Issue #953. Wired into `algod-rust participate`'s
    /// tracker-database path resolution — see this field's
    /// `VersionedDefault` doc comment.
    #[serde(rename = "TrackerDBDir", default = "default_tracker_db_dir")]
    pub tracker_db_dir: String,

    /// Go: `BlockDBDir`. Issue #953. Wired into `algod-rust participate`'s
    /// block-database path resolution — see this field's `VersionedDefault`
    /// doc comment.
    #[serde(rename = "BlockDBDir", default = "default_block_db_dir")]
    pub block_db_dir: String,

    /// Go: `CrashDBDir`. Issue #953. Wired into `algod-rust participate`'s
    /// agreement crash-recovery database path resolution — see this
    /// field's `VersionedDefault` doc comment.
    #[serde(rename = "CrashDBDir", default = "default_crash_db_dir")]
    pub crash_db_dir: String,

    /// Go: `LogFileDir`. **Formally retired as a no-op** (issue #1137) —
    /// see this field's `VersionedDefault` doc comment. Round-trips
    /// through `config.json` for forward compatibility.
    #[serde(rename = "LogFileDir", default = "default_log_file_dir")]
    pub log_file_dir: String,

    /// Go: `LogArchiveDir`. **Formally retired as a no-op** (issue #1137)
    /// — see this field's `VersionedDefault` doc comment. Round-trips
    /// through `config.json` for forward compatibility.
    #[serde(rename = "LogArchiveDir", default = "default_log_archive_dir")]
    pub log_archive_dir: String,

    /// Go: `CatchpointInterval`. Wired into the live block-apply loop
    /// (issue #770) — see this field's `VersionedDefault` doc comment.
    #[serde(rename = "CatchpointInterval", default = "default_catchpoint_interval")]
    pub catchpoint_interval: u64,

    /// Go: `CatchpointFileHistoryLength`. Wired into automatic-generation
    /// retention (issue #770) — see this field's `VersionedDefault` doc
    /// comment.
    #[serde(
        rename = "CatchpointFileHistoryLength",
        default = "default_catchpoint_file_history_length"
    )]
    pub catchpoint_file_history_length: i64,

    /// Go: `CatchpointTracking`. Wired into [`Local::stores_catchpoints`]/
    /// [`Local::tracks_catchpoints`] (issue #770) — see this field's
    /// `VersionedDefault` doc comment.
    #[serde(rename = "CatchpointTracking", default = "default_catchpoint_tracking")]
    pub catchpoint_tracking: i64,

    /// Go: `Archival`. See the [`ARCHIVAL`] static's doc comment for the
    /// narrow scope this field is added under (issue #770): it exists
    /// solely to feed [`Local::stores_catchpoints`]'s automatic-mode gate,
    /// not as a general archival-vs-pruning-node implementation.
    #[serde(rename = "Archival", default = "default_archival")]
    pub archival: bool,

    /// Go: `OptimizeAccountsDatabaseOnStartup`. Wired into
    /// `SqliteLedger::vacuum_accounts_database` (issue #749).
    #[serde(
        rename = "OptimizeAccountsDatabaseOnStartup",
        default = "default_optimize_accounts_database_on_startup"
    )]
    pub optimize_accounts_database_on_startup: bool,

    /// Go: `LedgerSynchronousMode`. Wired into
    /// `SqliteLedger::set_synchronous_mode` (issue #749), replacing the
    /// previously-implicit (unset) SQLite `synchronous` pragma on the main
    /// ledger connection.
    #[serde(
        rename = "LedgerSynchronousMode",
        default = "default_ledger_synchronous_mode"
    )]
    pub ledger_synchronous_mode: i64,

    /// Go: `AccountsRebuildSynchronousMode`. Wired into the
    /// rebuild-shaped connections (catchpoint import/verify, catchpoint-sync
    /// bulk import) that previously hardcoded `PRAGMA synchronous=NORMAL`
    /// unconditionally (issue #749).
    #[serde(
        rename = "AccountsRebuildSynchronousMode",
        default = "default_accounts_rebuild_synchronous_mode"
    )]
    pub accounts_rebuild_synchronous_mode: i64,

    /// Go: `MaxCatchpointDownloadDuration`. Nanoseconds. Wired into
    /// `CatchpointDownloadConfig::timeout` (issue #749 fixed a prior
    /// hardcoded 30-minute value that matched neither of go's real
    /// defaults).
    #[serde(
        rename = "MaxCatchpointDownloadDuration",
        default = "default_max_catchpoint_download_duration"
    )]
    pub max_catchpoint_download_duration: i64,

    /// Go: `MinCatchpointFileDownloadBytesPerSecond`. Wired into
    /// `CatchpointDownloadConfig`'s per-chunk stall-detection timeout
    /// (issue #749).
    #[serde(
        rename = "MinCatchpointFileDownloadBytesPerSecond",
        default = "default_min_catchpoint_file_download_bytes_per_second"
    )]
    pub min_catchpoint_file_download_bytes_per_second: u64,

    /// Go: `DisableLedgerLRUCache`. Wired into `MerkleTrieCache`'s
    /// eviction (issue #749): when `true`, `evict()` becomes a no-op.
    #[serde(
        rename = "DisableLedgerLRUCache",
        default = "default_disable_ledger_lru_cache"
    )]
    pub disable_ledger_lru_cache: bool,

    /// Go: `EndpointAddress`. The headline fix of issue #751 — see
    /// [`ENDPOINT_ADDRESS`]'s doc comment for the full decision record.
    #[serde(rename = "EndpointAddress", default = "default_endpoint_address")]
    pub endpoint_address: String,

    /// Go: `RestReadTimeoutSeconds`. Wired into `ApiServer::serve` (issue
    /// #751) — see [`REST_READ_TIMEOUT_SECONDS`]'s doc comment.
    #[serde(
        rename = "RestReadTimeoutSeconds",
        default = "default_rest_read_timeout_seconds"
    )]
    pub rest_read_timeout_seconds: i64,

    /// Go: `RestWriteTimeoutSeconds`. See `rest_read_timeout_seconds`'s note.
    #[serde(
        rename = "RestWriteTimeoutSeconds",
        default = "default_rest_write_timeout_seconds"
    )]
    pub rest_write_timeout_seconds: i64,

    /// Go: `EnablePrivateNetworkAccessHeader`. Wired into the REST router's
    /// CORS middleware (issue #751).
    #[serde(
        rename = "EnablePrivateNetworkAccessHeader",
        default = "default_enable_private_network_access_header"
    )]
    pub enable_private_network_access_header: bool,

    /// Go: `RestConnectionsSoftLimit`. Wired into the REST router as a
    /// concurrency-limit admission bound (issue #751).
    #[serde(
        rename = "RestConnectionsSoftLimit",
        default = "default_rest_connections_soft_limit"
    )]
    pub rest_connections_soft_limit: u64,

    /// Go: `RestConnectionsHardLimit`. Wired into `ApiServer::serve`'s
    /// accept loop (issue #751).
    #[serde(
        rename = "RestConnectionsHardLimit",
        default = "default_rest_connections_hard_limit"
    )]
    pub rest_connections_hard_limit: u64,

    /// Go: `MaxAPIResourcesPerAccount`. Wired into
    /// `AlgodNodeInterface::max_api_resources_per_account`, replacing a
    /// prior hardcoded trait-default-only value (issue #751).
    #[serde(
        rename = "MaxAPIResourcesPerAccount",
        default = "default_max_api_resources_per_account"
    )]
    pub max_api_resources_per_account: u64,

    /// Go: `EnableUsageLog`. **Documented no-op** — see
    /// [`ENABLE_USAGE_LOG`]'s doc comment.
    #[serde(rename = "EnableUsageLog", default = "default_enable_usage_log")]
    pub enable_usage_log: bool,

    /// Go: `MaxAPIBoxPerApplication`. Same "hardcoded → configurable" fix
    /// as `max_api_resources_per_account` (issue #751).
    #[serde(
        rename = "MaxAPIBoxPerApplication",
        default = "default_max_api_box_per_application"
    )]
    pub max_api_box_per_application: u64,

    /// Go: `TxIncomingFilteringFlags`. **Documented no-op** — see
    /// [`TX_INCOMING_FILTERING_FLAGS`]'s doc comment.
    #[serde(
        rename = "TxIncomingFilteringFlags",
        default = "default_tx_incoming_filtering_flags"
    )]
    pub tx_incoming_filtering_flags: u32,

    /// Go: `EnableExperimentalAPI`. Now genuinely wired (issue #751) — see
    /// [`ENABLE_EXPERIMENTAL_API`]'s doc comment.
    #[serde(
        rename = "EnableExperimentalAPI",
        default = "default_enable_experimental_api"
    )]
    pub enable_experimental_api: bool,

    /// Go: `EnableFollowMode`. **Documented no-op / architectural decision
    /// recorded** — see [`ENABLE_FOLLOW_MODE`]'s doc comment.
    #[serde(rename = "EnableFollowMode", default = "default_enable_follow_mode")]
    pub enable_follow_mode: bool,

    /// Go: `EnableTxnEvalTracer`. **Documented no-op** — see
    /// [`ENABLE_TXN_EVAL_TRACER`]'s doc comment.
    #[serde(
        rename = "EnableTxnEvalTracer",
        default = "default_enable_txn_eval_tracer"
    )]
    pub enable_txn_eval_tracer: bool,

    /// Go: `TxIncomingFilterMaxSize`. **Documented no-op** — see
    /// [`TX_INCOMING_FILTER_MAX_SIZE`]'s doc comment.
    #[serde(
        rename = "TxIncomingFilterMaxSize",
        default = "default_tx_incoming_filter_max_size"
    )]
    pub tx_incoming_filter_max_size: u64,

    /// Go: `EnableDeveloperAPI`. **Fixes the `dev_mode` conflation bug** —
    /// see [`ENABLE_DEVELOPER_API`]'s doc comment.
    #[serde(
        rename = "EnableDeveloperAPI",
        default = "default_enable_developer_api"
    )]
    pub enable_developer_api: bool,

    /// **algod-rust-specific — no go-algorand equivalent.** go's
    /// `stateproof.Worker` is unconditionally started by every node
    /// (`node/node.go`'s `NewWorker`/`Start` calls are not gated behind any
    /// config flag); algod-rust's own state-proof signing/proving daemon
    /// (issue #814, `bin/algod-rust`'s `stateproof_service`) is
    /// deliberately opt-in instead, since it introduces a new gossip wire
    /// message type (`Tag::StateProofSig`) and autonomous transaction
    /// construction/broadcast that has not yet accumulated the same
    /// production mileage as the rest of this node's participation path.
    /// Defaults to `false`; set `"EnableStateProofWorker": true` in
    /// `config.json` to opt in.
    #[serde(rename = "EnableStateProofWorker", default)]
    pub enable_state_proof_worker: bool,

    /// Go: `CatchupParallelBlocks`. Wired into
    /// `CatchupService::start_with_parallelism` (issue #753 fixed a real
    /// behavioral gap: the periodic catchup path previously fetched blocks
    /// strictly serially with no worker pool at all). It is the number of
    /// concurrent block fetches; the window of rounds fetched ahead of the
    /// apply cursor is larger (DIV-010, issue #2204): up to twice as many,
    /// `1` stays strictly serial.
    #[serde(
        rename = "CatchupParallelBlocks",
        default = "default_catchup_parallel_blocks"
    )]
    pub catchup_parallel_blocks: u64,

    /// Go: `CatchupFailurePeerRefreshRate`. Config-field-only (issue #753)
    /// — see [`CATCHUP_FAILURE_PEER_REFRESH_RATE`]'s doc comment.
    #[serde(
        rename = "CatchupFailurePeerRefreshRate",
        default = "default_catchup_failure_peer_refresh_rate"
    )]
    pub catchup_failure_peer_refresh_rate: i64,

    /// Go: `CatchupHTTPBlockFetchTimeoutSec`. Config-field-only (issue
    /// #753) — see [`CATCHUP_HTTP_BLOCK_FETCH_TIMEOUT_SEC`]'s doc comment.
    #[serde(
        rename = "CatchupHTTPBlockFetchTimeoutSec",
        default = "default_catchup_http_block_fetch_timeout_sec"
    )]
    pub catchup_http_block_fetch_timeout_sec: i64,

    /// Go: `CatchupGossipBlockFetchTimeoutSec`. Config-field-only (issue
    /// #753) — see [`CATCHUP_GOSSIP_BLOCK_FETCH_TIMEOUT_SEC`]'s doc comment.
    #[serde(
        rename = "CatchupGossipBlockFetchTimeoutSec",
        default = "default_catchup_gossip_block_fetch_timeout_sec"
    )]
    pub catchup_gossip_block_fetch_timeout_sec: i64,

    /// Go: `CatchupLedgerDownloadRetryAttempts`. Config-field-only (issue
    /// #753) — see [`CATCHUP_LEDGER_DOWNLOAD_RETRY_ATTEMPTS`]'s doc comment.
    #[serde(
        rename = "CatchupLedgerDownloadRetryAttempts",
        default = "default_catchup_ledger_download_retry_attempts"
    )]
    pub catchup_ledger_download_retry_attempts: i64,

    /// Go: `CatchupBlockDownloadRetryAttempts`. Config-field-only (issue
    /// #753) — see [`CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS`]'s doc comment.
    #[serde(
        rename = "CatchupBlockDownloadRetryAttempts",
        default = "default_catchup_block_download_retry_attempts"
    )]
    pub catchup_block_download_retry_attempts: i64,

    /// Go: `TxSyncTimeoutSeconds`. Wired into
    /// `algo_network::TxSyncerConfig::sync_timeout` (issue #753) — see
    /// [`TX_SYNC_TIMEOUT_SECONDS`]'s doc comment.
    #[serde(
        rename = "TxSyncTimeoutSeconds",
        default = "default_tx_sync_timeout_seconds"
    )]
    pub tx_sync_timeout_seconds: i64,

    /// Go: `TxSyncIntervalSeconds`. Wired into
    /// `algo_network::TxSyncerConfig::sync_interval` (issue #753).
    #[serde(
        rename = "TxSyncIntervalSeconds",
        default = "default_tx_sync_interval_seconds"
    )]
    pub tx_sync_interval_seconds: i64,

    /// Go: `TxSyncServeResponseSize`. Wired into
    /// `algo_network::TxSyncerConfig::server_response_size` (issue #753).
    #[serde(
        rename = "TxSyncServeResponseSize",
        default = "default_tx_sync_serve_response_size"
    )]
    pub tx_sync_serve_response_size: i64,

    /// Go: `ForceFetchTransactions`. Wired into
    /// `algo_network::WebsocketNetworkConfig::force_fetch_transactions`
    /// (issue #1191) — see [`FORCE_FETCH_TRANSACTIONS`]'s doc comment.
    #[serde(
        rename = "ForceFetchTransactions",
        default = "default_force_fetch_transactions"
    )]
    pub force_fetch_transactions: bool,

    /// Go: `EnableVerbosedTransactionSyncLogging`. **Documented no-op**
    /// (issue #1191) — see
    /// [`ENABLE_VERBOSED_TRANSACTION_SYNC_LOGGING`]'s doc comment.
    #[serde(
        rename = "EnableVerbosedTransactionSyncLogging",
        default = "default_enable_verbosed_transaction_sync_logging"
    )]
    pub enable_verbosed_transaction_sync_logging: bool,

    /// Go: `TransactionSyncDataExchangeRate`. **Documented no-op** (issue
    /// #1191) — see [`TRANSACTION_SYNC_DATA_EXCHANGE_RATE`]'s doc comment.
    #[serde(
        rename = "TransactionSyncDataExchangeRate",
        default = "default_transaction_sync_data_exchange_rate"
    )]
    pub transaction_sync_data_exchange_rate: u64,

    /// Go: `TransactionSyncSignificantMessageThreshold`. **Documented
    /// no-op** (issue #1191) — see
    /// [`TRANSACTION_SYNC_SIGNIFICANT_MESSAGE_THRESHOLD`]'s doc comment.
    #[serde(
        rename = "TransactionSyncSignificantMessageThreshold",
        default = "default_transaction_sync_significant_message_threshold"
    )]
    pub transaction_sync_significant_message_threshold: u64,

    /// Go: `TxBacklogServiceRateWindowSeconds`. Wired into
    /// `algo_pool::AppRateLimiter`'s sliding-window duration (issue #821)
    /// — see [`TX_BACKLOG_SERVICE_RATE_WINDOW_SECONDS`]'s doc comment.
    #[serde(
        rename = "TxBacklogServiceRateWindowSeconds",
        default = "default_tx_backlog_service_rate_window_seconds"
    )]
    pub tx_backlog_service_rate_window_seconds: i64,

    /// Go: `TxBacklogAppTxRateLimiterMaxSize`. Wired into
    /// `algo_pool::AppRateLimiter`'s max cache size (issue #821) — see
    /// [`TX_BACKLOG_APP_TX_RATE_LIMITER_MAX_SIZE`]'s doc comment.
    #[serde(
        rename = "TxBacklogAppTxRateLimiterMaxSize",
        default = "default_tx_backlog_app_tx_rate_limiter_max_size"
    )]
    pub tx_backlog_app_tx_rate_limiter_max_size: i64,

    /// Go: `TxBacklogAppTxPerSecondRate`. Wired into
    /// `algo_pool::AppRateLimiter`'s per-app-per-origin admitted rate
    /// (issue #821) — see [`TX_BACKLOG_APP_TX_PER_SECOND_RATE`]'s doc
    /// comment.
    #[serde(
        rename = "TxBacklogAppTxPerSecondRate",
        default = "default_tx_backlog_app_tx_per_second_rate"
    )]
    pub tx_backlog_app_tx_per_second_rate: i64,

    /// Go: `TxBacklogAppRateLimitingCongestionPct`. Wired into
    /// `TxTagHandler`'s congestion threshold (issue #821) — see
    /// [`TX_BACKLOG_APP_RATE_LIMITING_CONGESTION_PCT`]'s doc comment.
    #[serde(
        rename = "TxBacklogAppRateLimitingCongestionPct",
        default = "default_tx_backlog_app_rate_limiting_congestion_pct"
    )]
    pub tx_backlog_app_rate_limiting_congestion_pct: i64,

    /// Go: `TxBacklogRateLimitingCongestionPct`, see
    /// [`TX_BACKLOG_RATE_LIMITING_CONGESTION_PCT`].
    #[serde(
        rename = "TxBacklogRateLimitingCongestionPct",
        default = "default_tx_backlog_rate_limiting_congestion_pct"
    )]
    pub tx_backlog_rate_limiting_congestion_pct: i64,

    /// Go: `TxBacklogAppRateLimitingCountERLDrops`, see
    /// [`TX_BACKLOG_APP_RATE_LIMITING_COUNT_ERL_DROPS`].
    #[serde(
        rename = "TxBacklogAppRateLimitingCountERLDrops",
        default = "default_tx_backlog_app_rate_limiting_count_erl_drops"
    )]
    pub tx_backlog_app_rate_limiting_count_erl_drops: bool,

    /// Go: `EnableTxBacklogAppRateLimiting`. Wired into whether
    /// `participate` attaches an `AppRateLimiter` to its `TxTagHandler`s
    /// at all (issue #821) — see [`ENABLE_TX_BACKLOG_APP_RATE_LIMITING`]'s
    /// doc comment.
    #[serde(
        rename = "EnableTxBacklogAppRateLimiting",
        default = "default_enable_tx_backlog_app_rate_limiting"
    )]
    pub enable_tx_backlog_app_rate_limiting: bool,

    /// Go: `TxBacklogSize`. Issue #1190: wired into
    /// `tx_backlog_queue_capacity_from_local`'s base capacity (feeding
    /// `algo_network::TxTagHandler::with_backlog_queue`) and, as an
    /// explicit-override fallback, `RestConfig::async_backlog_size` — see
    /// [`TX_BACKLOG_SIZE`]'s doc comment.
    #[serde(rename = "TxBacklogSize", default = "default_tx_backlog_size")]
    pub tx_backlog_size: i64,

    /// Go: `TxBacklogReservedCapacityPerPeer`. Issue #1190: wired into
    /// `tx_backlog_queue_capacity_from_local`'s per-peer queue-size
    /// addition (gated by `enable_tx_backlog_rate_limiting`) — see
    /// [`TX_BACKLOG_RESERVED_CAPACITY_PER_PEER`]'s doc comment for the
    /// scope of what is and isn't ported (queue sizing only, not the
    /// per-peer fairness/reservation enforcement itself).
    #[serde(
        rename = "TxBacklogReservedCapacityPerPeer",
        default = "default_tx_backlog_reserved_capacity_per_peer"
    )]
    pub tx_backlog_reserved_capacity_per_peer: i64,

    /// Go: `EnableTxBacklogRateLimiting`. Issue #1190: gates the
    /// `tx_backlog_reserved_capacity_per_peer` queue-size addition — see
    /// [`ENABLE_TX_BACKLOG_RATE_LIMITING`]'s doc comment.
    #[serde(
        rename = "EnableTxBacklogRateLimiting",
        default = "default_enable_tx_backlog_rate_limiting"
    )]
    pub enable_tx_backlog_rate_limiting: bool,

    /// Go: `TxPoolSize`. Issue #1149: wired into
    /// `algo_pool::PoolConfig::pool_size` — see [`TX_POOL_SIZE`]'s doc
    /// comment.
    #[serde(rename = "TxPoolSize", default = "default_tx_pool_size")]
    pub tx_pool_size: i64,

    /// Go: `TxPoolExponentialIncreaseFactor`. Issue #1149: wired into
    /// `algo_pool::PoolConfig::exponential_increase_factor` — see
    /// [`TX_POOL_EXPONENTIAL_INCREASE_FACTOR`]'s doc comment.
    #[serde(
        rename = "TxPoolExponentialIncreaseFactor",
        default = "default_tx_pool_exponential_increase_factor"
    )]
    pub tx_pool_exponential_increase_factor: u64,

    /// Go: `ProposalAssemblyTime`. Issue #1149: wired into
    /// `algo_pool::PoolConfig::proposal_assembly_time` — see
    /// [`PROPOSAL_ASSEMBLY_TIME`]'s doc comment.
    #[serde(
        rename = "ProposalAssemblyTime",
        default = "default_proposal_assembly_time"
    )]
    pub proposal_assembly_time: i64,

    /// Go: `VerifiedTranscationsCacheSize`. Issue #1149: wired into
    /// `PoolLedgerAdapter`'s verified-transaction-cache capacity — see
    /// [`VERIFIED_TRANSCATIONS_CACHE_SIZE`]'s doc comment.
    #[serde(
        rename = "VerifiedTranscationsCacheSize",
        default = "default_verified_transcations_cache_size"
    )]
    pub verified_transcations_cache_size: i64,

    /// Go: `CatchupBlockValidateMode`. **Formally retired as a no-op**
    /// (issue #1149) — see [`CATCHUP_BLOCK_VALIDATE_MODE`]'s doc comment.
    #[serde(
        rename = "CatchupBlockValidateMode",
        default = "default_catchup_block_validate_mode"
    )]
    pub catchup_block_validate_mode: i64,

    /// Go: `DeadlockDetection`. **Formally retired as a no-op** (issue
    /// #1149) — see [`DEADLOCK_DETECTION`]'s doc comment.
    #[serde(rename = "DeadlockDetection", default = "default_deadlock_detection")]
    pub deadlock_detection: i64,

    /// Go: `DeadlockDetectionThreshold`. **Formally retired as a no-op**
    /// (issue #1149) — see [`DEADLOCK_DETECTION_THRESHOLD`]'s doc comment.
    #[serde(
        rename = "DeadlockDetectionThreshold",
        default = "default_deadlock_detection_threshold"
    )]
    pub deadlock_detection_threshold: i64,

    /// Go: `EnableBlockServiceFallbackToArchiver`. **Formally retired as a
    /// no-op** (issue #1149), and dead upstream too — see
    /// [`ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER`]'s doc comment.
    #[serde(
        rename = "EnableBlockServiceFallbackToArchiver",
        default = "default_enable_block_service_fallback_to_archiver"
    )]
    pub enable_block_service_fallback_to_archiver: bool,

    /// Go: `EnableCatchupFromArchiveServers`. **Formally retired as a
    /// no-op** (issue #1149), and dead upstream too — see
    /// [`ENABLE_CATCHUP_FROM_ARCHIVE_SERVERS`]'s doc comment.
    #[serde(
        rename = "EnableCatchupFromArchiveServers",
        default = "default_enable_catchup_from_archive_servers"
    )]
    pub enable_catchup_from_archive_servers: bool,

    /// Go: `EnableMetricReporting`. **Formally retired as a no-op** (issue
    /// #1188, split from #1149) — see [`ENABLE_METRIC_REPORTING`]'s doc
    /// comment: it gates go-algorand's external node_exporter reporting
    /// loop, not `/metrics` route mounting or counter population, and the
    /// node_exporter integration itself is already retired (`NodeExporterPath`
    /// / `NodeExporterListenAddress`, issue #1149).
    #[serde(
        rename = "EnableMetricReporting",
        default = "default_enable_metric_reporting"
    )]
    pub enable_metric_reporting: bool,

    /// Go: `IsIndexerActive`. **Formally retired as a no-op** (issue
    /// #1149), and dead upstream too — see [`IS_INDEXER_ACTIVE`]'s doc
    /// comment.
    #[serde(rename = "IsIndexerActive", default = "default_is_indexer_active")]
    pub is_indexer_active: bool,

    /// Go: `NetworkMessageTraceServer`. **Formally retired as a no-op**
    /// (issue #1149) — see [`NETWORK_MESSAGE_TRACE_SERVER`]'s doc comment.
    #[serde(
        rename = "NetworkMessageTraceServer",
        default = "default_network_message_trace_server"
    )]
    pub network_message_trace_server: String,

    /// Go: `NodeExporterPath`. **Formally retired as a no-op** (issue
    /// #1149) — see [`NODE_EXPORTER_PATH`]'s doc comment.
    #[serde(rename = "NodeExporterPath", default = "default_node_exporter_path")]
    pub node_exporter_path: String,

    /// Go: `NodeExporterListenAddress`. **Formally retired as a no-op**
    /// (issue #1149) — see [`NODE_EXPORTER_LISTEN_ADDRESS`]'s doc comment.
    #[serde(
        rename = "NodeExporterListenAddress",
        default = "default_node_exporter_listen_address"
    )]
    pub node_exporter_listen_address: String,

    /// Go: `PeerPingPeriodSeconds`. **Formally retired as a no-op** (issue
    /// #1149) — deprecated-and-unused upstream too, see
    /// [`PEER_PING_PERIOD_SECONDS`]'s doc comment.
    #[serde(
        rename = "PeerPingPeriodSeconds",
        default = "default_peer_ping_period_seconds"
    )]
    pub peer_ping_period_seconds: i64,

    /// Go: `ReconnectTime`. **Formally retired as a no-op** (issue #1149)
    /// — deprecated-and-unused upstream too, see [`RECONNECT_TIME`]'s doc
    /// comment.
    #[serde(rename = "ReconnectTime", default = "default_reconnect_time")]
    pub reconnect_time: i64,

    /// Go: `RunHosted`. **Formally retired as a no-op** (issue #1149) —
    /// see [`RUN_HOSTED`]'s doc comment.
    #[serde(rename = "RunHosted", default = "default_run_hosted")]
    pub run_hosted: bool,

    /// Go: `StorageEngine`. **Formally retired as a no-op** (issue #1149)
    /// — see [`STORAGE_ENGINE`]'s doc comment.
    #[serde(rename = "StorageEngine", default = "default_storage_engine")]
    pub storage_engine: String,

    /// algod-rust-only: Falcon-1024 implementation selector (`"rust"` /
    /// `"c"`) — see [`FALCON_BACKEND`]'s doc comment and `DIV-001`.
    #[serde(rename = "FalconBackend", default = "default_falcon_backend")]
    pub falcon_backend: String,

    /// Go: `SuggestedFeeBlockHistory`. **Formally retired as a no-op**
    /// (issue #1149) — deprecated-and-unused upstream too, see
    /// [`SUGGESTED_FEE_BLOCK_HISTORY`]'s doc comment.
    #[serde(
        rename = "SuggestedFeeBlockHistory",
        default = "default_suggested_fee_block_history"
    )]
    pub suggested_fee_block_history: i64,

    /// Go: `SuggestedFeeSlidingWindowSize`. **Formally retired as a no-op**
    /// (issue #1149) — deprecated-and-unused upstream too, see
    /// [`SUGGESTED_FEE_SLIDING_WINDOW_SIZE`]'s doc comment.
    #[serde(
        rename = "SuggestedFeeSlidingWindowSize",
        default = "default_suggested_fee_sliding_window_size"
    )]
    pub suggested_fee_sliding_window_size: u32,

    /// Go: `EnableAssembleStats`. **Documented no-op** (issue #753) — see
    /// [`ENABLE_ASSEMBLE_STATS`]'s doc comment.
    #[serde(
        rename = "EnableAssembleStats",
        default = "default_enable_assemble_stats"
    )]
    pub enable_assemble_stats: bool,

    /// Go: `EnableProcessBlockStats`. **Documented no-op** (issue #753) —
    /// see [`ENABLE_PROCESS_BLOCK_STATS`]'s doc comment.
    #[serde(
        rename = "EnableProcessBlockStats",
        default = "default_enable_process_block_stats"
    )]
    pub enable_process_block_stats: bool,

    /// Go: `MaxBlockHistoryLookback`. **Documented no-op** (issue #753) —
    /// see [`MAX_BLOCK_HISTORY_LOOKBACK`]'s doc comment.
    #[serde(
        rename = "MaxBlockHistoryLookback",
        default = "default_max_block_history_lookback"
    )]
    pub max_block_history_lookback: u64,

    /// Go: `AgreementIncomingVotesQueueLength`. Wired into
    /// `algo_network::AgreementNetworkConfig::vote_queue_len` (issue #755)
    /// — see [`AGREEMENT_INCOMING_VOTES_QUEUE_LENGTH`]'s doc comment.
    #[serde(
        rename = "AgreementIncomingVotesQueueLength",
        default = "default_agreement_incoming_votes_queue_length"
    )]
    pub agreement_incoming_votes_queue_length: u64,

    /// Go: `AgreementIncomingProposalsQueueLength`. Wired into
    /// `algo_network::AgreementNetworkConfig::proposal_queue_len` (issue
    /// #755) — **fixes a real stale-default bug**, see
    /// [`AGREEMENT_INCOMING_PROPOSALS_QUEUE_LENGTH`]'s doc comment.
    #[serde(
        rename = "AgreementIncomingProposalsQueueLength",
        default = "default_agreement_incoming_proposals_queue_length"
    )]
    pub agreement_incoming_proposals_queue_length: u64,

    /// Go: `AgreementIncomingBundlesQueueLength`. Wired into
    /// `algo_network::AgreementNetworkConfig::bundle_queue_len` (issue
    /// #755) — **fixes a real stale-default bug**, see
    /// [`AGREEMENT_INCOMING_BUNDLES_QUEUE_LENGTH`]'s doc comment.
    #[serde(
        rename = "AgreementIncomingBundlesQueueLength",
        default = "default_agreement_incoming_bundles_queue_length"
    )]
    pub agreement_incoming_bundles_queue_length: u64,

    /// Go: `MaxAcctLookback`. Wired into
    /// `SqliteLedger::set_delta_cache_window` as a *floor*, not a ceiling
    /// (issue #755) — see [`MAX_ACCT_LOOKBACK`]'s doc comment for why a
    /// literal ceiling regressed CI's live parity suite.
    #[serde(rename = "MaxAcctLookback", default = "default_max_acct_lookback")]
    pub max_acct_lookback: u64,

    /// Go: `EnableAgreementReporting`. Wired into `Tracer::new`'s first
    /// argument via `Service::with_tracer` (issue #755) — see
    /// [`ENABLE_AGREEMENT_REPORTING`]'s doc comment.
    #[serde(
        rename = "EnableAgreementReporting",
        default = "default_enable_agreement_reporting"
    )]
    pub enable_agreement_reporting: bool,

    /// Go: `EnableAgreementTimeMetrics`. Wired into `Tracer::new`'s second
    /// argument via `Service::with_tracer` (issue #755) — see
    /// [`ENABLE_AGREEMENT_TIME_METRICS`]'s doc comment.
    #[serde(
        rename = "EnableAgreementTimeMetrics",
        default = "default_enable_agreement_time_metrics"
    )]
    pub enable_agreement_time_metrics: bool,

    /// Go: `TelemetryToLog`. **Documented no-op** — see
    /// [`TELEMETRY_TO_LOG`]'s doc comment.
    #[serde(rename = "TelemetryToLog", default = "default_telemetry_to_log")]
    pub telemetry_to_log: bool,

    /// Go: `BaseLoggerDebugLevel`. Not wired into the CLI's global
    /// subscriber — see [`BASE_LOGGER_DEBUG_LEVEL`]'s doc comment and
    /// [`base_logger_debug_level_to_filter_directive`].
    #[serde(
        rename = "BaseLoggerDebugLevel",
        default = "default_base_logger_debug_level"
    )]
    pub base_logger_debug_level: u32,

    /// Go: `CadaverSizeTarget`. `0` disables cadaver tracing. See
    /// [`CADAVER_SIZE_TARGET`]'s doc comment and
    /// `algo_agreement::trace::resolve_cadaver_config`.
    #[serde(rename = "CadaverSizeTarget", default = "default_cadaver_size_target")]
    pub cadaver_size_target: u64,

    /// Go: `CadaverDirectory`. See [`CADAVER_DIRECTORY`]'s doc comment.
    #[serde(rename = "CadaverDirectory", default = "default_cadaver_directory")]
    pub cadaver_directory: String,

    /// Go: `LogSizeLimit`. **Documented no-op** — see [`LOG_SIZE_LIMIT`]'s
    /// doc comment.
    #[serde(rename = "LogSizeLimit", default = "default_log_size_limit")]
    pub log_size_limit: u64,

    /// Go: `LogArchiveName`. **Documented no-op** — see
    /// [`LOG_ARCHIVE_NAME`]'s doc comment.
    #[serde(rename = "LogArchiveName", default = "default_log_archive_name")]
    pub log_archive_name: String,

    /// Go: `LogArchiveMaxAge`. **Documented no-op** — see
    /// [`LOG_ARCHIVE_MAX_AGE`]'s doc comment.
    #[serde(rename = "LogArchiveMaxAge", default = "default_log_archive_max_age")]
    pub log_archive_max_age: String,

    /// Go: `EnableProfiler`. **Documented no-op** — see [`ENABLE_PROFILER`]'s
    /// doc comment.
    #[serde(rename = "EnableProfiler", default = "default_enable_profiler")]
    pub enable_profiler: bool,

    /// Go: `EnableTopAccountsReporting`. **Documented not-applicable**
    /// (upstream's own "Deprecated, do not use") — see
    /// [`ENABLE_TOP_ACCOUNTS_REPORTING`]'s doc comment.
    #[serde(
        rename = "EnableTopAccountsReporting",
        default = "default_enable_top_accounts_reporting"
    )]
    pub enable_top_accounts_reporting: bool,

    /// Go: `PeerConnectionsUpdateInterval`. **Documented no-op** (issue
    /// #1189) — see [`PEER_CONNECTIONS_UPDATE_INTERVAL`]'s doc comment.
    #[serde(
        rename = "PeerConnectionsUpdateInterval",
        default = "default_peer_connections_update_interval"
    )]
    pub peer_connections_update_interval: i64,

    /// Go: `HeartbeatUpdateInterval`. **Documented no-op** (issue #1189) —
    /// see [`HEARTBEAT_UPDATE_INTERVAL`]'s doc comment. Not to be confused
    /// with the consensus-level heartbeat-challenge machinery
    /// (`heartbeat_service.rs`), which this field does not gate.
    #[serde(
        rename = "HeartbeatUpdateInterval",
        default = "default_heartbeat_update_interval"
    )]
    pub heartbeat_update_interval: i64,

    /// Go: `ParticipationKeysRefreshInterval`. **Documented no-op** (issue
    /// #1189) — see [`PARTICIPATION_KEYS_REFRESH_INTERVAL`]'s doc comment;
    /// unlike every other no-op field in this file, upstream itself never
    /// consumes this one either.
    #[serde(
        rename = "ParticipationKeysRefreshInterval",
        default = "default_participation_keys_refresh_interval"
    )]
    pub participation_keys_refresh_interval: i64,

    /// Go: `EnablePingHandler`. **Documented no-op** (issue #1189) — see
    /// [`ENABLE_PING_HANDLER`]'s doc comment; upstream itself never consumes
    /// this field either (gorilla/websocket's automatic pong applies
    /// unconditionally), so there is no real behavior to match by wiring it.
    #[serde(rename = "EnablePingHandler", default = "default_enable_ping_handler")]
    pub enable_ping_handler: bool,

    // --- Remaining networking fields (issue #768) ------------------------
    /// Go: `PublicAddress`. Round-trip only — see the module note above
    /// [`PUBLIC_ADDRESS`].
    #[serde(rename = "PublicAddress", default = "default_public_address")]
    pub public_address: String,

    /// Go: `P2PHybridNetAddress`. Round-trip only — see
    /// [`P2P_HYBRID_NET_ADDRESS`]'s doc comment.
    #[serde(
        rename = "P2PHybridNetAddress",
        default = "default_p2p_hybrid_net_address"
    )]
    pub p2p_hybrid_net_address: String,

    /// Go: `AnnounceParticipationKey`: answer the priority challenge of a
    /// relay with the participation key that has the most stake.
    #[serde(
        rename = "AnnounceParticipationKey",
        default = "default_announce_participation_key"
    )]
    pub announce_participation_key: bool,

    /// Go: `PriorityPeers`. Round-trip only, but demonstrates the
    /// non-`Copy` `VersionedDefault<BTreeMap<String, bool>>` shape — see
    /// [`PRIORITY_PEERS`]'s doc comment.
    #[serde(rename = "PriorityPeers", default = "default_priority_peers")]
    pub priority_peers: BTreeMap<String, bool>,

    /// Go: `ReservedFDs`. Round-trip only — see [`RESERVED_FDS`]'s doc
    /// comment.
    #[serde(rename = "ReservedFDs", default = "default_reserved_fds")]
    pub reserved_fds: u64,

    /// Go: `IncomingMessageFilterBucketCount`. Wired into `algo-network`'s
    /// incoming `MessageFilter` bucket construction — see
    /// [`INCOMING_MESSAGE_FILTER_BUCKET_COUNT`]'s doc comment.
    #[serde(
        rename = "IncomingMessageFilterBucketCount",
        default = "default_incoming_message_filter_bucket_count"
    )]
    pub incoming_message_filter_bucket_count: i64,

    /// Go: `IncomingMessageFilterBucketSize`. Wired into `algo-network`'s
    /// incoming `MessageFilter` bucket construction — see
    /// [`INCOMING_MESSAGE_FILTER_BUCKET_SIZE`]'s doc comment.
    #[serde(
        rename = "IncomingMessageFilterBucketSize",
        default = "default_incoming_message_filter_bucket_size"
    )]
    pub incoming_message_filter_bucket_size: i64,

    /// Go: `OutgoingMessageFilterBucketCount`. Wired into `algo-network`'s
    /// outgoing `MessageFilter` bucket construction.
    #[serde(
        rename = "OutgoingMessageFilterBucketCount",
        default = "default_outgoing_message_filter_bucket_count"
    )]
    pub outgoing_message_filter_bucket_count: i64,

    /// Go: `OutgoingMessageFilterBucketSize`. Wired into `algo-network`'s
    /// outgoing `MessageFilter` bucket construction.
    #[serde(
        rename = "OutgoingMessageFilterBucketSize",
        default = "default_outgoing_message_filter_bucket_size"
    )]
    pub outgoing_message_filter_bucket_size: i64,

    /// Go: `EnableOutgoingNetworkMessageFiltering`. Wired: gates whether an
    /// outgoing `MessageFilter` is constructed at all.
    #[serde(
        rename = "EnableOutgoingNetworkMessageFiltering",
        default = "default_enable_outgoing_network_message_filtering"
    )]
    pub enable_outgoing_network_message_filtering: bool,

    /// Go: `EnableIncomingMessageFilter`. Wired: gates whether an incoming
    /// `MessageFilter` is constructed at all.
    #[serde(
        rename = "EnableIncomingMessageFilter",
        default = "default_enable_incoming_message_filter"
    )]
    pub enable_incoming_message_filter: bool,

    /// Go: `DNSSecurityFlags`. Round-trip only — see
    /// [`DNS_SECURITY_FLAGS`]'s doc comment.
    #[serde(rename = "DNSSecurityFlags", default = "default_dns_security_flags")]
    pub dns_security_flags: u32,

    /// Go: `NetworkProtocolVersion`. Wired into `algo_network`'s handshake
    /// layer (issue #1320) — see [`NETWORK_PROTOCOL_VERSION`]'s doc comment.
    #[serde(
        rename = "NetworkProtocolVersion",
        default = "default_network_protocol_version"
    )]
    pub network_protocol_version: String,

    /// Go: `UseXForwardedForAddressField`. See
    /// [`USE_X_FORWARDED_FOR_ADDRESS_FIELD`]'s doc comment for how this is
    /// wired into `algo_network`.
    #[serde(
        rename = "UseXForwardedForAddressField",
        default = "default_use_x_forwarded_for_address_field"
    )]
    pub use_x_forwarded_for_address_field: String,

    /// Go: `DisableOutgoingConnectionThrottling`. Round-trip only — see
    /// [`DISABLE_OUTGOING_CONNECTION_THROTTLING`]'s doc comment.
    #[serde(
        rename = "DisableOutgoingConnectionThrottling",
        default = "default_disable_outgoing_connection_throttling"
    )]
    pub disable_outgoing_connection_throttling: bool,

    /// Go: `DisableLocalhostConnectionRateLimit`. Wired into
    /// `algo_network::ConnectionTracker` — see
    /// [`DISABLE_LOCALHOST_CONNECTION_RATE_LIMIT`]'s doc comment.
    #[serde(
        rename = "DisableLocalhostConnectionRateLimit",
        default = "default_disable_localhost_connection_rate_limit"
    )]
    pub disable_localhost_connection_rate_limit: bool,

    /// Go: `BlockServiceCustomFallbackEndpoints`. Round-trip only — see
    /// [`BLOCK_SERVICE_CUSTOM_FALLBACK_ENDPOINTS`]'s doc comment.
    #[serde(
        rename = "BlockServiceCustomFallbackEndpoints",
        default = "default_block_service_custom_fallback_endpoints"
    )]
    pub block_service_custom_fallback_endpoints: String,

    /// Go: `EnableRequestLogger`. Round-trip only — see
    /// [`ENABLE_REQUEST_LOGGER`]'s doc comment.
    #[serde(
        rename = "EnableRequestLogger",
        default = "default_enable_request_logger"
    )]
    pub enable_request_logger: bool,

    /// Go: `FallbackDNSResolverAddress`. Round-trip only — see
    /// [`FALLBACK_DNS_RESOLVER_ADDRESS`]'s doc comment.
    #[serde(
        rename = "FallbackDNSResolverAddress",
        default = "default_fallback_dns_resolver_address"
    )]
    pub fallback_dns_resolver_address: String,

    /// Go: `P2PPrivateKeyLocation`. Wired as a custom-path override for
    /// the P2P peer-ID private key file — see
    /// [`P2P_PRIVATE_KEY_LOCATION`]'s doc comment.
    #[serde(
        rename = "P2PPrivateKeyLocation",
        default = "default_p2p_private_key_location"
    )]
    pub p2p_private_key_location: String,

    /// Go: `EnableDHTProviders`. Wired into `algo_p2p::dht` — see
    /// [`ENABLE_DHT_PROVIDERS`]'s doc comment.
    #[serde(
        rename = "EnableDHTProviders",
        default = "default_enable_dht_providers"
    )]
    pub enable_dht_providers: bool,

    /// Go: `DHTMode`. Wired into `algo_p2p::dht` — see [`DHT_MODE`]'s doc
    /// comment.
    #[serde(rename = "DHTMode", default = "default_dht_mode")]
    pub dht_mode: String,

    /// Go: `EnableVoteCompression`. Wired into `algo_network`'s
    /// stateless/stateful vpack vote-compression feature negotiation — see
    /// [`ENABLE_VOTE_COMPRESSION`]'s doc comment.
    #[serde(
        rename = "EnableVoteCompression",
        default = "default_enable_vote_compression"
    )]
    pub enable_vote_compression: bool,

    /// Go: `EnableRuntimeMetrics`. Wired into
    /// `AlgodNodeInterface::metrics_exposition` (issue #776) — see
    /// [`ENABLE_RUNTIME_METRICS`]'s doc comment.
    #[serde(
        rename = "EnableRuntimeMetrics",
        default = "default_enable_runtime_metrics"
    )]
    pub enable_runtime_metrics: bool,

    /// Go: `EnableNetDevMetrics`. Wired into
    /// `AlgodNodeInterface::metrics_exposition` (issue #776) — see
    /// [`ENABLE_NET_DEV_METRICS`]'s doc comment.
    #[serde(
        rename = "EnableNetDevMetrics",
        default = "default_enable_netdev_metrics"
    )]
    pub enable_netdev_metrics: bool,

    /// Go: `EnableAccountUpdatesStats`. Wired into
    /// `SqliteLedger::configure_account_updates_stats` (issue #1187) — see
    /// [`ENABLE_ACCOUNT_UPDATES_STATS`]'s doc comment.
    #[serde(
        rename = "EnableAccountUpdatesStats",
        default = "default_enable_account_updates_stats"
    )]
    pub enable_account_updates_stats: bool,

    /// Go: `AccountUpdatesStatsInterval`. Nanoseconds. Wired alongside
    /// `enable_account_updates_stats` into
    /// `SqliteLedger::configure_account_updates_stats` (issue #1187) — see
    /// [`ACCOUNT_UPDATES_STATS_INTERVAL`]'s doc comment.
    #[serde(
        rename = "AccountUpdatesStatsInterval",
        default = "default_account_updates_stats_interval"
    )]
    pub account_updates_stats_interval: i64,
}

impl Default for Local {
    /// go's `defaultLocal`: fully materialized at the latest known version.
    fn default() -> Self {
        Self::default_at_version(LATEST_VERSION)
    }
}

impl Local {
    /// What every field's default would be at `version`, replaying each
    /// field's version tags in order — go's `GetVersionedDefaultLocalConfig`
    /// (`config/migrate.go:181`).
    pub fn default_at_version(version: u32) -> Self {
        Self {
            version,
            max_connections_per_ip: MAX_CONNECTIONS_PER_IP.at(version),
            incoming_connections_limit: INCOMING_CONNECTIONS_LIMIT.at(version),
            enable_p2p: ENABLE_P2P.at(version),
            enable_p2p_hybrid_mode: ENABLE_P2P_HYBRID_MODE.at(version),
            p2p_hybrid_incoming_connections_limit: P2P_HYBRID_INCOMING_CONNECTIONS_LIMIT
                .at(version),
            p2p_persist_peer_id: P2P_PERSIST_PEER_ID.at(version),
            gossip_fanout: GOSSIP_FANOUT.at(version),
            broadcast_connections_limit: BROADCAST_CONNECTIONS_LIMIT.at(version),
            connections_rate_limiting_count: CONNECTIONS_RATE_LIMITING_COUNT.at(version),
            connections_rate_limiting_window_seconds: CONNECTIONS_RATE_LIMITING_WINDOW_SECONDS
                .at(version),
            tls_cert_file: TLS_CERT_FILE.at(version),
            tls_key_file: TLS_KEY_FILE.at(version),
            disable_api_auth: DISABLE_API_AUTH.at(version),
            enable_gossip_service: ENABLE_GOSSIP_SERVICE.at(version),
            disable_networking: DISABLE_NETWORKING.at(version),
            enable_ledger_service: ENABLE_LEDGER_SERVICE.at(version),
            enable_block_service: ENABLE_BLOCK_SERVICE.at(version),
            enable_gossip_block_service: ENABLE_GOSSIP_BLOCK_SERVICE.at(version),
            block_service_mem_cap: BLOCK_SERVICE_MEM_CAP.at(version),
            force_relay_messages: FORCE_RELAY_MESSAGES.at(version),
            dns_bootstrap_id: DNS_BOOTSTRAP_ID.at(version),
            catchpoint_dir: CATCHPOINT_DIR.at(version),
            stateproof_dir: STATEPROOF_DIR.at(version),
            hot_data_dir: HOT_DATA_DIR.at(version),
            cold_data_dir: COLD_DATA_DIR.at(version),
            tracker_db_dir: TRACKER_DB_DIR.at(version),
            block_db_dir: BLOCK_DB_DIR.at(version),
            crash_db_dir: CRASH_DB_DIR.at(version),
            log_file_dir: LOG_FILE_DIR.at(version),
            log_archive_dir: LOG_ARCHIVE_DIR.at(version),
            catchpoint_interval: CATCHPOINT_INTERVAL.at(version),
            catchpoint_file_history_length: CATCHPOINT_FILE_HISTORY_LENGTH.at(version),
            catchpoint_tracking: CATCHPOINT_TRACKING.at(version),
            archival: ARCHIVAL.at(version),
            optimize_accounts_database_on_startup: OPTIMIZE_ACCOUNTS_DATABASE_ON_STARTUP
                .at(version),
            ledger_synchronous_mode: LEDGER_SYNCHRONOUS_MODE.at(version),
            accounts_rebuild_synchronous_mode: ACCOUNTS_REBUILD_SYNCHRONOUS_MODE.at(version),
            max_catchpoint_download_duration: MAX_CATCHPOINT_DOWNLOAD_DURATION.at(version),
            min_catchpoint_file_download_bytes_per_second:
                MIN_CATCHPOINT_FILE_DOWNLOAD_BYTES_PER_SECOND.at(version),
            disable_ledger_lru_cache: DISABLE_LEDGER_LRU_CACHE.at(version),
            endpoint_address: ENDPOINT_ADDRESS.at(version),
            rest_read_timeout_seconds: REST_READ_TIMEOUT_SECONDS.at(version),
            rest_write_timeout_seconds: REST_WRITE_TIMEOUT_SECONDS.at(version),
            enable_private_network_access_header: ENABLE_PRIVATE_NETWORK_ACCESS_HEADER.at(version),
            rest_connections_soft_limit: REST_CONNECTIONS_SOFT_LIMIT.at(version),
            rest_connections_hard_limit: REST_CONNECTIONS_HARD_LIMIT.at(version),
            max_api_resources_per_account: MAX_API_RESOURCES_PER_ACCOUNT.at(version),
            enable_usage_log: ENABLE_USAGE_LOG.at(version),
            max_api_box_per_application: MAX_API_BOX_PER_APPLICATION.at(version),
            tx_incoming_filtering_flags: TX_INCOMING_FILTERING_FLAGS.at(version),
            enable_experimental_api: ENABLE_EXPERIMENTAL_API.at(version),
            enable_follow_mode: ENABLE_FOLLOW_MODE.at(version),
            enable_txn_eval_tracer: ENABLE_TXN_EVAL_TRACER.at(version),
            tx_incoming_filter_max_size: TX_INCOMING_FILTER_MAX_SIZE.at(version),
            enable_developer_api: ENABLE_DEVELOPER_API.at(version),
            enable_state_proof_worker: false,
            catchup_parallel_blocks: CATCHUP_PARALLEL_BLOCKS.at(version),
            catchup_failure_peer_refresh_rate: CATCHUP_FAILURE_PEER_REFRESH_RATE.at(version),
            catchup_http_block_fetch_timeout_sec: CATCHUP_HTTP_BLOCK_FETCH_TIMEOUT_SEC.at(version),
            catchup_gossip_block_fetch_timeout_sec: CATCHUP_GOSSIP_BLOCK_FETCH_TIMEOUT_SEC
                .at(version),
            catchup_ledger_download_retry_attempts: CATCHUP_LEDGER_DOWNLOAD_RETRY_ATTEMPTS
                .at(version),
            catchup_block_download_retry_attempts: CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS
                .at(version),
            tx_sync_timeout_seconds: TX_SYNC_TIMEOUT_SECONDS.at(version),
            tx_sync_interval_seconds: TX_SYNC_INTERVAL_SECONDS.at(version),
            tx_sync_serve_response_size: TX_SYNC_SERVE_RESPONSE_SIZE.at(version),
            force_fetch_transactions: FORCE_FETCH_TRANSACTIONS.at(version),
            enable_verbosed_transaction_sync_logging: ENABLE_VERBOSED_TRANSACTION_SYNC_LOGGING
                .at(version),
            transaction_sync_data_exchange_rate: TRANSACTION_SYNC_DATA_EXCHANGE_RATE.at(version),
            transaction_sync_significant_message_threshold:
                TRANSACTION_SYNC_SIGNIFICANT_MESSAGE_THRESHOLD.at(version),
            tx_backlog_service_rate_window_seconds: TX_BACKLOG_SERVICE_RATE_WINDOW_SECONDS
                .at(version),
            tx_backlog_app_tx_rate_limiter_max_size: TX_BACKLOG_APP_TX_RATE_LIMITER_MAX_SIZE
                .at(version),
            tx_backlog_app_tx_per_second_rate: TX_BACKLOG_APP_TX_PER_SECOND_RATE.at(version),
            tx_backlog_app_rate_limiting_congestion_pct:
                TX_BACKLOG_APP_RATE_LIMITING_CONGESTION_PCT.at(version),
            tx_backlog_rate_limiting_congestion_pct: TX_BACKLOG_RATE_LIMITING_CONGESTION_PCT
                .at(version),
            tx_backlog_app_rate_limiting_count_erl_drops:
                TX_BACKLOG_APP_RATE_LIMITING_COUNT_ERL_DROPS.at(version),
            enable_tx_backlog_app_rate_limiting: ENABLE_TX_BACKLOG_APP_RATE_LIMITING.at(version),
            tx_backlog_size: TX_BACKLOG_SIZE.at(version),
            tx_backlog_reserved_capacity_per_peer: TX_BACKLOG_RESERVED_CAPACITY_PER_PEER
                .at(version),
            enable_tx_backlog_rate_limiting: ENABLE_TX_BACKLOG_RATE_LIMITING.at(version),
            tx_pool_size: TX_POOL_SIZE.at(version),
            tx_pool_exponential_increase_factor: TX_POOL_EXPONENTIAL_INCREASE_FACTOR.at(version),
            proposal_assembly_time: PROPOSAL_ASSEMBLY_TIME.at(version),
            verified_transcations_cache_size: VERIFIED_TRANSCATIONS_CACHE_SIZE.at(version),
            catchup_block_validate_mode: CATCHUP_BLOCK_VALIDATE_MODE.at(version),
            deadlock_detection: DEADLOCK_DETECTION.at(version),
            deadlock_detection_threshold: DEADLOCK_DETECTION_THRESHOLD.at(version),
            enable_block_service_fallback_to_archiver: ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER
                .at(version),
            enable_catchup_from_archive_servers: ENABLE_CATCHUP_FROM_ARCHIVE_SERVERS.at(version),
            enable_metric_reporting: ENABLE_METRIC_REPORTING.at(version),
            is_indexer_active: IS_INDEXER_ACTIVE.at(version),
            network_message_trace_server: NETWORK_MESSAGE_TRACE_SERVER.at(version),
            node_exporter_path: NODE_EXPORTER_PATH.at(version),
            node_exporter_listen_address: NODE_EXPORTER_LISTEN_ADDRESS.at(version),
            peer_ping_period_seconds: PEER_PING_PERIOD_SECONDS.at(version),
            reconnect_time: RECONNECT_TIME.at(version),
            run_hosted: RUN_HOSTED.at(version),
            storage_engine: STORAGE_ENGINE.at(version),
            falcon_backend: FALCON_BACKEND.at(version),
            suggested_fee_block_history: SUGGESTED_FEE_BLOCK_HISTORY.at(version),
            suggested_fee_sliding_window_size: SUGGESTED_FEE_SLIDING_WINDOW_SIZE.at(version),
            enable_assemble_stats: ENABLE_ASSEMBLE_STATS.at(version),
            enable_process_block_stats: ENABLE_PROCESS_BLOCK_STATS.at(version),
            max_block_history_lookback: MAX_BLOCK_HISTORY_LOOKBACK.at(version),
            agreement_incoming_votes_queue_length: AGREEMENT_INCOMING_VOTES_QUEUE_LENGTH
                .at(version),
            agreement_incoming_proposals_queue_length: AGREEMENT_INCOMING_PROPOSALS_QUEUE_LENGTH
                .at(version),
            agreement_incoming_bundles_queue_length: AGREEMENT_INCOMING_BUNDLES_QUEUE_LENGTH
                .at(version),
            max_acct_lookback: MAX_ACCT_LOOKBACK.at(version),
            enable_agreement_reporting: ENABLE_AGREEMENT_REPORTING.at(version),
            enable_agreement_time_metrics: ENABLE_AGREEMENT_TIME_METRICS.at(version),
            telemetry_to_log: TELEMETRY_TO_LOG.at(version),
            base_logger_debug_level: BASE_LOGGER_DEBUG_LEVEL.at(version),
            cadaver_size_target: CADAVER_SIZE_TARGET.at(version),
            cadaver_directory: CADAVER_DIRECTORY.at(version),
            log_size_limit: LOG_SIZE_LIMIT.at(version),
            log_archive_name: LOG_ARCHIVE_NAME.at(version),
            log_archive_max_age: LOG_ARCHIVE_MAX_AGE.at(version),
            enable_profiler: ENABLE_PROFILER.at(version),
            enable_top_accounts_reporting: ENABLE_TOP_ACCOUNTS_REPORTING.at(version),
            peer_connections_update_interval: PEER_CONNECTIONS_UPDATE_INTERVAL.at(version),
            heartbeat_update_interval: HEARTBEAT_UPDATE_INTERVAL.at(version),
            participation_keys_refresh_interval: PARTICIPATION_KEYS_REFRESH_INTERVAL.at(version),
            enable_ping_handler: ENABLE_PING_HANDLER.at(version),
            public_address: PUBLIC_ADDRESS.at(version),
            p2p_hybrid_net_address: P2P_HYBRID_NET_ADDRESS.at(version),
            announce_participation_key: ANNOUNCE_PARTICIPATION_KEY.at(version),
            priority_peers: PRIORITY_PEERS.at(version),
            reserved_fds: RESERVED_FDS.at(version),
            incoming_message_filter_bucket_count: INCOMING_MESSAGE_FILTER_BUCKET_COUNT.at(version),
            incoming_message_filter_bucket_size: INCOMING_MESSAGE_FILTER_BUCKET_SIZE.at(version),
            outgoing_message_filter_bucket_count: OUTGOING_MESSAGE_FILTER_BUCKET_COUNT.at(version),
            outgoing_message_filter_bucket_size: OUTGOING_MESSAGE_FILTER_BUCKET_SIZE.at(version),
            enable_outgoing_network_message_filtering: ENABLE_OUTGOING_NETWORK_MESSAGE_FILTERING
                .at(version),
            enable_incoming_message_filter: ENABLE_INCOMING_MESSAGE_FILTER.at(version),
            dns_security_flags: DNS_SECURITY_FLAGS.at(version),
            network_protocol_version: NETWORK_PROTOCOL_VERSION.at(version),
            use_x_forwarded_for_address_field: USE_X_FORWARDED_FOR_ADDRESS_FIELD.at(version),
            disable_outgoing_connection_throttling: DISABLE_OUTGOING_CONNECTION_THROTTLING
                .at(version),
            disable_localhost_connection_rate_limit: DISABLE_LOCALHOST_CONNECTION_RATE_LIMIT
                .at(version),
            block_service_custom_fallback_endpoints: BLOCK_SERVICE_CUSTOM_FALLBACK_ENDPOINTS
                .at(version),
            enable_request_logger: ENABLE_REQUEST_LOGGER.at(version),
            fallback_dns_resolver_address: FALLBACK_DNS_RESOLVER_ADDRESS.at(version),
            p2p_private_key_location: P2P_PRIVATE_KEY_LOCATION.at(version),
            enable_dht_providers: ENABLE_DHT_PROVIDERS.at(version),
            dht_mode: DHT_MODE.at(version),
            enable_vote_compression: ENABLE_VOTE_COMPRESSION.at(version),
            enable_runtime_metrics: ENABLE_RUNTIME_METRICS.at(version),
            enable_netdev_metrics: ENABLE_NET_DEV_METRICS.at(version),
            enable_account_updates_stats: ENABLE_ACCOUNT_UPDATES_STATS.at(version),
            account_updates_stats_interval: ACCOUNT_UPDATES_STATS_INTERVAL.at(version),
        }
    }

    /// Walk this config forward from its current `version` to
    /// [`LATEST_VERSION`], one version at a time — go's `migrate()`
    /// (`config/migrate.go:39`). At each step, a field advances to the new
    /// version's tagged default only if it is still exactly equal to what
    /// the default would have been at the *current* (pre-step) version —
    /// i.e. the operator never explicitly overrode it away from its old
    /// default. An explicit override is preserved unchanged forever, even
    /// across many version steps.
    ///
    /// Returns [`ConfigError::VersionTooNew`] if `self.version` is already
    /// beyond `LATEST_VERSION` (an untrusted or hand-edited `config.json`
    /// claiming a future version this binary doesn't understand) — mirrors
    /// go's own guard rather than silently truncating or panicking.
    pub fn migrate(&mut self) -> Result<(), ConfigError> {
        if self.version > LATEST_VERSION {
            return Err(ConfigError::VersionTooNew {
                found: self.version,
                latest: LATEST_VERSION,
            });
        }
        while self.version < LATEST_VERSION {
            let cur = self.version;
            let next = cur + 1;
            migrate_field(
                &mut self.max_connections_per_ip,
                &MAX_CONNECTIONS_PER_IP,
                cur,
                next,
            );
            migrate_field(
                &mut self.incoming_connections_limit,
                &INCOMING_CONNECTIONS_LIMIT,
                cur,
                next,
            );
            migrate_field(&mut self.enable_p2p, &ENABLE_P2P, cur, next);
            migrate_field(
                &mut self.enable_p2p_hybrid_mode,
                &ENABLE_P2P_HYBRID_MODE,
                cur,
                next,
            );
            migrate_field(
                &mut self.p2p_hybrid_incoming_connections_limit,
                &P2P_HYBRID_INCOMING_CONNECTIONS_LIMIT,
                cur,
                next,
            );
            migrate_field(
                &mut self.p2p_persist_peer_id,
                &P2P_PERSIST_PEER_ID,
                cur,
                next,
            );
            migrate_field(&mut self.gossip_fanout, &GOSSIP_FANOUT, cur, next);
            migrate_field(
                &mut self.broadcast_connections_limit,
                &BROADCAST_CONNECTIONS_LIMIT,
                cur,
                next,
            );
            migrate_field(
                &mut self.connections_rate_limiting_count,
                &CONNECTIONS_RATE_LIMITING_COUNT,
                cur,
                next,
            );
            migrate_field(
                &mut self.connections_rate_limiting_window_seconds,
                &CONNECTIONS_RATE_LIMITING_WINDOW_SECONDS,
                cur,
                next,
            );
            migrate_field(&mut self.tls_cert_file, &TLS_CERT_FILE, cur, next);
            migrate_field(&mut self.tls_key_file, &TLS_KEY_FILE, cur, next);
            migrate_field(&mut self.disable_api_auth, &DISABLE_API_AUTH, cur, next);
            migrate_field(
                &mut self.enable_gossip_service,
                &ENABLE_GOSSIP_SERVICE,
                cur,
                next,
            );
            migrate_field(&mut self.disable_networking, &DISABLE_NETWORKING, cur, next);
            migrate_field(
                &mut self.enable_ledger_service,
                &ENABLE_LEDGER_SERVICE,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_block_service,
                &ENABLE_BLOCK_SERVICE,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_gossip_block_service,
                &ENABLE_GOSSIP_BLOCK_SERVICE,
                cur,
                next,
            );
            migrate_field(
                &mut self.block_service_mem_cap,
                &BLOCK_SERVICE_MEM_CAP,
                cur,
                next,
            );
            migrate_field(
                &mut self.force_relay_messages,
                &FORCE_RELAY_MESSAGES,
                cur,
                next,
            );
            migrate_field(&mut self.dns_bootstrap_id, &DNS_BOOTSTRAP_ID, cur, next);
            migrate_field(&mut self.catchpoint_dir, &CATCHPOINT_DIR, cur, next);
            migrate_field(&mut self.stateproof_dir, &STATEPROOF_DIR, cur, next);
            migrate_field(&mut self.hot_data_dir, &HOT_DATA_DIR, cur, next);
            migrate_field(&mut self.cold_data_dir, &COLD_DATA_DIR, cur, next);
            migrate_field(&mut self.tracker_db_dir, &TRACKER_DB_DIR, cur, next);
            migrate_field(&mut self.block_db_dir, &BLOCK_DB_DIR, cur, next);
            migrate_field(&mut self.crash_db_dir, &CRASH_DB_DIR, cur, next);
            migrate_field(&mut self.log_file_dir, &LOG_FILE_DIR, cur, next);
            migrate_field(&mut self.log_archive_dir, &LOG_ARCHIVE_DIR, cur, next);
            migrate_field(
                &mut self.catchpoint_interval,
                &CATCHPOINT_INTERVAL,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchpoint_file_history_length,
                &CATCHPOINT_FILE_HISTORY_LENGTH,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchpoint_tracking,
                &CATCHPOINT_TRACKING,
                cur,
                next,
            );
            migrate_field(&mut self.archival, &ARCHIVAL, cur, next);
            migrate_field(
                &mut self.optimize_accounts_database_on_startup,
                &OPTIMIZE_ACCOUNTS_DATABASE_ON_STARTUP,
                cur,
                next,
            );
            migrate_field(
                &mut self.ledger_synchronous_mode,
                &LEDGER_SYNCHRONOUS_MODE,
                cur,
                next,
            );
            migrate_field(
                &mut self.accounts_rebuild_synchronous_mode,
                &ACCOUNTS_REBUILD_SYNCHRONOUS_MODE,
                cur,
                next,
            );
            migrate_field(
                &mut self.max_catchpoint_download_duration,
                &MAX_CATCHPOINT_DOWNLOAD_DURATION,
                cur,
                next,
            );
            migrate_field(
                &mut self.min_catchpoint_file_download_bytes_per_second,
                &MIN_CATCHPOINT_FILE_DOWNLOAD_BYTES_PER_SECOND,
                cur,
                next,
            );
            migrate_field(
                &mut self.disable_ledger_lru_cache,
                &DISABLE_LEDGER_LRU_CACHE,
                cur,
                next,
            );
            migrate_field(&mut self.endpoint_address, &ENDPOINT_ADDRESS, cur, next);
            migrate_field(
                &mut self.rest_read_timeout_seconds,
                &REST_READ_TIMEOUT_SECONDS,
                cur,
                next,
            );
            migrate_field(
                &mut self.rest_write_timeout_seconds,
                &REST_WRITE_TIMEOUT_SECONDS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_private_network_access_header,
                &ENABLE_PRIVATE_NETWORK_ACCESS_HEADER,
                cur,
                next,
            );
            migrate_field(
                &mut self.rest_connections_soft_limit,
                &REST_CONNECTIONS_SOFT_LIMIT,
                cur,
                next,
            );
            migrate_field(
                &mut self.rest_connections_hard_limit,
                &REST_CONNECTIONS_HARD_LIMIT,
                cur,
                next,
            );
            migrate_field(
                &mut self.max_api_resources_per_account,
                &MAX_API_RESOURCES_PER_ACCOUNT,
                cur,
                next,
            );
            migrate_field(&mut self.enable_usage_log, &ENABLE_USAGE_LOG, cur, next);
            migrate_field(
                &mut self.max_api_box_per_application,
                &MAX_API_BOX_PER_APPLICATION,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_incoming_filtering_flags,
                &TX_INCOMING_FILTERING_FLAGS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_experimental_api,
                &ENABLE_EXPERIMENTAL_API,
                cur,
                next,
            );
            migrate_field(&mut self.enable_follow_mode, &ENABLE_FOLLOW_MODE, cur, next);
            migrate_field(
                &mut self.enable_txn_eval_tracer,
                &ENABLE_TXN_EVAL_TRACER,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_incoming_filter_max_size,
                &TX_INCOMING_FILTER_MAX_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_developer_api,
                &ENABLE_DEVELOPER_API,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_parallel_blocks,
                &CATCHUP_PARALLEL_BLOCKS,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_failure_peer_refresh_rate,
                &CATCHUP_FAILURE_PEER_REFRESH_RATE,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_http_block_fetch_timeout_sec,
                &CATCHUP_HTTP_BLOCK_FETCH_TIMEOUT_SEC,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_gossip_block_fetch_timeout_sec,
                &CATCHUP_GOSSIP_BLOCK_FETCH_TIMEOUT_SEC,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_ledger_download_retry_attempts,
                &CATCHUP_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_block_download_retry_attempts,
                &CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_sync_timeout_seconds,
                &TX_SYNC_TIMEOUT_SECONDS,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_sync_interval_seconds,
                &TX_SYNC_INTERVAL_SECONDS,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_sync_serve_response_size,
                &TX_SYNC_SERVE_RESPONSE_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.force_fetch_transactions,
                &FORCE_FETCH_TRANSACTIONS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_verbosed_transaction_sync_logging,
                &ENABLE_VERBOSED_TRANSACTION_SYNC_LOGGING,
                cur,
                next,
            );
            migrate_field(
                &mut self.transaction_sync_data_exchange_rate,
                &TRANSACTION_SYNC_DATA_EXCHANGE_RATE,
                cur,
                next,
            );
            migrate_field(
                &mut self.transaction_sync_significant_message_threshold,
                &TRANSACTION_SYNC_SIGNIFICANT_MESSAGE_THRESHOLD,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_backlog_service_rate_window_seconds,
                &TX_BACKLOG_SERVICE_RATE_WINDOW_SECONDS,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_backlog_app_tx_rate_limiter_max_size,
                &TX_BACKLOG_APP_TX_RATE_LIMITER_MAX_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_backlog_app_tx_per_second_rate,
                &TX_BACKLOG_APP_TX_PER_SECOND_RATE,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_backlog_app_rate_limiting_congestion_pct,
                &TX_BACKLOG_APP_RATE_LIMITING_CONGESTION_PCT,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_backlog_rate_limiting_congestion_pct,
                &TX_BACKLOG_RATE_LIMITING_CONGESTION_PCT,
                cur,
                next,
            );
            migrate_field(
                &mut self.tx_backlog_app_rate_limiting_count_erl_drops,
                &TX_BACKLOG_APP_RATE_LIMITING_COUNT_ERL_DROPS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_tx_backlog_app_rate_limiting,
                &ENABLE_TX_BACKLOG_APP_RATE_LIMITING,
                cur,
                next,
            );
            migrate_field(&mut self.tx_backlog_size, &TX_BACKLOG_SIZE, cur, next);
            migrate_field(
                &mut self.tx_backlog_reserved_capacity_per_peer,
                &TX_BACKLOG_RESERVED_CAPACITY_PER_PEER,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_tx_backlog_rate_limiting,
                &ENABLE_TX_BACKLOG_RATE_LIMITING,
                cur,
                next,
            );
            migrate_field(&mut self.tx_pool_size, &TX_POOL_SIZE, cur, next);
            migrate_field(
                &mut self.tx_pool_exponential_increase_factor,
                &TX_POOL_EXPONENTIAL_INCREASE_FACTOR,
                cur,
                next,
            );
            migrate_field(
                &mut self.proposal_assembly_time,
                &PROPOSAL_ASSEMBLY_TIME,
                cur,
                next,
            );
            migrate_field(
                &mut self.verified_transcations_cache_size,
                &VERIFIED_TRANSCATIONS_CACHE_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.catchup_block_validate_mode,
                &CATCHUP_BLOCK_VALIDATE_MODE,
                cur,
                next,
            );
            migrate_field(&mut self.deadlock_detection, &DEADLOCK_DETECTION, cur, next);
            migrate_field(
                &mut self.deadlock_detection_threshold,
                &DEADLOCK_DETECTION_THRESHOLD,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_block_service_fallback_to_archiver,
                &ENABLE_BLOCK_SERVICE_FALLBACK_TO_ARCHIVER,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_catchup_from_archive_servers,
                &ENABLE_CATCHUP_FROM_ARCHIVE_SERVERS,
                cur,
                next,
            );
            migrate_field(&mut self.is_indexer_active, &IS_INDEXER_ACTIVE, cur, next);
            migrate_field(
                &mut self.network_message_trace_server,
                &NETWORK_MESSAGE_TRACE_SERVER,
                cur,
                next,
            );
            migrate_field(&mut self.node_exporter_path, &NODE_EXPORTER_PATH, cur, next);
            migrate_field(
                &mut self.node_exporter_listen_address,
                &NODE_EXPORTER_LISTEN_ADDRESS,
                cur,
                next,
            );
            migrate_field(
                &mut self.peer_ping_period_seconds,
                &PEER_PING_PERIOD_SECONDS,
                cur,
                next,
            );
            migrate_field(&mut self.reconnect_time, &RECONNECT_TIME, cur, next);
            migrate_field(&mut self.run_hosted, &RUN_HOSTED, cur, next);
            migrate_field(&mut self.storage_engine, &STORAGE_ENGINE, cur, next);
            migrate_field(&mut self.falcon_backend, &FALCON_BACKEND, cur, next);
            migrate_field(
                &mut self.suggested_fee_block_history,
                &SUGGESTED_FEE_BLOCK_HISTORY,
                cur,
                next,
            );
            migrate_field(
                &mut self.suggested_fee_sliding_window_size,
                &SUGGESTED_FEE_SLIDING_WINDOW_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_assemble_stats,
                &ENABLE_ASSEMBLE_STATS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_process_block_stats,
                &ENABLE_PROCESS_BLOCK_STATS,
                cur,
                next,
            );
            migrate_field(
                &mut self.max_block_history_lookback,
                &MAX_BLOCK_HISTORY_LOOKBACK,
                cur,
                next,
            );
            migrate_field(
                &mut self.agreement_incoming_votes_queue_length,
                &AGREEMENT_INCOMING_VOTES_QUEUE_LENGTH,
                cur,
                next,
            );
            migrate_field(
                &mut self.agreement_incoming_proposals_queue_length,
                &AGREEMENT_INCOMING_PROPOSALS_QUEUE_LENGTH,
                cur,
                next,
            );
            migrate_field(
                &mut self.agreement_incoming_bundles_queue_length,
                &AGREEMENT_INCOMING_BUNDLES_QUEUE_LENGTH,
                cur,
                next,
            );
            migrate_field(&mut self.max_acct_lookback, &MAX_ACCT_LOOKBACK, cur, next);
            migrate_field(
                &mut self.enable_agreement_reporting,
                &ENABLE_AGREEMENT_REPORTING,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_agreement_time_metrics,
                &ENABLE_AGREEMENT_TIME_METRICS,
                cur,
                next,
            );
            migrate_field(&mut self.telemetry_to_log, &TELEMETRY_TO_LOG, cur, next);
            migrate_field(
                &mut self.base_logger_debug_level,
                &BASE_LOGGER_DEBUG_LEVEL,
                cur,
                next,
            );
            migrate_field(
                &mut self.cadaver_size_target,
                &CADAVER_SIZE_TARGET,
                cur,
                next,
            );
            migrate_field(&mut self.cadaver_directory, &CADAVER_DIRECTORY, cur, next);
            migrate_field(&mut self.log_size_limit, &LOG_SIZE_LIMIT, cur, next);
            migrate_field(&mut self.log_archive_name, &LOG_ARCHIVE_NAME, cur, next);
            migrate_field(
                &mut self.log_archive_max_age,
                &LOG_ARCHIVE_MAX_AGE,
                cur,
                next,
            );
            migrate_field(&mut self.enable_profiler, &ENABLE_PROFILER, cur, next);
            migrate_field(
                &mut self.enable_top_accounts_reporting,
                &ENABLE_TOP_ACCOUNTS_REPORTING,
                cur,
                next,
            );
            migrate_field(
                &mut self.peer_connections_update_interval,
                &PEER_CONNECTIONS_UPDATE_INTERVAL,
                cur,
                next,
            );
            migrate_field(
                &mut self.heartbeat_update_interval,
                &HEARTBEAT_UPDATE_INTERVAL,
                cur,
                next,
            );
            migrate_field(
                &mut self.participation_keys_refresh_interval,
                &PARTICIPATION_KEYS_REFRESH_INTERVAL,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_ping_handler,
                &ENABLE_PING_HANDLER,
                cur,
                next,
            );
            migrate_field(&mut self.public_address, &PUBLIC_ADDRESS, cur, next);
            migrate_field(
                &mut self.p2p_hybrid_net_address,
                &P2P_HYBRID_NET_ADDRESS,
                cur,
                next,
            );
            migrate_field(
                &mut self.announce_participation_key,
                &ANNOUNCE_PARTICIPATION_KEY,
                cur,
                next,
            );
            migrate_field(&mut self.priority_peers, &PRIORITY_PEERS, cur, next);
            migrate_field(&mut self.reserved_fds, &RESERVED_FDS, cur, next);
            migrate_field(
                &mut self.incoming_message_filter_bucket_count,
                &INCOMING_MESSAGE_FILTER_BUCKET_COUNT,
                cur,
                next,
            );
            migrate_field(
                &mut self.incoming_message_filter_bucket_size,
                &INCOMING_MESSAGE_FILTER_BUCKET_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.outgoing_message_filter_bucket_count,
                &OUTGOING_MESSAGE_FILTER_BUCKET_COUNT,
                cur,
                next,
            );
            migrate_field(
                &mut self.outgoing_message_filter_bucket_size,
                &OUTGOING_MESSAGE_FILTER_BUCKET_SIZE,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_outgoing_network_message_filtering,
                &ENABLE_OUTGOING_NETWORK_MESSAGE_FILTERING,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_incoming_message_filter,
                &ENABLE_INCOMING_MESSAGE_FILTER,
                cur,
                next,
            );
            migrate_field(&mut self.dns_security_flags, &DNS_SECURITY_FLAGS, cur, next);
            migrate_field(
                &mut self.network_protocol_version,
                &NETWORK_PROTOCOL_VERSION,
                cur,
                next,
            );
            migrate_field(
                &mut self.use_x_forwarded_for_address_field,
                &USE_X_FORWARDED_FOR_ADDRESS_FIELD,
                cur,
                next,
            );
            migrate_field(
                &mut self.disable_outgoing_connection_throttling,
                &DISABLE_OUTGOING_CONNECTION_THROTTLING,
                cur,
                next,
            );
            migrate_field(
                &mut self.disable_localhost_connection_rate_limit,
                &DISABLE_LOCALHOST_CONNECTION_RATE_LIMIT,
                cur,
                next,
            );
            migrate_field(
                &mut self.block_service_custom_fallback_endpoints,
                &BLOCK_SERVICE_CUSTOM_FALLBACK_ENDPOINTS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_request_logger,
                &ENABLE_REQUEST_LOGGER,
                cur,
                next,
            );
            migrate_field(
                &mut self.fallback_dns_resolver_address,
                &FALLBACK_DNS_RESOLVER_ADDRESS,
                cur,
                next,
            );
            migrate_field(
                &mut self.p2p_private_key_location,
                &P2P_PRIVATE_KEY_LOCATION,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_dht_providers,
                &ENABLE_DHT_PROVIDERS,
                cur,
                next,
            );
            migrate_field(&mut self.dht_mode, &DHT_MODE, cur, next);
            migrate_field(
                &mut self.enable_vote_compression,
                &ENABLE_VOTE_COMPRESSION,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_runtime_metrics,
                &ENABLE_RUNTIME_METRICS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_netdev_metrics,
                &ENABLE_NET_DEV_METRICS,
                cur,
                next,
            );
            migrate_field(
                &mut self.enable_account_updates_stats,
                &ENABLE_ACCOUNT_UPDATES_STATS,
                cur,
                next,
            );
            migrate_field(
                &mut self.account_updates_stats_interval,
                &ACCOUNT_UPDATES_STATS_INTERVAL,
                cur,
                next,
            );
            self.version = next;
        }
        Ok(())
    }

    /// Parse `config.json` content as a partial overlay onto
    /// version-tagged defaults, then [`migrate`](Self::migrate) it
    /// forward. This is the JSON-decode-onto-prepopulated-defaults +
    /// migrate sequence from go's `loadConfigFromFile`
    /// (`config/config.go:122`), minus `enrichNetworkingConfig` (out of
    /// scope for this issue — see the module docs).
    pub fn load_from_str(text: &str) -> Result<Self, ConfigError> {
        let mut cfg: Self = serde_json::from_str(text).map_err(|source| ConfigError::Parse {
            path: PathBuf::from("<string>"),
            source,
        })?;
        cfg.migrate()?;
        Ok(cfg)
    }

    /// Load and migrate a `config.json` file at an exact path.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: Self = serde_json::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.migrate()?;
        Ok(cfg)
    }

    /// Load `<data_dir>/config.json`, matching go's
    /// `LoadConfigFromDisk(custom)` (`config/config.go:112`, which joins
    /// `custom` with [`CONFIG_FILENAME`]). A missing file is not an error —
    /// it returns [`Local::default`] (fully materialized at
    /// [`LATEST_VERSION`], nothing to migrate), matching "no config.json
    /// yet" being the common case for a brand new data directory. Any
    /// other I/O error (permissions, etc.) or a malformed/future-versioned
    /// file is returned as an error rather than silently falling back, so
    /// a genuinely broken config.json is never masked as "just use
    /// defaults".
    pub fn load_from_data_dir(data_dir: &Path) -> Result<Self, ConfigError> {
        let path = data_dir.join(CONFIG_FILENAME);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let mut cfg: Self =
                    serde_json::from_str(&text).map_err(|source| ConfigError::Parse {
                        path: path.clone(),
                        source,
                    })?;
                cfg.migrate()?;
                Ok(cfg)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Io { path, source }),
        }
    }

    /// Serialize every field, mirroring go's `SaveAllToDisk`
    /// (`localTemplate.go:715`).
    pub fn to_json_full(&self) -> Result<String, ConfigError> {
        serde_json::to_string_pretty(self).map_err(ConfigError::Encode)
    }

    /// Serialize only the fields that differ from [`Local::default`], plus
    /// `Version` unconditionally — go's `SaveNonDefaultValuesToFile`
    /// (`localTemplate.go:722`, called with `alwaysInclude = ["Version"]`).
    /// Achieved generically (works automatically as fields are added, with
    /// no per-field hand-maintenance) by comparing this config's
    /// `serde_json::Value` against the default's, key by key.
    pub fn to_json_minimized(&self) -> Result<String, ConfigError> {
        let full = serde_json::to_value(self).map_err(ConfigError::Encode)?;
        let default = serde_json::to_value(Self::default()).map_err(ConfigError::Encode)?;
        let (serde_json::Value::Object(full_map), serde_json::Value::Object(default_map)) =
            (full, default)
        else {
            unreachable!("Local always serializes to a JSON object")
        };
        let mut out = serde_json::Map::new();
        for (key, value) in full_map {
            if key == "Version" || default_map.get(&key) != Some(&value) {
                out.insert(key, value);
            }
        }
        serde_json::to_string_pretty(&serde_json::Value::Object(out)).map_err(ConfigError::Encode)
    }

    /// Returns `true` if SRV-record DNS bootstrap resolution must validate
    /// DNSSEC. Mirrors go's `config.Local.DNSSecuritySRVEnforced()`
    /// (`config/localTemplate.go:729-731`): `DNSSecurityFlags & dnssecSRV
    /// != 0`, where `dnssecSRV` is bit `0x01` of the flags bitmask
    /// (`config/config.go`'s `dnssecSRV = 1 << iota` block).
    ///
    /// Consulted by `participate`'s DNS-bootstrap SRV resolver construction
    /// (issue #1314) to decide whether
    /// `algo_network::HickorySrvResolver` enforces DNSSEC validation or
    /// falls back to plain (non-validating) resolution — go's own
    /// `getDNSAddrs` (`network/wsNetwork.go`) passes this exact bit through
    /// `resolveSRVRecords`'s `secure` argument into
    /// `tools/network/resolveController.go`'s `ResolveController`, which
    /// returns a non-validating `net.Resolver` when `secure` is `false`.
    pub fn dns_security_srv_enforced(&self) -> bool {
        self.dns_security_flags & 0x01 != 0
    }

    /// Whether the DNSSEC signatures of TXT responses, which carry the P2P
    /// bootstrap addresses, are checked: go's `DNSSecurityTXTEnforced`
    /// (`DNSSecurityFlags & dnssecTXT`, `0x08`).
    pub fn dns_security_txt_enforced(&self) -> bool {
        self.dns_security_flags & 0x08 != 0
    }

    /// Write [`Local::to_json_minimized`]'s output to `path`.
    pub fn save_non_default_to_path(&self, path: &Path) -> Result<(), ConfigError> {
        let json = self.to_json_minimized()?;
        fs::write(path, json).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Returns `true` if the node is configured to *write catchpoint files
    /// to disk*. Mirrors go's `config.Local.StoresCatchpoints()`
    /// (`config/localTemplate.go:1052-1069`) exactly, including its
    /// "unrecognized `CatchpointTracking` value behaves like Automatic"
    /// `default: fallthrough` case.
    ///
    /// Consulted by the live block-apply loop (issue #770,
    /// `algo_ledger::sqlite::SqliteLedger::commit_block`) to gate automatic
    /// interval-driven catchpoint generation, and available to
    /// `algod-rust catchpoint export` callers that want to match the same
    /// resolution the live loop uses.
    pub fn stores_catchpoints(&self) -> bool {
        // Go compares `CatchpointInterval <= 0`; the field here is `u64`
        // (matching go's own field type), so `<= 0` degenerates to `== 0`.
        if self.catchpoint_interval == 0 {
            return false;
        }
        match self.catchpoint_tracking {
            CATCHPOINT_TRACKING_MODE_UNTRACKED => false,
            CATCHPOINT_TRACKING_MODE_STORED => true,
            // Go's `switch` has an explicit `case Automatic, Tracked:` arm
            // plus a `default: fallthrough` into it — i.e. every value
            // other than Untracked/Stored resolves the same way. Matched
            // here with an unconditional fallback for that reason, not as
            // a shortcut.
            CATCHPOINT_TRACKING_MODE_AUTOMATIC | CATCHPOINT_TRACKING_MODE_TRACKED => self.archival,
            _ => self.archival,
        }
    }

    /// Returns `true` if the node is configured to *track* catchpoints —
    /// a superset of [`Self::stores_catchpoints`] that also covers
    /// `CatchpointTracking == Tracked` with a non-archival node (tracked,
    /// not written to disk). Mirrors go's
    /// `config.Local.TracksCatchpoints()` (`config/localTemplate.go:1072-1080`).
    ///
    /// algod-rust does not yet implement the "tracked but not stored"
    /// mode's underlying mechanism (an in-memory-only merkle-trie
    /// bookkeeping path with no file write) — this method is provided for
    /// parity/completeness and future callers, but issue #770's automatic
    /// file-generation wiring only consults [`Self::stores_catchpoints`].
    pub fn tracks_catchpoints(&self) -> bool {
        if self.stores_catchpoints() {
            return true;
        }
        self.catchpoint_tracking == CATCHPOINT_TRACKING_MODE_TRACKED && self.catchpoint_interval > 0
    }

    /// Go: `enrichNetworkingConfig`'s `GossipFanout` bump
    /// (`config/config.go:170-179`): a listen-server node's `GossipFanout`
    /// gets substituted with [`DEFAULT_RELAY_GOSSIP_FANOUT`] (go's
    /// `defaultRelayGossipFanout`, 8) *unless* the operator already
    /// overrode it away from the ordinary default (4) in `config.json` —
    /// mirroring go's exact gate, `source.GossipFanout ==
    /// defaultLocal.GossipFanout`, an equality check against the default
    /// rather than an "was this field present in the JSON" flag.
    ///
    /// algod-rust has no `NetAddress` field on [`Local`] itself to key this
    /// off automatically (its equivalent is the CLI-flag-per-subcommand
    /// `relay --bind-address` / `participate --listen-address` design —
    /// see the module docs' "Explicitly out of scope" note and issue
    /// #788's PR description for why full field unification onto a shared
    /// `Local::net_address` wasn't warranted). Callers that already know
    /// they are acting as a listen server (`relay`: unconditionally;
    /// `participate`: only once `--listen-address` resolves to `Some`)
    /// call this explicitly instead.
    ///
    /// `EnableLedgerService`/`EnableBlockService` auto-enable and
    /// `PublicAddress` lowercasing — the other two `enrichNetworkingConfig`
    /// side effects — are deliberately NOT implemented anywhere:
    /// `enable_ledger_service`/`enable_block_service` are already
    /// documented, deliberate no-ops in this crate (see their own doc
    /// comments) with no runtime behavior to gate, so auto-flipping them
    /// would only change which no-op flag reads `true`; `public_address`
    /// remains round-trip-only (no behavioral use anywhere in algod-rust
    /// yet), so lowercasing it would be normalizing a value nothing reads.
    pub fn gossip_fanout_for_listen_server(&self) -> i64 {
        if self.gossip_fanout == GOSSIP_FANOUT.at(LATEST_VERSION) {
            DEFAULT_RELAY_GOSSIP_FANOUT
        } else {
            self.gossip_fanout
        }
    }

    /// Go: `Local.TxFilterRawMsgEnabled` (`config/localTemplate.go:769`) --
    /// `cfg.TxIncomingFilteringFlags & txFilterRawMsg != 0` where
    /// `txFilterRawMsg = 0x01`. Pure bitflag decode of
    /// [`tx_incoming_filtering_flags`](Self::tx_incoming_filtering_flags);
    /// like that field itself, this has no runtime consumer yet (algod-rust
    /// has no per-message-hash dedup filtering stage to gate — see
    /// [`TX_INCOMING_FILTERING_FLAGS`]'s doc comment), but the decode
    /// function itself is a pure, gate-free computation worth matching
    /// exactly so a future filtering layer can call it directly.
    pub fn tx_filter_raw_msg_enabled(&self) -> bool {
        self.tx_incoming_filtering_flags & TX_FILTER_RAW_MSG != 0
    }

    /// Go: `Local.TxFilterCanonicalEnabled` (`config/localTemplate.go:774`) --
    /// `cfg.TxIncomingFilteringFlags & txFilterCanonical != 0` where
    /// `txFilterCanonical = 0x02`. See
    /// [`tx_filter_raw_msg_enabled`](Self::tx_filter_raw_msg_enabled)'s doc
    /// comment for the same no-consumer-yet caveat.
    pub fn tx_filter_canonical_enabled(&self) -> bool {
        self.tx_incoming_filtering_flags & TX_FILTER_CANONICAL != 0
    }

    // --- IsListenServer/IsHybridServer state matrix (issue #949) ----------
    //
    // Go's `Local.IsWsListenServer`/`IsP2PListenServer`/`IsListenServer`/
    // `IsHybridServer` (`config/localTemplate.go:778-798`) all read
    // `cfg.NetAddress`/`cfg.P2PHybridNetAddress` directly off the receiver,
    // because go keeps every networking knob on the one `Local` struct.
    // algod-rust deliberately does not (see the module docs' "Explicitly
    // out of scope" note on `NetAddress`): the WS-gossip listen address is a
    // `relay --bind-address`/`participate --listen-address` CLI-flag
    // concept, and the operative P2P listen address for both `P2pOnly` and
    // `Hybrid` mode is `participate --p2p-listen-address`
    // (`P2PHybridNetAddress` on [`Local`] itself stays round-trip-only, per
    // [`P2P_HYBRID_NET_ADDRESS`]'s doc comment). These methods take both
    // addresses as parameters for that reason, so every call site can pass
    // whatever CLI-resolved value is actually driving its `NetworkMode`
    // instead of re-deriving the same boolean logic ad hoc (this is exactly
    // the gap issue #949 found: `is_relay = net_address.is_some() &&
    // relay_messages` and `is_listen_server =
    // effective_listen_address.is_some()` computed inline at separate call
    // sites rather than through one canonical function).

    /// Go: `Local.IsWsListenServer` (`config/localTemplate.go:784`).
    pub fn is_ws_listen_server(&self, net_address: Option<&str>) -> bool {
        is_ws_listen_server(self.enable_p2p, self.enable_p2p_hybrid_mode, net_address)
    }

    /// Go: `Local.IsP2PListenServer` (`config/localTemplate.go:791`).
    ///
    /// `p2p_net_address` plays go's `P2PHybridNetAddress` role in `Hybrid`
    /// mode; in `P2pOnly` mode (`enable_p2p && !enable_p2p_hybrid_mode`) go
    /// reuses `NetAddress` itself for this, so pass the same value as
    /// `net_address` in that mode (see [`Self::is_listen_server`]'s callers
    /// for the exact pattern).
    pub fn is_p2p_listen_server(
        &self,
        net_address: Option<&str>,
        p2p_net_address: Option<&str>,
    ) -> bool {
        is_p2p_listen_server(
            self.enable_p2p,
            self.enable_p2p_hybrid_mode,
            net_address,
            p2p_net_address,
        )
    }

    /// Go: `Local.IsListenServer` (`config/localTemplate.go:779`) — true if
    /// this node is supposed to start a websocket or P2P server.
    pub fn is_listen_server(
        &self,
        net_address: Option<&str>,
        p2p_net_address: Option<&str>,
    ) -> bool {
        self.is_ws_listen_server(net_address)
            || self.is_p2p_listen_server(net_address, p2p_net_address)
    }

    /// Go: `Local.IsHybridServer` (`config/localTemplate.go:796`) — true if
    /// this node is configured to run a listening websocket network AND a
    /// listening P2P network simultaneously.
    pub fn is_hybrid_server(
        &self,
        net_address: Option<&str>,
        p2p_net_address: Option<&str>,
    ) -> bool {
        is_hybrid_server(self.enable_p2p_hybrid_mode, net_address, p2p_net_address)
    }

    /// Go: `Local.ValidateP2PHybridConfig` (`config/localTemplate.go:801`) —
    /// checks that `NetAddress`/`P2PHybridNetAddress` are both set or both
    /// unset in hybrid mode, and that `PublicAddress` is set whenever either
    /// is (hybrid mode's net-identity-challenge dedup depends on it).
    pub fn validate_p2p_hybrid_config(
        &self,
        net_address: Option<&str>,
        p2p_net_address: Option<&str>,
    ) -> Result<(), P2PHybridConfigError> {
        validate_p2p_hybrid_config(
            self.enable_p2p_hybrid_mode,
            net_address,
            p2p_net_address,
            &self.public_address,
        )
    }

    /// Go: `Local.AdjustConnectionLimits` (`config/localTemplate.go:1012`) —
    /// updates `rest_connections_soft_limit`/`rest_connections_hard_limit`/
    /// `incoming_connections_limit`/`p2p_hybrid_incoming_connections_limit`
    /// downward, in place, when `required_fds` (the number of file
    /// descriptors the node's current configuration would need) exceeds
    /// `max_fds` (the process's actual FD hard limit). Returns `true` iff
    /// any field was changed.
    ///
    /// This is go's own FD-pressure rebalancing algorithm verbatim — see
    /// `daemon/algod/server.go:181`'s call site (`cfg.AdjustConnectionLimits
    /// (fdRequired, hard)`) for how `required_fds`/`max_fds` are computed
    /// from live `getrlimit`(2) accounting; that live accounting lives in
    /// `algo_network`'s `fd_limits` module, which calls this pure function
    /// once it has read the process's actual FD headroom (see
    /// `algo_network::fd_limits::rebalance_connection_limits`).
    ///
    /// `net_address`/`p2p_net_address` play the same "which listen modes
    /// are active" role as [`Self::is_hybrid_server`]'s parameters — go
    /// reads `IsHybridServer()`/`IsWsListenServer()`/`IsP2PListenServer()`
    /// off the receiver directly for the same reason documented above.
    pub fn adjust_connection_limits(
        &mut self,
        required_fds: u64,
        max_fds: u64,
        net_address: Option<&str>,
        p2p_net_address: Option<&str>,
    ) -> bool {
        if max_fds >= required_fds {
            return false;
        }
        // Matches go's untyped `const reservedRESTConns = 10`.
        const RESERVED_REST_CONNS: u64 = 10;
        let diff = required_fds - max_fds;

        let is_hybrid = self.is_hybrid_server(net_address, p2p_net_address);
        let is_ws_or_p2p_listen = self.is_ws_listen_server(net_address)
            || self.is_p2p_listen_server(net_address, p2p_net_address);

        // go's uint64 arithmetic wraps; a `required_fds` near `u64::MAX` must not
        // panic a debug build.
        let needed = diff.wrapping_add(RESERVED_REST_CONNS);
        if self.rest_connections_hard_limit <= needed {
            let rest_delta = needed.wrapping_sub(self.rest_connections_hard_limit);
            self.rest_connections_hard_limit = RESERVED_REST_CONNS;
            let split_ratio: i64 = if is_hybrid { 2 } else { 1 };

            // go v5.1: the limits are compared with the delta as unsigned numbers
            // (`limit > 0 && uint64(limit) > restDelta`); v5.0 converted the
            // delta to an int, which wraps negative for a delta above `i64::MAX`.
            // The subtraction below only runs when the delta is below the limit,
            // so `int(restDelta)` is exact there.
            if is_ws_or_p2p_listen {
                if self.incoming_connections_limit > 0
                    && self.incoming_connections_limit as u64 > rest_delta
                {
                    self.incoming_connections_limit -= rest_delta as i64 / split_ratio;
                } else {
                    self.incoming_connections_limit = 0;
                }
            }
            if is_hybrid {
                if self.p2p_hybrid_incoming_connections_limit > 0
                    && self.p2p_hybrid_incoming_connections_limit as u64 > rest_delta
                {
                    self.p2p_hybrid_incoming_connections_limit -= rest_delta as i64 / split_ratio;
                } else {
                    self.p2p_hybrid_incoming_connections_limit = 0;
                }
            }
        } else {
            self.rest_connections_hard_limit = self.rest_connections_hard_limit.wrapping_sub(diff);
        }

        if self.rest_connections_soft_limit > self.rest_connections_hard_limit {
            self.rest_connections_soft_limit = self.rest_connections_hard_limit;
        }

        true
    }
}

/// `true` if `net_address` is `Some` and non-empty — go's `NetAddress != ""`
/// check, adapted for algod-rust's `Option<&str>` CLI-flag representation of
/// an address that go stores as a `String` defaulting to `""`.
fn has_net_address(net_address: Option<&str>) -> bool {
    net_address.is_some_and(|s| !s.is_empty())
}

/// Go: `Local.IsWsListenServer` (`config/localTemplate.go:784`) as a free
/// function — see [`Local::is_ws_listen_server`] for why the address is a
/// parameter rather than a `Local` field.
pub fn is_ws_listen_server(
    enable_p2p: bool,
    enable_p2p_hybrid_mode: bool,
    net_address: Option<&str>,
) -> bool {
    // 1. NetAddress is set and EnableP2P is not set
    // 2. NetAddress is set and EnableP2PHybridMode is set, then EnableP2P is
    //    overridden by EnableP2PHybridMode
    has_net_address(net_address) && (!enable_p2p || enable_p2p_hybrid_mode)
}

/// Go: `Local.IsP2PListenServer` (`config/localTemplate.go:791`) as a free
/// function — see [`Local::is_p2p_listen_server`] for why the addresses are
/// parameters rather than `Local` fields.
pub fn is_p2p_listen_server(
    enable_p2p: bool,
    enable_p2p_hybrid_mode: bool,
    net_address: Option<&str>,
    p2p_net_address: Option<&str>,
) -> bool {
    (enable_p2p && !enable_p2p_hybrid_mode && has_net_address(net_address))
        || (enable_p2p_hybrid_mode && has_net_address(p2p_net_address))
}

/// Go: `Local.IsListenServer` (`config/localTemplate.go:779`) as a free
/// function — see [`Local::is_listen_server`].
pub fn is_listen_server(
    enable_p2p: bool,
    enable_p2p_hybrid_mode: bool,
    net_address: Option<&str>,
    p2p_net_address: Option<&str>,
) -> bool {
    is_ws_listen_server(enable_p2p, enable_p2p_hybrid_mode, net_address)
        || is_p2p_listen_server(
            enable_p2p,
            enable_p2p_hybrid_mode,
            net_address,
            p2p_net_address,
        )
}

/// Go: `Local.IsHybridServer` (`config/localTemplate.go:796`) as a free
/// function — see [`Local::is_hybrid_server`].
pub fn is_hybrid_server(
    enable_p2p_hybrid_mode: bool,
    net_address: Option<&str>,
    p2p_net_address: Option<&str>,
) -> bool {
    enable_p2p_hybrid_mode && has_net_address(net_address) && has_net_address(p2p_net_address)
}

/// Go: `P2PHybridConfigError` (`config/localTemplate.go:817`) — the two
/// ways [`validate_p2p_hybrid_config`] can reject a hybrid-mode config.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum P2PHybridConfigError {
    /// Go: `"P2PHybridMode requires both NetAddress and P2PHybridNetAddress
    /// to be set or unset"`.
    #[error("P2PHybridMode requires both NetAddress and P2PHybridNetAddress to be set or unset")]
    MismatchedAddresses,

    /// Go: `"PublicAddress must be specified when EnableP2PHybridMode is
    /// set"`.
    #[error("PublicAddress must be specified when EnableP2PHybridMode is set")]
    MissingPublicAddress,
}

/// Go: `Local.ValidateP2PHybridConfig` (`config/localTemplate.go:801`) as a
/// free function — see [`Local::validate_p2p_hybrid_config`].
pub fn validate_p2p_hybrid_config(
    enable_p2p_hybrid_mode: bool,
    net_address: Option<&str>,
    p2p_net_address: Option<&str>,
    public_address: &str,
) -> Result<(), P2PHybridConfigError> {
    if enable_p2p_hybrid_mode {
        let net_set = has_net_address(net_address);
        let p2p_set = has_net_address(p2p_net_address);
        if net_set != p2p_set {
            return Err(P2PHybridConfigError::MismatchedAddresses);
        }
        if (net_set || p2p_set) && public_address.is_empty() {
            return Err(P2PHybridConfigError::MissingPublicAddress);
        }
    }
    Ok(())
}

/// Go: `defaultRelayGossipFanout` (`config/config.go:88`) — the gossip
/// fanout `enrichNetworkingConfig` substitutes for a listen-server node
/// whose `GossipFanout` wasn't explicitly overridden away from the ordinary
/// default. See [`Local::gossip_fanout_for_listen_server`].
pub const DEFAULT_RELAY_GOSSIP_FANOUT: i64 = 8;

/// Go's `CatchpointTrackingModeUntracked` (`config/config.go:91`): never
/// track or store catchpoints, regardless of `CatchpointInterval`.
pub const CATCHPOINT_TRACKING_MODE_UNTRACKED: i64 = -1;
/// Go's `CatchpointTrackingModeAutomatic` (`config/config.go:95`, the
/// default): archival nodes store catchpoints, non-archival nodes don't.
pub const CATCHPOINT_TRACKING_MODE_AUTOMATIC: i64 = 0;
/// Go's `CatchpointTrackingModeTracked` (`config/config.go:99`): same
/// storage gate as Automatic (archival-only), but always tracks.
pub const CATCHPOINT_TRACKING_MODE_TRACKED: i64 = 1;
/// Go's `CatchpointTrackingModeStored` (`config/config.go:103`): always
/// store catchpoint files, regardless of `Archival`.
pub const CATCHPOINT_TRACKING_MODE_STORED: i64 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    /// Every field's version history must top out at or below
    /// [`LATEST_VERSION`] — and at least one field must reach it exactly,
    /// so the constant can't silently drift stale as fields are added
    /// (mirrors go's own `!!! WARNING !!!` comment requiring `Version`'s
    /// own tag list to be updated in lockstep).
    #[test]
    fn latest_version_matches_max_field_tag() {
        let max_tag = [
            MAX_CONNECTIONS_PER_IP.max_tag_version(),
            INCOMING_CONNECTIONS_LIMIT.max_tag_version(),
            ENABLE_P2P.max_tag_version(),
            ENABLE_P2P_HYBRID_MODE.max_tag_version(),
            P2P_PERSIST_PEER_ID.max_tag_version(),
            GOSSIP_FANOUT.max_tag_version(),
            BROADCAST_CONNECTIONS_LIMIT.max_tag_version(),
            CONNECTIONS_RATE_LIMITING_COUNT.max_tag_version(),
            CONNECTIONS_RATE_LIMITING_WINDOW_SECONDS.max_tag_version(),
            TLS_CERT_FILE.max_tag_version(),
            TLS_KEY_FILE.max_tag_version(),
            DISABLE_API_AUTH.max_tag_version(),
            ENABLE_GOSSIP_SERVICE.max_tag_version(),
            ENABLE_LEDGER_SERVICE.max_tag_version(),
            ENABLE_BLOCK_SERVICE.max_tag_version(),
            ENABLE_GOSSIP_BLOCK_SERVICE.max_tag_version(),
            BLOCK_SERVICE_MEM_CAP.max_tag_version(),
            FORCE_RELAY_MESSAGES.max_tag_version(),
            DNS_BOOTSTRAP_ID.max_tag_version(),
            CATCHPOINT_DIR.max_tag_version(),
            STATEPROOF_DIR.max_tag_version(),
            HOT_DATA_DIR.max_tag_version(),
            COLD_DATA_DIR.max_tag_version(),
            TRACKER_DB_DIR.max_tag_version(),
            BLOCK_DB_DIR.max_tag_version(),
            CRASH_DB_DIR.max_tag_version(),
            LOG_FILE_DIR.max_tag_version(),
            LOG_ARCHIVE_DIR.max_tag_version(),
            CATCHPOINT_INTERVAL.max_tag_version(),
            CATCHPOINT_FILE_HISTORY_LENGTH.max_tag_version(),
            CATCHPOINT_TRACKING.max_tag_version(),
            OPTIMIZE_ACCOUNTS_DATABASE_ON_STARTUP.max_tag_version(),
            LEDGER_SYNCHRONOUS_MODE.max_tag_version(),
            ACCOUNTS_REBUILD_SYNCHRONOUS_MODE.max_tag_version(),
            MAX_CATCHPOINT_DOWNLOAD_DURATION.max_tag_version(),
            MIN_CATCHPOINT_FILE_DOWNLOAD_BYTES_PER_SECOND.max_tag_version(),
            DISABLE_LEDGER_LRU_CACHE.max_tag_version(),
            ENDPOINT_ADDRESS.max_tag_version(),
            REST_READ_TIMEOUT_SECONDS.max_tag_version(),
            REST_WRITE_TIMEOUT_SECONDS.max_tag_version(),
            ENABLE_PRIVATE_NETWORK_ACCESS_HEADER.max_tag_version(),
            REST_CONNECTIONS_SOFT_LIMIT.max_tag_version(),
            REST_CONNECTIONS_HARD_LIMIT.max_tag_version(),
            MAX_API_RESOURCES_PER_ACCOUNT.max_tag_version(),
            ENABLE_USAGE_LOG.max_tag_version(),
            MAX_API_BOX_PER_APPLICATION.max_tag_version(),
            TX_INCOMING_FILTERING_FLAGS.max_tag_version(),
            ENABLE_EXPERIMENTAL_API.max_tag_version(),
            ENABLE_FOLLOW_MODE.max_tag_version(),
            ENABLE_TXN_EVAL_TRACER.max_tag_version(),
            TX_INCOMING_FILTER_MAX_SIZE.max_tag_version(),
            ENABLE_DEVELOPER_API.max_tag_version(),
            CATCHUP_PARALLEL_BLOCKS.max_tag_version(),
            CATCHUP_FAILURE_PEER_REFRESH_RATE.max_tag_version(),
            CATCHUP_HTTP_BLOCK_FETCH_TIMEOUT_SEC.max_tag_version(),
            CATCHUP_GOSSIP_BLOCK_FETCH_TIMEOUT_SEC.max_tag_version(),
            CATCHUP_LEDGER_DOWNLOAD_RETRY_ATTEMPTS.max_tag_version(),
            CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS.max_tag_version(),
            TX_SYNC_TIMEOUT_SECONDS.max_tag_version(),
            TX_SYNC_INTERVAL_SECONDS.max_tag_version(),
            TX_SYNC_SERVE_RESPONSE_SIZE.max_tag_version(),
            FORCE_FETCH_TRANSACTIONS.max_tag_version(),
            ENABLE_VERBOSED_TRANSACTION_SYNC_LOGGING.max_tag_version(),
            TRANSACTION_SYNC_DATA_EXCHANGE_RATE.max_tag_version(),
            TRANSACTION_SYNC_SIGNIFICANT_MESSAGE_THRESHOLD.max_tag_version(),
            ENABLE_ASSEMBLE_STATS.max_tag_version(),
            ENABLE_PROCESS_BLOCK_STATS.max_tag_version(),
            MAX_BLOCK_HISTORY_LOOKBACK.max_tag_version(),
            PUBLIC_ADDRESS.max_tag_version(),
            P2P_HYBRID_NET_ADDRESS.max_tag_version(),
            ANNOUNCE_PARTICIPATION_KEY.max_tag_version(),
            PRIORITY_PEERS.max_tag_version(),
            RESERVED_FDS.max_tag_version(),
            INCOMING_MESSAGE_FILTER_BUCKET_COUNT.max_tag_version(),
            INCOMING_MESSAGE_FILTER_BUCKET_SIZE.max_tag_version(),
            OUTGOING_MESSAGE_FILTER_BUCKET_COUNT.max_tag_version(),
            OUTGOING_MESSAGE_FILTER_BUCKET_SIZE.max_tag_version(),
            ENABLE_OUTGOING_NETWORK_MESSAGE_FILTERING.max_tag_version(),
            ENABLE_INCOMING_MESSAGE_FILTER.max_tag_version(),
            DNS_SECURITY_FLAGS.max_tag_version(),
            NETWORK_PROTOCOL_VERSION.max_tag_version(),
            USE_X_FORWARDED_FOR_ADDRESS_FIELD.max_tag_version(),
            DISABLE_OUTGOING_CONNECTION_THROTTLING.max_tag_version(),
            DISABLE_LOCALHOST_CONNECTION_RATE_LIMIT.max_tag_version(),
            BLOCK_SERVICE_CUSTOM_FALLBACK_ENDPOINTS.max_tag_version(),
            ENABLE_REQUEST_LOGGER.max_tag_version(),
            FALLBACK_DNS_RESOLVER_ADDRESS.max_tag_version(),
            P2P_PRIVATE_KEY_LOCATION.max_tag_version(),
            ENABLE_DHT_PROVIDERS.max_tag_version(),
            DHT_MODE.max_tag_version(),
            ARCHIVAL.max_tag_version(),
            ENABLE_RUNTIME_METRICS.max_tag_version(),
            ENABLE_NET_DEV_METRICS.max_tag_version(),
        ]
        .into_iter()
        .max()
        .unwrap();
        assert_eq!(max_tag, LATEST_VERSION);
    }

    #[test]
    fn default_is_fully_materialized_at_latest_version() {
        let d = Local::default();
        assert_eq!(d.version, LATEST_VERSION);
        assert_eq!(d.max_connections_per_ip, 8);
        assert_eq!(d.incoming_connections_limit, 2_400);
        assert!(!d.enable_p2p);
        assert!(!d.enable_p2p_hybrid_mode);
        assert!(!d.p2p_persist_peer_id);
        assert_eq!(d.gossip_fanout, 4);
        assert_eq!(
            d.broadcast_connections_limit, -1,
            "go's real default is unbounded (-1), not algod-rust's old hardcoded 35"
        );
        assert_eq!(d.connections_rate_limiting_count, 60);
        assert_eq!(d.connections_rate_limiting_window_seconds, 1);
        assert_eq!(d.tls_cert_file, "");
        assert_eq!(d.tls_key_file, "");
        assert!(!d.disable_api_auth);
        assert!(d.enable_gossip_service);
        assert!(!d.enable_ledger_service);
        assert!(!d.enable_block_service);
        assert!(d.enable_gossip_block_service);
        assert_eq!(
            d.block_service_mem_cap, 500_000_000,
            "go's literal byte count, not a binary-MiB approximation"
        );
        assert!(!d.force_relay_messages);
        assert_eq!(
            d.dns_bootstrap_id,
            "<network>.algorand.network?backup=<network>.algorand.net&dedup=<name>.algorand-<network>.(network|net)"
        );
        assert_eq!(d.catchpoint_dir, "");
        assert_eq!(d.stateproof_dir, "");
        assert_eq!(d.hot_data_dir, "");
        assert_eq!(d.cold_data_dir, "");
        assert_eq!(d.tracker_db_dir, "");
        assert_eq!(d.block_db_dir, "");
        assert_eq!(d.crash_db_dir, "");
        assert_eq!(d.log_file_dir, "");
        assert_eq!(d.log_archive_dir, "");
        assert_eq!(d.catchpoint_interval, 10_000);
        assert_eq!(d.catchpoint_file_history_length, 365);
        assert_eq!(d.catchpoint_tracking, 0);
        assert!(!d.archival, "go's default is false");
        assert!(!d.optimize_accounts_database_on_startup);
        assert_eq!(d.ledger_synchronous_mode, 2, "go's default is FULL(2)");
        assert_eq!(
            d.accounts_rebuild_synchronous_mode, 1,
            "go's default is NORMAL(1)"
        );
        assert_eq!(
            d.max_catchpoint_download_duration, 43_200_000_000_000,
            "go's post-version-28 default (12h in ns), not the pre-28 2h value"
        );
        assert_eq!(d.min_catchpoint_file_download_bytes_per_second, 20_480);
        assert!(!d.disable_ledger_lru_cache);
        assert_eq!(d.endpoint_address, "127.0.0.1:0");
        assert_eq!(d.rest_read_timeout_seconds, 15);
        assert_eq!(d.rest_write_timeout_seconds, 120);
        assert!(!d.enable_private_network_access_header);
        assert_eq!(d.rest_connections_soft_limit, 1024);
        assert_eq!(d.rest_connections_hard_limit, 2048);
        assert_eq!(d.max_api_resources_per_account, 100_000);
        assert!(!d.enable_usage_log);
        assert_eq!(d.max_api_box_per_application, 100_000);
        assert_eq!(d.tx_incoming_filtering_flags, 1);
        assert!(!d.enable_experimental_api);
        assert!(!d.enable_follow_mode);
        assert!(!d.enable_txn_eval_tracer);
        assert_eq!(d.tx_incoming_filter_max_size, 500_000);
        assert!(!d.enable_developer_api);
        assert_eq!(
            d.catchup_parallel_blocks, 16,
            "go's v5 default (16), not the pre-version-5 value of 50"
        );
        assert_eq!(d.catchup_failure_peer_refresh_rate, 10);
        assert_eq!(d.catchup_http_block_fetch_timeout_sec, 4);
        assert_eq!(d.catchup_gossip_block_fetch_timeout_sec, 4);
        assert_eq!(d.catchup_ledger_download_retry_attempts, 50);
        assert_eq!(d.catchup_block_download_retry_attempts, 1_000);
        assert_eq!(d.tx_sync_timeout_seconds, 30);
        assert_eq!(d.tx_sync_interval_seconds, 60);
        assert_eq!(d.tx_sync_serve_response_size, 1_000_000);
        assert!(!d.force_fetch_transactions);
        assert!(!d.enable_verbosed_transaction_sync_logging);
        assert_eq!(d.transaction_sync_data_exchange_rate, 0);
        assert_eq!(d.transaction_sync_significant_message_threshold, 0);
        assert_eq!(d.tx_backlog_service_rate_window_seconds, 10);
        assert_eq!(d.tx_backlog_app_tx_rate_limiter_max_size, 1_048_576);
        assert_eq!(d.tx_backlog_app_tx_per_second_rate, 100);
        assert_eq!(d.tx_backlog_app_rate_limiting_congestion_pct, 10);
        assert_eq!(d.tx_backlog_rate_limiting_congestion_pct, 50);
        assert!(!d.tx_backlog_app_rate_limiting_count_erl_drops);
        assert!(d.enable_tx_backlog_app_rate_limiting);
        assert_eq!(d.tx_backlog_size, 26_000);
        assert_eq!(d.tx_backlog_reserved_capacity_per_peer, 20);
        assert!(
            d.enable_tx_backlog_rate_limiting,
            "go's version-30 default (true), not the pre-version-30 value of false"
        );
        assert!(!d.enable_assemble_stats);
        assert!(!d.enable_process_block_stats);
        assert_eq!(d.max_block_history_lookback, 0);
        assert_eq!(d.agreement_incoming_votes_queue_length, 20_000);
        assert_eq!(d.agreement_incoming_proposals_queue_length, 50);
        assert_eq!(d.agreement_incoming_bundles_queue_length, 15);
        assert_eq!(d.max_acct_lookback, 4);
        assert!(!d.enable_agreement_reporting);
        assert!(!d.enable_agreement_time_metrics);
        assert_eq!(d.public_address, "");
        assert_eq!(d.p2p_hybrid_net_address, "");
        assert!(d.announce_participation_key);
        assert!(d.priority_peers.is_empty());
        assert_eq!(d.reserved_fds, 256);
        assert_eq!(d.incoming_message_filter_bucket_count, 5);
        assert_eq!(d.incoming_message_filter_bucket_size, 512);
        assert_eq!(d.outgoing_message_filter_bucket_count, 3);
        assert_eq!(d.outgoing_message_filter_bucket_size, 128);
        assert!(d.enable_outgoing_network_message_filtering);
        assert!(!d.enable_incoming_message_filter);
        assert_eq!(d.dns_security_flags, 9, "go's post-version-34 default (9)");
        assert_eq!(d.network_protocol_version, "");
        assert_eq!(d.use_x_forwarded_for_address_field, "");
        assert!(!d.disable_outgoing_connection_throttling);
        assert!(
            d.disable_localhost_connection_rate_limit,
            "go's real default is true (localhost is exempt by default)"
        );
        assert_eq!(d.block_service_custom_fallback_endpoints, "");
        assert!(!d.enable_request_logger);
        assert_eq!(d.fallback_dns_resolver_address, "");
        assert_eq!(d.p2p_private_key_location, "");
        assert!(!d.enable_dht_providers);
        assert_eq!(d.dht_mode, "");
        assert!(!d.enable_runtime_metrics);
        assert!(!d.enable_netdev_metrics);
    }

    // --- Remaining networking fields (issue #768) ------------------------

    #[test]
    fn priority_peers_round_trips_as_map() {
        let cfg = Local::load_from_str(
            r#"{"PriorityPeers": {"10.0.0.1:4160": true, "10.0.0.2:4160": false}}"#,
        )
        .expect("parses");
        assert_eq!(cfg.priority_peers.len(), 2);
        assert_eq!(cfg.priority_peers.get("10.0.0.1:4160"), Some(&true));
        assert_eq!(cfg.priority_peers.get("10.0.0.2:4160"), Some(&false));

        // Round-trip through save/load.
        let json = cfg.to_json_minimized().expect("serializes");
        let reloaded = Local::load_from_str(&json).expect("reparses");
        assert_eq!(reloaded.priority_peers, cfg.priority_peers);
    }

    #[test]
    fn priority_peers_defaults_to_empty_map() {
        assert!(Local::default().priority_peers.is_empty());
        assert!(Local::default_at_version(0).priority_peers.is_empty());
    }

    #[test]
    fn message_filter_fields_partial_overlay() {
        let cfg = Local::load_from_str(
            r#"{"IncomingMessageFilterBucketCount": 7, "OutgoingMessageFilterBucketSize": 64,
                "EnableIncomingMessageFilter": true}"#,
        )
        .expect("parses");
        assert_eq!(cfg.incoming_message_filter_bucket_count, 7);
        assert_eq!(cfg.outgoing_message_filter_bucket_size, 64);
        assert!(cfg.enable_incoming_message_filter);
        // Untouched fields keep their defaults.
        assert_eq!(cfg.incoming_message_filter_bucket_size, 512);
        assert_eq!(cfg.outgoing_message_filter_bucket_count, 3);
        assert!(cfg.enable_outgoing_network_message_filtering);
    }

    #[test]
    fn dns_security_flags_migrates_across_version_34() {
        // A config saved at version 6 (pre-bump) with the field still at
        // its then-current default (1) must advance to the new default (9)
        // when migrated forward — the operator never explicitly overrode
        // it away from the old default.
        let mut cfg = Local::default_at_version(6);
        assert_eq!(cfg.dns_security_flags, 1);
        cfg.migrate().expect("migrates");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.dns_security_flags, 9);
    }

    #[test]
    fn dns_security_flags_explicit_override_survives_migration() {
        // An operator who explicitly set a custom flags value keeps it
        // across the version-34 bump, mirroring migrate_field's
        // "still equal to old default" guard.
        let mut cfg = Local::default_at_version(6);
        cfg.dns_security_flags = 3; // explicit override, not the v6 default of 1
        cfg.migrate().expect("migrates");
        assert_eq!(cfg.dns_security_flags, 3);
    }

    /// Found live (issue #1600's soak workaround, first attempt): a
    /// hand-written `config.json` with `"DNSSecurityFlags": 0` and no
    /// `"Version"` field does NOT disable SRV-DNSSEC enforcement --
    /// `migrate_field`'s "still equal to the default at the CURRENT
    /// version" guard cannot tell an explicit `0` apart from "untouched,
    /// still at the pre-version-6 default of 0" (`DNS_SECURITY_FLAGS`'s
    /// table has no tag before 6), so a config with no `Version` (defaults
    /// to 0) walks the override through every migration step and ends up
    /// re-stamped to the enforced default (9) at `LATEST_VERSION`, exactly
    /// as if the override had never been written. This is the general
    /// shape of the trap, not specific to this one field: ANY field whose
    /// explicit override happens to equal an EARLIER version's default
    /// (not necessarily the field's own `Default::default()`) is
    /// indistinguishable from "never touched" unless `Version` pins where
    /// migration should stop.
    #[test]
    fn dns_security_flags_zero_override_without_version_is_silently_migrated_away() {
        let cfg = Local::load_from_str(r#"{"DNSSecurityFlags": 0}"#).expect("parses");
        assert_eq!(
            cfg.version, LATEST_VERSION,
            "no Version -> migrates to latest"
        );
        assert_eq!(
            cfg.dns_security_flags, 9,
            "the 0 override collided with the pre-v6 default and got migrated away"
        );
        assert!(
            cfg.dns_security_srv_enforced(),
            "the intended override was lost -- DNSSEC SRV enforcement is back on"
        );
    }

    /// The fix for the trap above: pinning `Version` to `LATEST_VERSION`
    /// short-circuits `migrate()`'s `while self.version < LATEST_VERSION`
    /// loop entirely, so the explicit override is never touched.
    #[test]
    fn dns_security_flags_zero_override_survives_when_version_is_pinned_to_latest() {
        let cfg = Local::load_from_str(&format!(
            r#"{{"Version": {LATEST_VERSION}, "DNSSecurityFlags": 0}}"#
        ))
        .expect("parses");
        assert_eq!(cfg.dns_security_flags, 0);
        assert!(!cfg.dns_security_srv_enforced());
    }

    // --- `dns_security_srv_enforced` (issue #1314) --------------------------

    /// The stock default (`DNSSecurityFlags == 9`, SRV + TXT bits set)
    /// enforces SRV DNSSEC validation.
    #[test]
    fn dns_security_srv_enforced_true_by_default() {
        assert!(Local::default().dns_security_srv_enforced());
    }

    /// An explicit override clearing the SRV bit (`0x01`) disables
    /// enforcement, even with other bits (e.g. TXT, `0x08`) still set.
    #[test]
    fn dns_security_srv_enforced_false_when_srv_bit_cleared() {
        let cfg = Local {
            dns_security_flags: 0x08, // TXT only, SRV bit cleared
            ..Local::default()
        };
        assert!(!cfg.dns_security_srv_enforced());
    }

    /// `DNSSecurityFlags = 0` (DNSSEC entirely disabled) disables SRV
    /// enforcement.
    #[test]
    fn dns_security_srv_enforced_false_when_flags_zero() {
        let cfg = Local {
            dns_security_flags: 0,
            ..Local::default()
        };
        assert!(!cfg.dns_security_srv_enforced());
    }

    /// The SRV bit alone (without the TXT bit) still enforces SRV
    /// validation — the bits are independent.
    #[test]
    fn dns_security_srv_enforced_true_when_only_srv_bit_set() {
        let cfg = Local {
            dns_security_flags: 0x01,
            ..Local::default()
        };
        assert!(cfg.dns_security_srv_enforced());
    }

    #[test]
    fn disable_localhost_connection_rate_limit_defaults_true() {
        assert!(Local::default().disable_localhost_connection_rate_limit);
        // Pin `Version` to the latest so `migrate()` is a no-op and the
        // explicit override below isn't reinterpreted as "still at the
        // pre-version-16 zero-value default" (which — like any bool
        // field explicitly set to `false` under an unversioned/`0`
        // config — would otherwise get advanced back to `true` by
        // `migrate_field`'s old-default equality check; see
        // `field_at_default_that_happens_to_match_a_later_versions_default_still_advances`
        // for that documented, go-matching quirk).
        let cfg = Local::load_from_str(
            r#"{"Version": 38, "DisableLocalhostConnectionRateLimit": false}"#,
        )
        .expect("parses");
        assert!(!cfg.disable_localhost_connection_rate_limit);
    }

    #[test]
    fn p2p_private_key_location_round_trip() {
        let cfg =
            Local::load_from_str(r#"{"P2PPrivateKeyLocation": "/data/p2p.key"}"#).expect("parses");
        assert_eq!(cfg.p2p_private_key_location, "/data/p2p.key");
    }

    #[test]
    fn dht_fields_round_trip() {
        let cfg = Local::load_from_str(r#"{"EnableDHTProviders": true, "DHTMode": "server"}"#)
            .expect("parses");
        assert!(cfg.enable_dht_providers);
        assert_eq!(cfg.dht_mode, "server");
    }

    /// Issue #776: `EnableRuntimeMetrics`/`EnableNetDevMetrics` default to
    /// `false` (matching go) and round-trip through `config.json` overlay
    /// independently of each other.
    #[test]
    fn enable_runtime_and_netdev_metrics_default_false_and_overlay() {
        let d = Local::default();
        assert!(!d.enable_runtime_metrics, "go's default is false");
        assert!(!d.enable_netdev_metrics, "go's default is false");

        let cfg = Local::load_from_str(r#"{"EnableRuntimeMetrics": true}"#).expect("parses");
        assert!(cfg.enable_runtime_metrics);
        assert!(
            !cfg.enable_netdev_metrics,
            "untouched field keeps its default"
        );

        let cfg = Local::load_from_str(r#"{"EnableNetDevMetrics": true}"#).expect("parses");
        assert!(!cfg.enable_runtime_metrics);
        assert!(cfg.enable_netdev_metrics);
    }

    /// `EnableRuntimeMetrics` carries `version[22]`: a config loaded at a
    /// pre-22 version must still migrate it to `false` once it reaches
    /// version 22, and an explicit operator override must survive the
    /// migration walk (mirrors the same guarantee tested elsewhere for
    /// `DisableLocalhostConnectionRateLimit`'s version-34 tag).
    #[test]
    fn enable_runtime_metrics_migrates_at_version_22_boundary() {
        let mut cfg = Local::load_from_str(r#"{"Version": 21}"#).expect("parses");
        assert!(!cfg.enable_runtime_metrics);
        cfg.migrate().expect("migrates");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(
            !cfg.enable_runtime_metrics,
            "tag default is false; migrating past version 22 changes nothing observable here"
        );
    }

    /// `EnableTxBacklogRateLimiting` (issue #1190) carries two tags
    /// (`version[27]:"false" version[30]:"true"`): a config loaded before
    /// version 27 sees the Rust zero value (`false`, matching Go's
    /// untagged zero value); replaying through version 27 keeps `false`;
    /// replaying past version 30 flips it to `true`.
    #[test]
    fn enable_tx_backlog_rate_limiting_migrates_at_version_27_and_30_boundaries() {
        assert!(!Local::default_at_version(0).enable_tx_backlog_rate_limiting);
        assert!(!Local::default_at_version(27).enable_tx_backlog_rate_limiting);
        assert!(Local::default_at_version(30).enable_tx_backlog_rate_limiting);

        let mut cfg = Local::default_at_version(27);
        assert!(!cfg.enable_tx_backlog_rate_limiting);
        cfg.migrate().expect("migrates");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(
            cfg.enable_tx_backlog_rate_limiting,
            "migrating past version 30 flips the tag default to true"
        );
    }

    /// `EnableTxBacklogRateLimiting`'s version-30 tag must not clobber an
    /// operator who explicitly enabled it before version 30 (when its own
    /// default was still `false`) — same `migrate_field` "still equal to
    /// the old default" guard already pinned for
    /// `dns_security_flags_explicit_override_survives_migration`'s
    /// integer-valued analogue.
    #[test]
    fn enable_tx_backlog_rate_limiting_explicit_override_survives_migration() {
        let mut cfg = Local::default_at_version(27);
        cfg.enable_tx_backlog_rate_limiting = true; // explicit override, not the v27 default of false
        cfg.migrate().expect("migrates");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(cfg.enable_tx_backlog_rate_limiting);
    }

    /// `TxBacklogSize`/`TxBacklogReservedCapacityPerPeer` (issue #1190) are
    /// single-tag (`version[27]`) fields: no value before version 27, then
    /// go's documented defaults (26000, 20) from version 27 onward.
    #[test]
    fn tx_backlog_size_and_reserved_capacity_per_peer_default_from_version_27() {
        assert_eq!(Local::default_at_version(0).tx_backlog_size, 0);
        assert_eq!(
            Local::default_at_version(0).tx_backlog_reserved_capacity_per_peer,
            0
        );
        assert_eq!(Local::default_at_version(27).tx_backlog_size, 26_000);
        assert_eq!(
            Local::default_at_version(27).tx_backlog_reserved_capacity_per_peer,
            20
        );
    }

    /// `EnableNetDevMetrics` carries `version[34]`: an explicit override set
    /// on an old-versioned config must survive migration all the way to
    /// [`LATEST_VERSION`].
    #[test]
    fn enable_netdev_metrics_override_survives_migration_past_version_34() {
        let mut cfg = Local::load_from_str(r#"{"Version": 30, "EnableNetDevMetrics": true}"#)
            .expect("parses");
        cfg.migrate().expect("migrates");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(
            cfg.enable_netdev_metrics,
            "explicit override must not be clobbered by the version-34 tag's default"
        );
    }

    #[test]
    fn stateful_vote_compression_table_size_and_batch_verification_fields_are_not_present() {
        // Issue #1239 flipped `EnableVoteCompression`'s half of issue
        // #768's original "not present" disposition (see
        // `enable_vote_compression_present_and_defaults_true` below) but
        // deliberately left these two alone: `StatefulVoteCompressionTableSize`
        // stays hardcoded rather than a real per-node knob, and
        // `EnableBatchVerification` still has no backing ed25519
        // batch-verifier implementation (a no-op knob for a nonexistent
        // feature is worse than no knob — same precedent #748 set).
        // Encoded as a negative JSON-shape check so a future accidental
        // re-add is caught: `serde` would otherwise silently accept and
        // drop an unknown field, so this only guards the "someone adds it
        // as a real field" case together with the source-level absence,
        // which is the actual contract here.
        let default_json = Local::default().to_json_full().expect("serializes");
        assert!(!default_json.contains("StatefulVoteCompressionTableSize"));
        assert!(!default_json.contains("EnableBatchVerification"));
    }

    /// Issue #1239: `EnableVoteCompression` is now a real field on `Local`,
    /// reversing issue #768's original "deliberately NOT added" disposition
    /// for this one field now that `algo_network`'s vote-compression
    /// feature negotiation (`advertise_vote_compression`) is fully
    /// implemented. Defaults to `true` (matching go's
    /// `EnableVoteCompression: true` `localTemplate.go` default) and
    /// round-trips through JSON.
    #[test]
    fn enable_vote_compression_present_and_defaults_true() {
        let default_json = Local::default().to_json_full().expect("serializes");
        assert!(default_json.contains("EnableVoteCompression"));
        assert!(Local::default().enable_vote_compression);

        // An explicit override must be given at (or past) the field's own
        // `version[36]` tag to survive migration — an override supplied at
        // an earlier version is indistinguishable from "unset" (equal to
        // that earlier version's default) and gets carried forward to
        // [`LATEST_VERSION`]'s default instead, exactly like every other
        // versioned field in this module (see `migrate_field`'s doc
        // comment and `enable_netdev_metrics_override_survives_migration_past_version_34`
        // above for the same pattern).
        let cfg = Local::load_from_str(r#"{"Version": 36, "EnableVoteCompression": false}"#)
            .expect("parses");
        assert!(!cfg.enable_vote_compression);
    }

    // --- Catchup/sync fields (issue #753) --------------------------------

    #[test]
    fn catchup_parallel_blocks_defaults_to_v5_value_and_overlays() {
        assert_eq!(Local::default().catchup_parallel_blocks, 16);
        let cfg = Local::load_from_str(r#"{"CatchupParallelBlocks": 4}"#).expect("parses");
        assert_eq!(cfg.catchup_parallel_blocks, 4);
    }

    #[test]
    fn catchup_timeouts_and_retry_attempts_partial_overlay() {
        let cfg = Local::load_from_str(
            r#"{"CatchupHTTPBlockFetchTimeoutSec": 8, "CatchupBlockDownloadRetryAttempts": 5}"#,
        )
        .expect("parses");
        assert_eq!(cfg.catchup_http_block_fetch_timeout_sec, 8);
        assert_eq!(cfg.catchup_block_download_retry_attempts, 5);
        assert_eq!(
            cfg.catchup_gossip_block_fetch_timeout_sec, 4,
            "untouched field keeps its default"
        );
        assert_eq!(
            cfg.catchup_ledger_download_retry_attempts, 50,
            "untouched field keeps its default"
        );
        assert_eq!(cfg.catchup_failure_peer_refresh_rate, 10);
    }

    #[test]
    fn tx_sync_fields_round_trip_and_overlay() {
        let cfg = Local::load_from_str(
            r#"{"TxSyncTimeoutSeconds": 5, "TxSyncIntervalSeconds": 15, "TxSyncServeResponseSize": 2000}"#,
        )
        .expect("parses");
        assert_eq!(cfg.tx_sync_timeout_seconds, 5);
        assert_eq!(cfg.tx_sync_interval_seconds, 15);
        assert_eq!(cfg.tx_sync_serve_response_size, 2000);
    }

    #[test]
    fn assemble_and_process_block_stats_and_max_block_history_lookback_round_trip() {
        let cfg = Local::load_from_str(
            r#"{"EnableAssembleStats": true, "EnableProcessBlockStats": true, "MaxBlockHistoryLookback": 1000}"#,
        )
        .expect("parses");
        assert!(cfg.enable_assemble_stats);
        assert!(cfg.enable_process_block_stats);
        assert_eq!(cfg.max_block_history_lookback, 1000);
    }

    #[test]
    fn catchup_parallel_blocks_explicit_override_survives_migration() {
        // An operator-chosen value that never matches any version's default
        // (50 and 16 are the only tagged defaults) must survive migration
        // unchanged; a config that never touched the field must instead
        // advance to the new version[5] default of 16.
        let cfg =
            Local::load_from_str(r#"{"Version": 3, "CatchupParallelBlocks": 4}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(
            cfg.catchup_parallel_blocks, 4,
            "explicit override must survive migration"
        );

        let cfg = Local::load_from_str(r#"{"Version": 3}"#).expect("parses");
        assert_eq!(
            cfg.catchup_parallel_blocks, 16,
            "an untouched field migrates forward to the new default"
        );
    }

    // --- Agreement-protocol fields (issue #755) --------------------------

    #[test]
    fn agreement_queue_lengths_default_to_v27_plus_values_and_overlay() {
        // go's `AgreementIncomingVotesQueueLength`/`...ProposalsQueueLength`/
        // `...BundlesQueueLength` bumped at version 27 to 20000/50/15
        // (`config/localTemplate.go`). At `LATEST_VERSION` (35) the
        // materialized default must be the v27+ value, not the stale
        // pre-v27 one (10000/25/7).
        let d = Local::default();
        assert_eq!(d.agreement_incoming_votes_queue_length, 20_000);
        assert_eq!(d.agreement_incoming_proposals_queue_length, 50);
        assert_eq!(d.agreement_incoming_bundles_queue_length, 15);

        let cfg = Local::load_from_str(
            r#"{"AgreementIncomingVotesQueueLength": 1000, "AgreementIncomingProposalsQueueLength": 5, "AgreementIncomingBundlesQueueLength": 2}"#,
        )
        .expect("parses");
        assert_eq!(cfg.agreement_incoming_votes_queue_length, 1000);
        assert_eq!(cfg.agreement_incoming_proposals_queue_length, 5);
        assert_eq!(cfg.agreement_incoming_bundles_queue_length, 2);
    }

    #[test]
    fn agreement_queue_lengths_explicit_override_survives_migration() {
        // A config pinned at version 21 (pre-bump) that never touched the
        // field must migrate forward to the v27+ default; one that
        // explicitly set the pre-bump value must keep it unchanged.
        let cfg = Local::load_from_str(r#"{"Version": 21}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.agreement_incoming_votes_queue_length, 20_000);
        assert_eq!(cfg.agreement_incoming_proposals_queue_length, 50);
        assert_eq!(cfg.agreement_incoming_bundles_queue_length, 15);

        let cfg =
            Local::load_from_str(r#"{"Version": 21, "AgreementIncomingProposalsQueueLength": 99}"#)
                .expect("parses");
        assert_eq!(
            cfg.agreement_incoming_proposals_queue_length, 99,
            "explicit override must survive migration"
        );
    }

    #[test]
    fn max_acct_lookback_defaults_to_go_value_of_4_and_overlays() {
        // Issue #755: algod-rust's actual in-memory delta-cache window
        // (`DeltaCache::DEFAULT_WINDOW_SIZE`) was hardcoded to 320 rounds,
        // 80x go's real `MaxAcctLookback` default of 4
        // (`config/localTemplate.go:563-565`, consumed at
        // `ledger/acctupdates.go:294`). This field now carries the correct
        // go-matching default and is a real configurable knob.
        assert_eq!(Local::default().max_acct_lookback, 4);
        let cfg = Local::load_from_str(r#"{"MaxAcctLookback": 64}"#).expect("parses");
        assert_eq!(cfg.max_acct_lookback, 64);
    }

    #[test]
    fn enable_agreement_reporting_and_time_metrics_default_false_and_overlay() {
        // go: `EnableAgreementReporting`/`EnableAgreementTimeMetrics bool`
        // `version[3]:"false"` (`config/localTemplate.go:219-223`).
        let d = Local::default();
        assert!(!d.enable_agreement_reporting);
        assert!(!d.enable_agreement_time_metrics);

        let cfg = Local::load_from_str(
            r#"{"EnableAgreementReporting": true, "EnableAgreementTimeMetrics": true}"#,
        )
        .expect("parses");
        assert!(cfg.enable_agreement_reporting);
        assert!(cfg.enable_agreement_time_metrics);
    }

    // --- REST/API fields (issue #751) -----------------------------------

    #[test]
    fn endpoint_address_defaults_to_gos_always_on_ephemeral_port() {
        // The headline fix: go's `EndpointAddress` always defaults to
        // "127.0.0.1:0" (REST always starts, on an ephemeral local port).
        // algod-rust's config layer must carry that same default so
        // `RestOptions::resolve` can align with it.
        assert_eq!(Local::default().endpoint_address, "127.0.0.1:0");
        let cfg = Local::load_from_str("{}").expect("parses");
        assert_eq!(cfg.endpoint_address, "127.0.0.1:0");
    }

    #[test]
    fn endpoint_address_explicit_override_survives_migration() {
        let cfg = Local::load_from_str(r#"{"Version": 0, "EndpointAddress": "0.0.0.0:8080"}"#)
            .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.endpoint_address, "0.0.0.0:8080");
    }

    #[test]
    fn endpoint_address_explicit_empty_string_is_preserved_as_disable_affordance() {
        // algod-rust treats an explicit empty `EndpointAddress` as "disable
        // REST" (see that field's `VersionedDefault` doc comment) — an
        // explicit override, so migration must never clobber it back to
        // the "127.0.0.1:0" default.
        let cfg = Local::load_from_str(r#"{"Version": 0, "EndpointAddress": ""}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.endpoint_address, "");
    }

    #[test]
    fn rest_timeouts_partial_overlay() {
        let cfg = Local::load_from_str(r#"{"RestReadTimeoutSeconds": 5}"#).expect("parses");
        assert_eq!(cfg.rest_read_timeout_seconds, 5);
        assert_eq!(
            cfg.rest_write_timeout_seconds, 120,
            "untouched field keeps its default"
        );
    }

    #[test]
    fn rest_connections_limits_partial_overlay() {
        let cfg = Local::load_from_str(r#"{"RestConnectionsSoftLimit": 10}"#).expect("parses");
        assert_eq!(cfg.rest_connections_soft_limit, 10);
        assert_eq!(cfg.rest_connections_hard_limit, 2048);
    }

    #[test]
    fn max_api_resources_and_boxes_partial_overlay() {
        let cfg = Local::load_from_str(
            r#"{"MaxAPIResourcesPerAccount": 5, "MaxAPIBoxPerApplication": 7}"#,
        )
        .expect("parses");
        assert_eq!(cfg.max_api_resources_per_account, 5);
        assert_eq!(cfg.max_api_box_per_application, 7);
    }

    #[test]
    fn enable_developer_api_and_experimental_api_default_false_and_overlay() {
        let cfg = Local::default();
        assert!(!cfg.enable_developer_api, "go's default is false");
        assert!(!cfg.enable_experimental_api, "go's default is false");
        let cfg =
            Local::load_from_str(r#"{"EnableDeveloperAPI": true, "EnableExperimentalAPI": true}"#)
                .expect("parses");
        assert!(cfg.enable_developer_api);
        assert!(cfg.enable_experimental_api);
    }

    #[test]
    fn enable_follow_mode_and_txn_eval_tracer_and_usage_log_round_trip() {
        let cfg = Local::load_from_str(
            r#"{"EnableFollowMode": true, "EnableTxnEvalTracer": true, "EnableUsageLog": true}"#,
        )
        .expect("parses");
        assert!(cfg.enable_follow_mode);
        assert!(cfg.enable_txn_eval_tracer);
        assert!(cfg.enable_usage_log);
    }

    #[test]
    fn tx_incoming_filter_fields_round_trip() {
        let cfg = Local::load_from_str(
            r#"{"TxIncomingFilteringFlags": 3, "TxIncomingFilterMaxSize": 42}"#,
        )
        .expect("parses");
        assert_eq!(cfg.tx_incoming_filtering_flags, 3);
        assert_eq!(cfg.tx_incoming_filter_max_size, 42);
    }

    /// go-algorand's `TestLocal_TxFiltering`
    /// (`config/config_test.go:629`): the default is raw-only (flag `1`),
    /// `0` disables both, `1` is raw-only, `2` is canonical-only, `3` is
    /// both. Exercises the derived
    /// [`Local::tx_filter_raw_msg_enabled`]/[`Local::tx_filter_canonical_enabled`]
    /// bitflag-decode helpers directly, matching go's assertions exactly
    /// (both helpers are pure decodes of `tx_incoming_filtering_flags` with
    /// no runtime consumer yet -- see that field's doc comment).
    #[test]
    fn tx_filter_enabled_helpers_decode_flags_like_go() {
        let mut cfg = Local::default();

        // Default: raw-only.
        assert!(cfg.tx_filter_raw_msg_enabled());
        assert!(!cfg.tx_filter_canonical_enabled());

        cfg.tx_incoming_filtering_flags = 0;
        assert!(!cfg.tx_filter_raw_msg_enabled());
        assert!(!cfg.tx_filter_canonical_enabled());

        cfg.tx_incoming_filtering_flags = 1;
        assert!(cfg.tx_filter_raw_msg_enabled());
        assert!(!cfg.tx_filter_canonical_enabled());

        cfg.tx_incoming_filtering_flags = 2;
        assert!(!cfg.tx_filter_raw_msg_enabled());
        assert!(cfg.tx_filter_canonical_enabled());

        cfg.tx_incoming_filtering_flags = 3;
        assert!(cfg.tx_filter_raw_msg_enabled());
        assert!(cfg.tx_filter_canonical_enabled());
    }

    #[test]
    fn enable_private_network_access_header_round_trip() {
        let cfg =
            Local::load_from_str(r#"{"EnablePrivateNetworkAccessHeader": true}"#).expect("parses");
        assert!(cfg.enable_private_network_access_header);
    }

    #[test]
    fn max_catchpoint_download_duration_migrates_from_2h_to_12h_default() {
        // A config.json written before version 28, left at version 13's own
        // default (2h in ns) — i.e. never touched by the operator — must
        // advance to version 28's 12h default across migration.
        let cfg = Local::load_from_str(
            r#"{"Version": 13, "MaxCatchpointDownloadDuration": 7200000000000}"#,
        )
        .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.max_catchpoint_download_duration, 43_200_000_000_000);
    }

    #[test]
    fn max_catchpoint_download_duration_explicit_override_survives_migration() {
        let cfg = Local::load_from_str(
            r#"{"Version": 13, "MaxCatchpointDownloadDuration": 999000000000}"#,
        )
        .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(
            cfg.max_catchpoint_download_duration, 999_000_000_000,
            "an explicit non-default override must survive migration"
        );
    }

    #[test]
    fn account_updates_stats_fields_default_at_version_16() {
        // Both fields first appear at version 16 (`localTemplate.go`); a
        // config predating that must still receive go's version-16
        // defaults once migrated to `LATEST_VERSION`, matching
        // `GetVersionedDefaultLocalConfig`'s behavior for every other
        // field.
        let cfg = Local::load_from_str(r#"{"Version": 0}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(!cfg.enable_account_updates_stats, "go's default is false");
        assert_eq!(
            cfg.account_updates_stats_interval, 5_000_000_000,
            "go's default is 5s in nanoseconds"
        );
    }

    #[test]
    fn account_updates_stats_fields_explicit_override_survives_migration() {
        let cfg = Local::load_from_str(
            r#"{"Version": 0, "EnableAccountUpdatesStats": true, "AccountUpdatesStatsInterval": 60000000000}"#,
        )
        .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(
            cfg.enable_account_updates_stats,
            "an explicit non-default override must survive migration"
        );
        assert_eq!(
            cfg.account_updates_stats_interval, 60_000_000_000,
            "an explicit non-default override must survive migration"
        );
    }

    #[test]
    fn catchpoint_dir_and_stateproof_dir_round_trip_through_json() {
        let cfg = Local::load_from_str(
            r#"{"CatchpointDir": "/data/catchpoints", "StateproofDir": "/data/stateproof"}"#,
        )
        .expect("parses");
        assert_eq!(cfg.catchpoint_dir, "/data/catchpoints");
        assert_eq!(cfg.stateproof_dir, "/data/stateproof");
    }

    /// Issue #1137: `LogFileDir`/`LogArchiveDir` were formally retired as
    /// permanent no-ops rather than wired up to real file-based log
    /// output (algod-rust logs to stdout/tracing subscribers only, and
    /// every deployment tool this repo ships — `docker/docker-compose*.yml`,
    /// `ops/mixed-cluster*/` — already captures node output via
    /// `docker logs`/stdout redirection, not an on-disk `node.log`).
    /// Pin that the fields still round-trip through `config.json` for
    /// forward/backward compatibility with go-algorand config files, even
    /// though setting them has no observable effect on algod-rust.
    #[test]
    fn log_file_dir_and_log_archive_dir_round_trip_through_json_as_documented_no_op() {
        let cfg = Local::load_from_str(
            r#"{"LogFileDir": "/data/logs", "LogArchiveDir": "/data/logs/archive"}"#,
        )
        .expect("parses");
        assert_eq!(cfg.log_file_dir, "/data/logs");
        assert_eq!(cfg.log_archive_dir, "/data/logs/archive");
    }

    /// TDD anchor for issue #1149's 15 formally-retired fields: every one
    /// must still round-trip through `config.json` (an operator's explicit
    /// override is preserved verbatim), even though none of them drive any
    /// runtime behavior — matching `LogFileDir`/`LogArchiveDir`'s
    /// documented-no-op precedent (issue #1137) above.
    #[test]
    fn issue_1149_retired_fields_round_trip_through_json_as_documented_no_ops() {
        let cfg = Local::load_from_str(
            r#"{
                "CatchupBlockValidateMode": 7,
                "DeadlockDetection": 1,
                "DeadlockDetectionThreshold": 99,
                "EnableBlockServiceFallbackToArchiver": false,
                "EnableCatchupFromArchiveServers": true,
                "IsIndexerActive": true,
                "NetworkMessageTraceServer": "trace.example.com:1234",
                "NodeExporterPath": "/usr/local/bin/node_exporter",
                "NodeExporterListenAddress": ":9999",
                "PeerPingPeriodSeconds": 42,
                "ReconnectTime": 123456789,
                "RunHosted": true,
                "StorageEngine": "custom",
                "SuggestedFeeBlockHistory": 10,
                "SuggestedFeeSlidingWindowSize": 77
            }"#,
        )
        .expect("parses");
        assert_eq!(cfg.catchup_block_validate_mode, 7);
        assert_eq!(cfg.deadlock_detection, 1);
        assert_eq!(cfg.deadlock_detection_threshold, 99);
        assert!(!cfg.enable_block_service_fallback_to_archiver);
        assert!(cfg.enable_catchup_from_archive_servers);
        assert!(cfg.is_indexer_active);
        assert_eq!(cfg.network_message_trace_server, "trace.example.com:1234");
        assert_eq!(cfg.node_exporter_path, "/usr/local/bin/node_exporter");
        assert_eq!(cfg.node_exporter_listen_address, ":9999");
        assert_eq!(cfg.peer_ping_period_seconds, 42);
        assert_eq!(cfg.reconnect_time, 123_456_789);
        assert!(cfg.run_hosted);
        assert_eq!(cfg.storage_engine, "custom");
        assert_eq!(cfg.suggested_fee_block_history, 10);
        assert_eq!(cfg.suggested_fee_sliding_window_size, 77);
    }

    /// TDD anchor for issue #1149's retired-field defaults matching go's
    /// `v27` fixture snapshot exactly (the same values
    /// `config_v27_fixture_matches_versioned_default` no longer needs to
    /// skip via `NOT_YET_PORTED`).
    #[test]
    fn issue_1149_retired_fields_default_at_version_27_matches_go_v27_fixture() {
        let cfg = Local::default_at_version(27);
        assert_eq!(cfg.catchup_block_validate_mode, 0);
        assert_eq!(cfg.deadlock_detection, 0);
        assert_eq!(cfg.deadlock_detection_threshold, 30);
        assert!(cfg.enable_block_service_fallback_to_archiver);
        assert!(!cfg.enable_catchup_from_archive_servers);
        assert!(!cfg.is_indexer_active);
        assert_eq!(cfg.network_message_trace_server, "");
        assert_eq!(cfg.node_exporter_listen_address, ":9100");
        assert_eq!(cfg.node_exporter_path, "./node_exporter");
        assert_eq!(cfg.peer_ping_period_seconds, 0);
        assert_eq!(cfg.reconnect_time, 60_000_000_000);
        assert!(!cfg.run_hosted);
        assert_eq!(cfg.storage_engine, "");
        assert_eq!(cfg.suggested_fee_block_history, 3);
        assert_eq!(cfg.suggested_fee_sliding_window_size, 50);
    }

    /// TDD anchor for issue #1188: `EnableMetricReporting` is formally
    /// retired as a documented no-op. It gates a distinct upstream
    /// mechanism from `EnableRuntimeMetrics`/`EnableNetDevMetrics` (an
    /// external node_exporter reporting loop, not counter population or
    /// `/metrics` route mounting), but that mechanism's own config fields
    /// were already retired in #1149 — see [`ENABLE_METRIC_REPORTING`]'s
    /// doc comment for the full investigation. It must still round-trip
    /// through `config.json` like every other retired field.
    #[test]
    fn issue_1188_enable_metric_reporting_round_trips_through_json_as_documented_no_op() {
        let cfg = Local::load_from_str(r#"{"EnableMetricReporting": true}"#).expect("parses");
        assert!(cfg.enable_metric_reporting);

        let cfg = Local::default_at_version(27);
        assert!(!cfg.enable_metric_reporting);
    }

    /// TDD anchor for issue #1191: `ForceFetchTransactions` parses from
    /// `config.json`, defaults to `false` at every version from its
    /// `version[17]` tag onward, and — unlike the other three fields
    /// triaged by this issue — is a *real* wired field: it feeds
    /// `algo_network::WebsocketNetworkConfig::force_fetch_transactions` in
    /// `bin/algod-rust/src/commands/{participate,relay}.rs`, which already
    /// has full behavioral coverage (`force_fetch_transactions_always_receives_tx`,
    /// `want_tx_gossip_seeded_yes_for_force_fetch_transactions` in
    /// `ws_network.rs`). This test only proves the missing half: the
    /// `config.json` -> `Local` plumbing this issue adds.
    #[test]
    fn issue_1191_force_fetch_transactions_round_trips_through_json() {
        let cfg = Local::load_from_str(r#"{"ForceFetchTransactions": true}"#).expect("parses");
        assert!(cfg.force_fetch_transactions);

        let cfg = Local::default_at_version(17);
        assert!(!cfg.force_fetch_transactions);
        let cfg = Local::default_at_version(27);
        assert!(!cfg.force_fetch_transactions);
    }

    /// TDD anchor for issue #1191: `EnableVerbosedTransactionSyncLogging`/
    /// `TransactionSyncDataExchangeRate`/
    /// `TransactionSyncSignificantMessageThreshold` are formally retired as
    /// documented no-ops — investigated and confirmed dead in go-algorand
    /// v5.0.1-stable itself (no `data/txnsync` package, no adaptive
    /// bandwidth-tracking tx-sync protocol at this pin exists to override).
    /// They must still round-trip through `config.json` like every other
    /// retired field, same pattern as issue #1188's
    /// `EnableMetricReporting` test above.
    #[test]
    fn issue_1191_dead_transaction_sync_fields_round_trip_through_json_as_documented_no_ops() {
        let cfg = Local::load_from_str(
            r#"{
                "EnableVerbosedTransactionSyncLogging": true,
                "TransactionSyncDataExchangeRate": 12345,
                "TransactionSyncSignificantMessageThreshold": 6789
            }"#,
        )
        .expect("parses");
        assert!(cfg.enable_verbosed_transaction_sync_logging);
        assert_eq!(cfg.transaction_sync_data_exchange_rate, 12345);
        assert_eq!(cfg.transaction_sync_significant_message_threshold, 6789);

        let cfg = Local::default_at_version(27);
        assert!(!cfg.enable_verbosed_transaction_sync_logging);
        assert_eq!(cfg.transaction_sync_data_exchange_rate, 0);
        assert_eq!(cfg.transaction_sync_significant_message_threshold, 0);
    }

    /// TDD anchor for issue #1149: `StorageEngine` has no `version[N]` tag
    /// before 28, so an operator on an older-versioned `config.json` who
    /// never set it sees an empty string until migration carries them past
    /// version 28, exactly mirroring go's own behavior for a field whose
    /// first tag is `version[28]`.
    #[test]
    fn storage_engine_migrates_to_sqlite_default_at_version_28() {
        let cfg = Local::load_from_str(r#"{"Version": 20}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.storage_engine, "sqlite");
    }

    /// TDD anchor for issue #1149: `TxPoolSize` migrates through go's three
    /// historical defaults (50 000 pre-version-5, 15 000 from version 5,
    /// 75 000 from version 23) when an operator's `config.json` was never
    /// touched, mirroring [`max_catchpoint_download_duration_migrates_from_2h_to_12h_default`].
    #[test]
    fn tx_pool_size_migrates_through_gos_historical_defaults() {
        let cfg = Local::load_from_str(r#"{"Version": 0, "TxPoolSize": 50000}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.tx_pool_size, 75_000);

        let cfg = Local::load_from_str(r#"{"Version": 5, "TxPoolSize": 15000}"#).expect("parses");
        assert_eq!(cfg.tx_pool_size, 75_000);

        let explicit =
            Local::load_from_str(r#"{"Version": 0, "TxPoolSize": 12345}"#).expect("parses");
        assert_eq!(
            explicit.tx_pool_size, 12345,
            "an explicit non-default override must survive migration"
        );
    }

    /// TDD anchor for issue #1149: `ProposalAssemblyTime` migrates from
    /// version 19's 250ms default to version 23's 500ms default.
    #[test]
    fn proposal_assembly_time_migrates_from_250ms_to_500ms_default() {
        let cfg = Local::load_from_str(r#"{"Version": 19, "ProposalAssemblyTime": 250000000}"#)
            .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.proposal_assembly_time, 500_000_000);
    }

    /// TDD anchor for issue #1149: `VerifiedTranscationsCacheSize` migrates
    /// from version 14's 30 000 default to version 23's 150 000 default.
    #[test]
    fn verified_transcations_cache_size_migrates_from_30000_to_150000_default() {
        let cfg =
            Local::load_from_str(r#"{"Version": 14, "VerifiedTranscationsCacheSize": 30000}"#)
                .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.verified_transcations_cache_size, 150_000);
    }

    /// TDD anchor for issue #953: the hot/cold/per-resource data-dir
    /// override fields must round-trip through `config.json` (partial
    /// overlay — only the fields present in the JSON change; the rest keep
    /// their empty-string default), matching go's `HotDataDir`/
    /// `ColdDataDir`/`TrackerDBDir`/`BlockDBDir`/`CrashDBDir`
    /// (`../go-algorand/config/localTemplate.go:93-122`).
    #[test]
    fn resource_data_dirs_round_trip_through_json() {
        let cfg = Local::load_from_str(
            r#"{
                "HotDataDir": "/data/hot",
                "ColdDataDir": "/data/cold",
                "TrackerDBDir": "/data/hot/tracker",
                "BlockDBDir": "/data/cold/block",
                "CrashDBDir": "/data/hot/crash"
            }"#,
        )
        .expect("parses");
        assert_eq!(cfg.hot_data_dir, "/data/hot");
        assert_eq!(cfg.cold_data_dir, "/data/cold");
        assert_eq!(cfg.tracker_db_dir, "/data/hot/tracker");
        assert_eq!(cfg.block_db_dir, "/data/cold/block");
        assert_eq!(cfg.crash_db_dir, "/data/hot/crash");
        // Fields not present in the JSON keep their empty-string default.
        assert_eq!(cfg.log_file_dir, "");
        assert_eq!(cfg.log_archive_dir, "");
    }

    #[test]
    fn disable_ledger_lru_cache_partial_overlay() {
        let cfg = Local::load_from_str(r#"{"DisableLedgerLRUCache": true}"#).expect("parses");
        assert!(cfg.disable_ledger_lru_cache);
    }

    #[test]
    fn default_at_version_replays_only_tags_up_to_that_version() {
        // Before MaxConnectionsPerIP's first tag (version 3), the field's
        // "default" is the Rust zero value, exactly like Go's untagged
        // zero value.
        let at0 = Local::default_at_version(0);
        assert_eq!(at0.max_connections_per_ip, 0);
        assert_eq!(at0.incoming_connections_limit, -1);
        assert_eq!(at0.gossip_fanout, 4);
        assert_eq!(
            at0.broadcast_connections_limit, 0,
            "BroadcastConnectionsLimit has no tag before version 4"
        );
        assert_eq!(at0.dns_bootstrap_id, "<network>.algorand.network");

        let at3 = Local::default_at_version(3);
        assert_eq!(at3.max_connections_per_ip, 30);

        let at27 = Local::default_at_version(27);
        assert_eq!(at27.max_connections_per_ip, 15);
        assert_eq!(at27.incoming_connections_limit, 2_400);
        assert_eq!(at27.dns_bootstrap_id, "<network>.algorand.network");

        let at28 = Local::default_at_version(28);
        assert_eq!(at28.block_service_mem_cap, 500_000_000);
        assert_eq!(
            at28.dns_bootstrap_id,
            "<network>.algorand.network?backup=<network>.algorand.net&dedup=<name>.algorand-<network>.(network|net)"
        );

        let at34 = Local::default_at_version(34);
        assert_eq!(at34.max_connections_per_ip, 15);
        assert!(!at34.enable_p2p_hybrid_mode);
    }

    /// go: `TestLocal_ConfigInvariant` (`config/config_test.go`) pins a
    /// checked-in `config-v27.json` fixture (a full, byte-for-byte snapshot
    /// of every field that existed by that historical config version) and
    /// asserts it decodes to exactly `GetVersionedDefaultLocalConfig(27)`
    /// -- a regression guard against accidentally changing a shipped
    /// version's compiled-in defaults. Go's decode leaves any field absent
    /// from the JSON at the language zero value (a plain `Local{}` target,
    /// no per-field fallback), which is fine there because the fixture
    /// lists every field that existed at v27.
    ///
    /// `crates/node/algo-config/fixtures/config-v27.json` is that same
    /// go-algorand fixture (`test/testdata/configs/config-v27.json`,
    /// v5.0.0-stable), copied verbatim. algod-rust's `Local` can't be
    /// compared the same whole-struct way: unlike go, a JSON key absent
    /// here falls back to *that field's own latest-version default*
    /// (`#[serde(default = "...")]`, documented on `Local` -- this is what
    /// lets [`Local::load_from_str`]/[`Local::load_from_path`] treat an
    /// unset `config.json` field as "use the current sensible default", not
    /// "zero"), so fields added to `Local` after v27 legitimately decode to
    /// their latest default rather than v27's (correctly zero/untagged)
    /// value when the whole struct is deserialized directly. The fixture
    /// itself only ever lists fields that existed at v27, so the real
    /// go-parity invariant is: for exactly the keys the fixture names, the
    /// parsed value matches [`Local::default_at_version`]`(27)`'s
    /// corresponding field -- checked here key-by-key via each side's JSON
    /// form (phase17 `parity_config_proto_sp.md`, `TestLocal_ConfigInvariant`).
    #[test]
    fn config_v27_fixture_matches_versioned_default() {
        // go's `Local` has fields `algo-config`'s `Local` doesn't port yet
        // (telemetry/debug knobs like `DeadlockDetection`;
        // alternate-pool-implementation knobs like
        // `TxPoolSize`/`TxPoolExponentialIncreaseFactor`; a
        // `NodeExporterPath`/`NodeExporterListenAddress` Prometheus
        // exporter; etc. -- discovered while porting this test, tracked
        // for follow-up rather than fixed here). Comparing the *whole*
        // struct would make this test permanently red on every one of
        // those, so it checks equality only for the fixture keys `Local`
        // actually has a field for -- still a real regression guard for
        // every field that *is* ported, matching this crate's field-by-field
        // audit approach elsewhere (`docs/PHASE16_VALIDATION.md`).
        //
        // Issue #1149 triaged the 34 fields that were here: 4 ported as real
        // fields (`ProposalAssemblyTime`, `TxPoolSize`,
        // `TxPoolExponentialIncreaseFactor`, `VerifiedTranscationsCacheSize`
        // — removed from this list, wired into `algo_pool::PoolConfig`/
        // `PoolLedgerAdapter` at node startup), 15 formally retired as
        // documented no-op `Local` fields following issue #1137's
        // `LogFileDir`/`LogArchiveDir` precedent (see each field's
        // `VersionedDefault` doc comment for the retirement rationale —
        // also removed from this list, since they now round-trip through
        // `config.json` like every other field), and the remaining 15
        // deferred to category-3 follow-up issues (a real `Local` field
        // doesn't exist for them yet, so they stay listed below). Issue
        // #1189 (split from #1149) closed 5 more of those 15:
        // `DisableNetworking` wired into `relay`/`participate`'s network
        // startup (see [`DISABLE_NETWORKING`]); `EnablePingHandler`,
        // `HeartbeatUpdateInterval`, `ParticipationKeysRefreshInterval`, and
        // `PeerConnectionsUpdateInterval` formally retired as documented
        // no-ops (each has no real-behavior consumer even in go-algorand
        // itself, or only feeds the remote-telemetry pipeline #756 already
        // declined to build — see each field's `VersionedDefault` doc
        // comment) — all 5 removed from this list.
        // `NetAddress` is a special case: issue #788 already decided it
        // deliberately has no `Local` field at all (kept as a
        // per-subcommand CLI flag instead — see the module-level doc
        // comment's "Explicitly out of scope" section), so it stays listed
        // here permanently, not as an open gap.
        // Issue #1188 (split from #1149) closed one more: `EnableMetricReporting`
        // formally retired as a documented no-op — it gates go-algorand's
        // external node_exporter reporting loop (already-retired #1149
        // territory), not `/metrics` route mounting or counter population
        // (`EnableRuntimeMetrics`/`EnableNetDevMetrics`, #776) — removed
        // from this list, since it now round-trips through `config.json`
        // like every other field.
        // Issue #1190 (split from #1149) closed three more:
        // `TxBacklogSize`/`TxBacklogReservedCapacityPerPeer`/
        // `EnableTxBacklogRateLimiting` are now wired into
        // `tx_backlog_queue_capacity_from_local`
        // (`bin/algod-rust/src/commands/participate.rs`), reconciled with
        // `RestConfig::async_backlog_size` as documented on
        // [`TX_BACKLOG_SIZE`] — removed from this list.
        // Issue #1191 (split from #1149) closed the last 4: `ForceFetchTransactions`
        // is now wired into `algo_network::WebsocketNetworkConfig::force_fetch_transactions`
        // (see [`FORCE_FETCH_TRANSACTIONS`]); `EnableVerbosedTransactionSyncLogging`/
        // `TransactionSyncDataExchangeRate`/`TransactionSyncSignificantMessageThreshold`
        // formally retired as documented no-ops (investigated and confirmed
        // dead in go-algorand v5.0.1-stable itself — see each field's
        // `VersionedDefault` doc comment) — all 4 removed from this list.
        // Issue #1187 closed the last 2: `EnableAccountUpdatesStats`/
        // `AccountUpdatesStatsInterval` are now wired into
        // `SqliteLedger::configure_account_updates_stats` (see
        // [`ENABLE_ACCOUNT_UPDATES_STATS`]/[`ACCOUNT_UPDATES_STATS_INTERVAL`])
        // — removed from this list, leaving only the permanent `NetAddress`
        // special case below.
        const NOT_YET_PORTED: &[&str] = &["NetAddress"];

        let fixture_text = include_str!("../fixtures/config-v27.json");
        let fixture_value: serde_json::Value =
            serde_json::from_str(fixture_text).expect("config-v27.json fixture must parse");
        let fixture_map = fixture_value.as_object().expect("fixture is a JSON object");
        assert!(
            !fixture_map.is_empty(),
            "fixture must actually list fields to make this test meaningful"
        );

        let expected_value = serde_json::to_value(Local::default_at_version(27))
            .expect("Local::default_at_version(27) must serialize");
        let expected_map = expected_value
            .as_object()
            .expect("serialized Local is a JSON object");

        let mut fields_checked = 0usize;
        for (key, fixture_field_value) in fixture_map {
            if NOT_YET_PORTED.contains(&key.as_str()) {
                continue;
            }
            let expected_field_value = expected_map
                .get(key)
                .unwrap_or_else(|| panic!("Local has no field for fixture key {key:?}"));
            assert_eq!(
                fixture_field_value, expected_field_value,
                "field {key:?}: fixture value {fixture_field_value:?} != \
                 default_at_version(27) value {expected_field_value:?}"
            );
            fields_checked += 1;
        }
        assert_eq!(
            fields_checked,
            fixture_map.len() - NOT_YET_PORTED.len(),
            "every not-yet-ported field must actually appear in the fixture, \
             so this exclusion list can't silently grow stale"
        );
    }

    // --- Partial JSON overlay ------------------------------------------

    #[test]
    fn empty_json_object_loads_every_field_at_its_versioned_default() {
        let cfg = Local::load_from_str("{}").expect("empty object parses");
        // No "Version" key => go's explicit reset to 0, then migrate()
        // walks it all the way forward, landing on the same values as
        // Local::default() (nothing was ever an explicit override).
        assert_eq!(cfg, Local::default());
    }

    #[test]
    fn json_partial_overlay_only_overrides_present_fields() {
        let cfg = Local::load_from_str(r#"{"EnableP2P": true}"#).expect("partial object parses");
        assert!(cfg.enable_p2p);
        // Everything else present in the file? No — verify it still
        // carries its versioned default, not some zeroed/garbage value.
        assert_eq!(cfg.max_connections_per_ip, 8);
        assert_eq!(cfg.incoming_connections_limit, 2_400);
        assert!(!cfg.enable_p2p_hybrid_mode);
        assert!(!cfg.p2p_persist_peer_id);
        assert_eq!(cfg.broadcast_connections_limit, -1);
    }

    #[test]
    fn string_field_partial_overlay_only_overrides_present_field() {
        let cfg = Local::load_from_str(r#"{"TLSCertFile": "/etc/algod/cert.pem"}"#)
            .expect("partial object parses");
        assert_eq!(cfg.tls_cert_file, "/etc/algod/cert.pem");
        // TLSKeyFile untouched — still its versioned default (empty).
        assert_eq!(cfg.tls_key_file, "");
    }

    // --- Version migration: the core TDD target of this issue ----------

    #[test]
    fn field_still_at_old_default_advances_to_new_default_across_multiple_boundaries() {
        // A config.json written by an old algod-rust build: explicit
        // Version 1, IncomingConnectionsLimit left at version 1's own
        // default (10_000) — i.e. never touched by the operator.
        let cfg = Local::load_from_str(r#"{"Version": 1, "IncomingConnectionsLimit": 10000}"#)
            .expect("parses");
        // migrate() must walk it through the 17 and 27 boundaries to the
        // latest default (2_400), NOT leave it at 10_000.
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.incoming_connections_limit, 2_400);
    }

    #[test]
    fn field_explicitly_overridden_away_from_default_is_never_clobbered() {
        // Same starting version, but the operator explicitly chose 50_000
        // — nowhere close to any version's default.
        let cfg = Local::load_from_str(r#"{"Version": 1, "IncomingConnectionsLimit": 50000}"#)
            .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(
            cfg.incoming_connections_limit, 50_000,
            "an explicit non-default override must survive every future version's migration"
        );
    }

    #[test]
    fn field_at_default_that_happens_to_match_a_later_versions_default_still_advances() {
        // Starting at version 26 (just before MaxConnectionsPerIP's 27
        // boundary), with the field explicitly present at version 27's
        // pre-27 default (30, from the version-3 tag) — i.e. unmodified.
        let cfg =
            Local::load_from_str(r#"{"Version": 26, "MaxConnectionsPerIP": 30}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        // Must walk through 27 (-> 15) and 35 (-> 8), landing on 8, not
        // getting stuck at 30 or stopping at the intermediate 15.
        assert_eq!(cfg.max_connections_per_ip, 8);
    }

    #[test]
    fn missing_version_key_is_treated_as_version_zero() {
        // No "Version" key at all (predates versioning entirely) with
        // IncomingConnectionsLimit at version 0's default (-1).
        let cfg = Local::load_from_str(r#"{"IncomingConnectionsLimit": -1}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.incoming_connections_limit, 2_400);
    }

    #[test]
    fn version_newer_than_latest_known_is_rejected_not_panicked() {
        let err = Local::load_from_str(r#"{"Version": 999999}"#).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::VersionTooNew {
                found: 999_999,
                latest: LATEST_VERSION
            }
        ));
    }

    #[test]
    fn string_field_migration_preserves_explicit_override() {
        // DNSBootstrapID explicitly set to something other than any
        // version's default must never be clobbered by migrate().
        let cfg = Local::load_from_str(r#"{"Version": 0, "DNSBootstrapID": "custom.example.net"}"#)
            .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.dns_bootstrap_id, "custom.example.net");
    }

    #[test]
    fn string_field_migration_advances_when_left_at_old_default() {
        // DNSBootstrapID left at version 0's default must advance to
        // version 28's template across the migration.
        let cfg = Local::load_from_str(
            r#"{"Version": 0, "DNSBootstrapID": "<network>.algorand.network"}"#,
        )
        .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(
            cfg.dns_bootstrap_id,
            "<network>.algorand.network?backup=<network>.algorand.net&dedup=<name>.algorand-<network>.(network|net)"
        );
    }

    // --- File loading ----------------------------------------------------

    #[test]
    fn missing_config_json_in_data_dir_returns_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "algo-config-test-missing-{}-{}",
            std::process::id(),
            line!()
        ));
        // Deliberately do not create `dir` or any file in it.
        let cfg = Local::load_from_data_dir(&dir).expect("missing file is not an error");
        assert_eq!(cfg, Local::default());
    }

    #[test]
    fn malformed_config_json_is_a_parse_error_not_a_panic() {
        let dir = std::env::temp_dir().join(format!(
            "algo-config-test-malformed-{}-{}",
            std::process::id(),
            line!()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CONFIG_FILENAME), b"not json").unwrap();
        let err = Local::load_from_data_dir(&dir).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_config_json_round_trips_through_data_dir() {
        let dir = std::env::temp_dir().join(format!(
            "algo-config-test-roundtrip-{}-{}",
            std::process::id(),
            line!()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(CONFIG_FILENAME),
            r#"{"Version": 30, "EnableP2P": true, "MaxConnectionsPerIP": 15}"#,
        )
        .unwrap();
        let cfg = Local::load_from_data_dir(&dir).expect("loads");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert!(cfg.enable_p2p);
        // MaxConnectionsPerIP=15 matches version 27's own default, which
        // is what an unmodified field would read at version 30 — so it
        // must still advance to the version-35 default (8).
        assert_eq!(cfg.max_connections_per_ip, 8);
        let _ = fs::remove_dir_all(&dir);
    }

    // --- Minimized save ----------------------------------------------------

    #[test]
    fn save_non_default_only_includes_version_and_overridden_fields() {
        let cfg = Local {
            enable_p2p: true,
            ..Local::default()
        };
        let json = cfg.to_json_minimized().expect("serializes");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(
            obj.get("Version").and_then(|v| v.as_u64()),
            Some(LATEST_VERSION as u64)
        );
        assert_eq!(obj.get("EnableP2P").and_then(|v| v.as_bool()), Some(true));
        // Every other field is at its default, so must be omitted.
        assert!(!obj.contains_key("MaxConnectionsPerIP"));
        assert!(!obj.contains_key("IncomingConnectionsLimit"));
        assert!(!obj.contains_key("EnableP2PHybridMode"));
        assert!(!obj.contains_key("P2PPersistPeerID"));
        assert!(!obj.contains_key("TLSCertFile"));
        assert!(!obj.contains_key("BroadcastConnectionsLimit"));
    }

    #[test]
    fn save_non_default_round_trips_back_to_the_same_config() {
        let cfg = Local {
            max_connections_per_ip: 42,
            tls_cert_file: "/etc/algod/cert.pem".to_string(),
            ..Local::default()
        };
        let json = cfg.to_json_minimized().expect("serializes");
        let reloaded = Local::load_from_str(&json).expect("parses back");
        assert_eq!(reloaded, cfg);
    }

    #[test]
    fn default_config_minimizes_to_just_version() {
        let json = Local::default().to_json_minimized().expect("serializes");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.len(), 1);
        assert!(obj.contains_key("Version"));
    }

    // --- Logging / telemetry / profiling fields (issue #756) ---------------

    #[test]
    fn base_logger_debug_level_migrates_from_1_to_4_default() {
        // Left at version 0's own default (1 = Fatal), never touched by the
        // operator, must advance to version 1's default (4 = Info).
        let cfg =
            Local::load_from_str(r#"{"Version": 0, "BaseLoggerDebugLevel": 1}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.base_logger_debug_level, 4);
    }

    #[test]
    fn base_logger_debug_level_explicit_override_survives_migration() {
        let cfg =
            Local::load_from_str(r#"{"Version": 0, "BaseLoggerDebugLevel": 5}"#).expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(
            cfg.base_logger_debug_level, 5,
            "an explicit non-default override must survive migration"
        );
    }

    #[test]
    fn base_logger_debug_level_to_filter_directive_covers_gos_full_range() {
        assert_eq!(base_logger_debug_level_to_filter_directive(0), "error"); // Panic
        assert_eq!(base_logger_debug_level_to_filter_directive(1), "error"); // Fatal
        assert_eq!(base_logger_debug_level_to_filter_directive(2), "error"); // Error
        assert_eq!(base_logger_debug_level_to_filter_directive(3), "warn"); // Warn
        assert_eq!(base_logger_debug_level_to_filter_directive(4), "info"); // Info
        assert_eq!(base_logger_debug_level_to_filter_directive(5), "debug"); // Debug
        assert_eq!(
            base_logger_debug_level_to_filter_directive(99),
            "debug",
            "out-of-range levels fall back to the most verbose directive, not a panic"
        );
    }

    #[test]
    fn cadaver_size_target_migrates_from_1gib_to_disabled_default() {
        // Left at version 0's own default (1 GiB), never touched by the
        // operator, must advance to version 24's default (0 = disabled).
        let cfg = Local::load_from_str(r#"{"Version": 0, "CadaverSizeTarget": 1073741824}"#)
            .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(cfg.cadaver_size_target, 0);
    }

    #[test]
    fn cadaver_size_target_explicit_override_survives_migration() {
        let cfg = Local::load_from_str(r#"{"Version": 0, "CadaverSizeTarget": 209715200}"#)
            .expect("parses");
        assert_eq!(cfg.version, LATEST_VERSION);
        assert_eq!(
            cfg.cadaver_size_target, 209_715_200,
            "an explicit non-default override must survive migration"
        );
    }

    #[test]
    fn cadaver_directory_round_trips_through_json() {
        let cfg = Local::load_from_str(r#"{"CadaverDirectory": "/data/cadaver"}"#).expect("parses");
        assert_eq!(cfg.cadaver_directory, "/data/cadaver");
    }

    #[test]
    fn telemetry_to_log_defaults_true_and_round_trips() {
        assert!(Local::default().telemetry_to_log);
        // Pin `Version` at LATEST_VERSION so migration is a no-op: an
        // override to `false` (this field's pre-tag zero value) written at
        // an earlier version would be indistinguishable from "never set"
        // and get advanced back to the post-tag `true` default by
        // `migrate_field` -- exactly mirroring go's own
        // `reflect.DeepEqual`-based ambiguity for a bool field whose
        // explicit override equals its untagged zero value. Only
        // migration-preservation tests need to exercise that boundary
        // (see `field_explicitly_overridden_away_from_default_is_never_clobbered`);
        // this test is just pinning the plain JSON round-trip.
        let cfg =
            Local::load_from_str(r#"{"Version": 35, "TelemetryToLog": false}"#).expect("parses");
        assert!(!cfg.telemetry_to_log);
    }

    #[test]
    fn log_rotation_fields_round_trip_through_json() {
        let cfg = Local::load_from_str(
            r#"{"LogSizeLimit": 500000, "LogArchiveName": "custom.archive.log", "LogArchiveMaxAge": "168h"}"#,
        )
        .expect("parses");
        assert_eq!(cfg.log_size_limit, 500_000);
        assert_eq!(cfg.log_archive_name, "custom.archive.log");
        assert_eq!(cfg.log_archive_max_age, "168h");
        // Defaults match go's `local_defaults.go`.
        let default_cfg = Local::default();
        assert_eq!(default_cfg.log_size_limit, 1_073_741_824);
        assert_eq!(default_cfg.log_archive_name, "node.archive.log");
        assert_eq!(default_cfg.log_archive_max_age, "");
    }

    #[test]
    fn enable_profiler_round_trip() {
        assert!(!Local::default().enable_profiler);
        let cfg = Local::load_from_str(r#"{"EnableProfiler": true}"#).expect("parses");
        assert!(cfg.enable_profiler);
    }

    #[test]
    fn enable_top_accounts_reporting_round_trip_default_false() {
        assert!(!Local::default().enable_top_accounts_reporting);
        let cfg = Local::load_from_str(r#"{"EnableTopAccountsReporting": true}"#).expect("parses");
        assert!(cfg.enable_top_accounts_reporting);
    }

    /// Issue #1189: `PeerConnectionsUpdateInterval`/`HeartbeatUpdateInterval`/
    /// `ParticipationKeysRefreshInterval`/`EnablePingHandler` are documented
    /// no-ops (no algod-rust behavior reads them), but they have real
    /// `Local` fields that must actually round-trip a non-default operator
    /// override through `config.json` -- proving they're modeled, not
    /// silently swallowed.
    #[test]
    fn telemetry_only_no_op_fields_still_round_trip() {
        // `"Version": LATEST_VERSION` avoids `migrate()`'s well-known
        // trample edge case (documented on `migrate_field`): an explicit
        // override that happens to equal a field's *pre-tag* default (here,
        // `EnablePingHandler: false` matches `bool::default()` before its
        // v6 tag applies) is indistinguishable from "never touched" and
        // would otherwise get silently advanced forward during migration —
        // exactly mirroring go's own `migrate()` behavior, not a bug in
        // this test.
        let cfg = Local::load_from_str(&format!(
            r#"{{"Version": {LATEST_VERSION}, "PeerConnectionsUpdateInterval": 60, "HeartbeatUpdateInterval": 30, "ParticipationKeysRefreshInterval": 5000000000, "EnablePingHandler": false}}"#
        ))
        .expect("parses");
        assert_eq!(cfg.peer_connections_update_interval, 60);
        assert_eq!(cfg.heartbeat_update_interval, 30);
        assert_eq!(cfg.participation_keys_refresh_interval, 5_000_000_000);
        assert!(!cfg.enable_ping_handler);

        let json = cfg.to_json_full().expect("serializes");
        let round_tripped = Local::load_from_str(&json).expect("re-parses");
        assert_eq!(cfg, round_tripped);
    }

    /// Issue #1189: default values at each field's own version boundary
    /// match go's `local_defaults.go` exactly.
    #[test]
    fn telemetry_only_no_op_fields_default_at_version() {
        assert_eq!(PEER_CONNECTIONS_UPDATE_INTERVAL.at(LATEST_VERSION), 3_600);
        assert_eq!(HEARTBEAT_UPDATE_INTERVAL.at(LATEST_VERSION), 600);
        assert_eq!(
            PARTICIPATION_KEYS_REFRESH_INTERVAL.at(LATEST_VERSION),
            60_000_000_000
        );
        assert!(ENABLE_PING_HANDLER.at(LATEST_VERSION));
    }

    // -----------------------------------------------------------------
    // Issue #770: `stores_catchpoints`/`tracks_catchpoints` mode
    // resolution, mirroring go's `config_test.go`
    // `TestStoresCatchpoints`/`TestTracksCatchpointsWithoutStoring`.
    // -----------------------------------------------------------------

    /// `CatchpointInterval == 0` disables catchpoint generation
    /// regardless of `CatchpointTracking` or `Archival` -- go's
    /// `cfg.CatchpointInterval <= 0` short-circuit.
    #[test]
    fn stores_catchpoints_false_when_interval_is_zero() {
        for tracking in [
            CATCHPOINT_TRACKING_MODE_UNTRACKED,
            CATCHPOINT_TRACKING_MODE_AUTOMATIC,
            CATCHPOINT_TRACKING_MODE_TRACKED,
            CATCHPOINT_TRACKING_MODE_STORED,
        ] {
            let cfg = Local {
                catchpoint_interval: 0,
                catchpoint_tracking: tracking,
                archival: true,
                ..Local::default()
            };
            assert!(
                !cfg.stores_catchpoints(),
                "tracking={tracking} must not store when interval is 0"
            );
        }
    }

    /// `CatchpointTrackingModeUntracked` (-1) never stores, even on an
    /// archival node with a positive interval.
    #[test]
    fn stores_catchpoints_false_for_untracked_mode() {
        let cfg = Local {
            catchpoint_interval: 10_000,
            catchpoint_tracking: CATCHPOINT_TRACKING_MODE_UNTRACKED,
            archival: true,
            ..Local::default()
        };
        assert!(!cfg.stores_catchpoints());
    }

    /// `CatchpointTrackingModeStored` (2) always stores when interval > 0,
    /// regardless of `Archival`.
    #[test]
    fn stores_catchpoints_true_for_stored_mode_regardless_of_archival() {
        for archival in [false, true] {
            let cfg = Local {
                catchpoint_interval: 10_000,
                catchpoint_tracking: CATCHPOINT_TRACKING_MODE_STORED,
                archival,
                ..Local::default()
            };
            assert!(
                cfg.stores_catchpoints(),
                "Stored mode must store regardless of archival={archival}"
            );
        }
    }

    /// `CatchpointTrackingModeAutomatic` (0, the default) and
    /// `CatchpointTrackingModeTracked` (1) both gate on `Archival`: store
    /// only when the node is archival.
    #[test]
    fn stores_catchpoints_automatic_and_tracked_modes_gate_on_archival() {
        for tracking in [
            CATCHPOINT_TRACKING_MODE_AUTOMATIC,
            CATCHPOINT_TRACKING_MODE_TRACKED,
        ] {
            let non_archival = Local {
                catchpoint_interval: 10_000,
                catchpoint_tracking: tracking,
                archival: false,
                ..Local::default()
            };
            assert!(
                !non_archival.stores_catchpoints(),
                "tracking={tracking} on a non-archival node must not store"
            );

            let archival = Local {
                catchpoint_interval: 10_000,
                catchpoint_tracking: tracking,
                archival: true,
                ..Local::default()
            };
            assert!(
                archival.stores_catchpoints(),
                "tracking={tracking} on an archival node must store"
            );
        }
    }

    /// A stock default config (`CatchpointTracking = 0`, `Archival =
    /// false`, `CatchpointInterval = 10_000`) must NOT auto-generate
    /// catchpoints -- exactly matching a stock non-archival go-algorand
    /// node, even though `CatchpointInterval` is positive.
    #[test]
    fn stores_catchpoints_false_for_stock_default_config() {
        assert!(!Local::default().stores_catchpoints());
    }

    /// An unrecognized `CatchpointTracking` value falls through to the
    /// same archival-gated behavior as Automatic/Tracked -- go's `switch`
    /// has a `default: fallthrough` case into exactly that arm.
    #[test]
    fn stores_catchpoints_unrecognized_tracking_value_falls_through_to_archival_gate() {
        let non_archival = Local {
            catchpoint_interval: 10_000,
            catchpoint_tracking: 99,
            archival: false,
            ..Local::default()
        };
        assert!(!non_archival.stores_catchpoints());

        let archival = Local {
            catchpoint_interval: 10_000,
            catchpoint_tracking: 99,
            archival: true,
            ..Local::default()
        };
        assert!(archival.stores_catchpoints());
    }

    /// `tracks_catchpoints` is a superset of `stores_catchpoints`: Tracked
    /// mode on a non-archival node tracks without storing.
    #[test]
    fn tracks_catchpoints_true_for_tracked_mode_without_storing() {
        let cfg = Local {
            catchpoint_interval: 10_000,
            catchpoint_tracking: CATCHPOINT_TRACKING_MODE_TRACKED,
            archival: false,
            ..Local::default()
        };
        assert!(!cfg.stores_catchpoints());
        assert!(cfg.tracks_catchpoints());
    }

    /// `tracks_catchpoints` is false when neither storing nor Tracked mode
    /// applies.
    #[test]
    fn tracks_catchpoints_false_when_untracked() {
        let cfg = Local {
            catchpoint_interval: 10_000,
            catchpoint_tracking: CATCHPOINT_TRACKING_MODE_UNTRACKED,
            archival: false,
            ..Local::default()
        };
        assert!(!cfg.tracks_catchpoints());
    }

    // --- `gossip_fanout_for_listen_server` (issue #788) --------------------
    //
    // Go: `enrichNetworkingConfig` (`config/config.go:170-179`) substitutes
    // `defaultRelayGossipFanout` (8) for a listen-server node's
    // `GossipFanout` unless the operator already overrode it away from the
    // ordinary default (4).

    /// A default (un-overridden) `GossipFanout` gets bumped to go's
    /// `defaultRelayGossipFanout` (8) for a node known to be a listen
    /// server.
    #[test]
    fn gossip_fanout_for_listen_server_bumps_default_to_relay_fanout() {
        let cfg = Local::default();
        assert_eq!(cfg.gossip_fanout, 4, "precondition: ordinary default is 4");
        assert_eq!(cfg.gossip_fanout_for_listen_server(), 8);
    }

    /// An operator-overridden `GossipFanout` (anything other than the
    /// ordinary default) is left untouched — go's equality check against
    /// `defaultLocal.GossipFanout` is the only gate, not "always bump".
    #[test]
    fn gossip_fanout_for_listen_server_preserves_explicit_override() {
        let cfg = Local {
            gossip_fanout: 20,
            ..Local::default()
        };
        assert_eq!(cfg.gossip_fanout_for_listen_server(), 20);

        // An explicit override *equal to go's relay default* is also just
        // preserved, not doubled or re-derived — it already reads 8.
        let cfg_already_eight = Local {
            gossip_fanout: 8,
            ..Local::default()
        };
        assert_eq!(cfg_already_eight.gossip_fanout_for_listen_server(), 8);
    }

    /// An explicit override of exactly `0` (or negative, which go's `int`
    /// field permits round-tripping through JSON) is still "explicit" —
    /// it must not be confused with "unset" and silently bumped.
    #[test]
    fn gossip_fanout_for_listen_server_preserves_explicit_zero_override() {
        let cfg = Local {
            gossip_fanout: 0,
            ..Local::default()
        };
        assert_eq!(cfg.gossip_fanout_for_listen_server(), 0);
    }

    // --- IsListenServer/IsHybridServer state matrix (issue #949) ----------
    //
    // Every row below is a direct transcription of go's boolean tables in
    // `config/localTemplate.go:778-798` (`IsWsListenServer`/
    // `IsP2PListenServer`/`IsListenServer`/`IsHybridServer`), enumerating
    // every combination of (enable_p2p, enable_p2p_hybrid_mode, net_address
    // set?, p2p_net_address set?).

    fn cfg_with_p2p(enable_p2p: bool, enable_p2p_hybrid_mode: bool) -> Local {
        Local {
            enable_p2p,
            enable_p2p_hybrid_mode,
            ..Local::default()
        }
    }

    #[test]
    fn is_ws_listen_server_matrix() {
        // Plain WS mode (no P2P at all): listening iff NetAddress is set.
        let ws_only = cfg_with_p2p(false, false);
        assert!(!ws_only.is_ws_listen_server(None));
        assert!(!ws_only.is_ws_listen_server(Some("")));
        assert!(ws_only.is_ws_listen_server(Some(":4160")));

        // Pure P2P mode (EnableP2P, not hybrid): WS listener never runs,
        // regardless of NetAddress.
        let p2p_only = cfg_with_p2p(true, false);
        assert!(!p2p_only.is_ws_listen_server(Some(":4160")));
        assert!(!p2p_only.is_ws_listen_server(None));

        // Hybrid mode: EnableP2PHybridMode overrides EnableP2P, so the WS
        // listener runs again whenever NetAddress is set.
        let hybrid = cfg_with_p2p(true, true);
        assert!(hybrid.is_ws_listen_server(Some(":4160")));
        assert!(!hybrid.is_ws_listen_server(None));
    }

    #[test]
    fn is_p2p_listen_server_matrix() {
        // Plain WS mode: P2P listener never runs.
        let ws_only = cfg_with_p2p(false, false);
        assert!(!ws_only.is_p2p_listen_server(Some(":4160"), Some(":4190")));

        // Pure P2P mode: listening iff NetAddress (go's dual-purpose field,
        // `net_address` here) is set — the hybrid address is irrelevant.
        let p2p_only = cfg_with_p2p(true, false);
        assert!(p2p_only.is_p2p_listen_server(Some(":4160"), None));
        assert!(!p2p_only.is_p2p_listen_server(None, None));
        assert!(!p2p_only.is_p2p_listen_server(None, Some(":4190")));

        // Hybrid mode: listening iff P2PHybridNetAddress is set — NetAddress
        // is irrelevant here (it gates the WS side instead).
        let hybrid = cfg_with_p2p(true, true);
        assert!(hybrid.is_p2p_listen_server(None, Some(":4190")));
        assert!(!hybrid.is_p2p_listen_server(Some(":4160"), None));
    }

    #[test]
    fn is_listen_server_is_the_or_of_ws_and_p2p() {
        // Hybrid mode with only the WS address set: still a listen server
        // (via the WS side), even though the P2P side is not.
        let hybrid = cfg_with_p2p(true, true);
        assert!(hybrid.is_listen_server(Some(":4160"), None));
        assert!(hybrid.is_listen_server(None, Some(":4190")));
        assert!(!hybrid.is_listen_server(None, None));

        // Non-hybrid, non-P2P, no address at all: not a listen server.
        let ws_only = cfg_with_p2p(false, false);
        assert!(!ws_only.is_listen_server(None, None));
    }

    #[test]
    fn is_hybrid_server_requires_both_addresses_and_the_mode_flag() {
        let hybrid = cfg_with_p2p(true, true);
        assert!(hybrid.is_hybrid_server(Some(":4160"), Some(":4190")));
        assert!(!hybrid.is_hybrid_server(Some(":4160"), None));
        assert!(!hybrid.is_hybrid_server(None, Some(":4190")));
        assert!(!hybrid.is_hybrid_server(None, None));

        // Both addresses set, but hybrid mode itself is off: not a hybrid
        // server (this would be `P2pOnly`'s `NetAddress`, unrelated to the
        // WS side).
        let p2p_only = cfg_with_p2p(true, false);
        assert!(!p2p_only.is_hybrid_server(Some(":4160"), Some(":4190")));
    }

    // --- ValidateP2PHybridConfig (issue #949) ------------------------------

    #[test]
    fn validate_p2p_hybrid_config_ok_when_hybrid_mode_off() {
        let cfg = cfg_with_p2p(false, false);
        // Mismatched addresses would be an error in hybrid mode, but hybrid
        // mode isn't even on, so this must pass.
        assert!(cfg.validate_p2p_hybrid_config(Some(":4160"), None).is_ok());
    }

    #[test]
    fn validate_p2p_hybrid_config_ok_when_both_addresses_and_public_address_set() {
        let cfg = Local {
            public_address: "node.example.com:4160".to_string(),
            ..cfg_with_p2p(true, true)
        };
        assert!(cfg
            .validate_p2p_hybrid_config(Some(":4160"), Some(":4190"))
            .is_ok());
    }

    #[test]
    fn validate_p2p_hybrid_config_ok_when_both_addresses_unset() {
        // Hybrid mode configured but neither address given yet: go
        // considers this valid too (both "set or unset").
        let cfg = cfg_with_p2p(true, true);
        assert!(cfg.validate_p2p_hybrid_config(None, None).is_ok());
    }

    #[test]
    fn validate_p2p_hybrid_config_rejects_net_address_without_p2p_address() {
        let cfg = Local {
            public_address: "node.example.com:4160".to_string(),
            ..cfg_with_p2p(true, true)
        };
        assert_eq!(
            cfg.validate_p2p_hybrid_config(Some(":4160"), None),
            Err(P2PHybridConfigError::MismatchedAddresses)
        );
    }

    #[test]
    fn validate_p2p_hybrid_config_rejects_p2p_address_without_net_address() {
        let cfg = Local {
            public_address: "node.example.com:4160".to_string(),
            ..cfg_with_p2p(true, true)
        };
        assert_eq!(
            cfg.validate_p2p_hybrid_config(None, Some(":4190")),
            Err(P2PHybridConfigError::MismatchedAddresses)
        );
    }

    #[test]
    fn validate_p2p_hybrid_config_rejects_missing_public_address() {
        let cfg = cfg_with_p2p(true, true); // public_address defaults to ""
        assert_eq!(
            cfg.validate_p2p_hybrid_config(Some(":4160"), Some(":4190")),
            Err(P2PHybridConfigError::MissingPublicAddress)
        );
    }

    /// go v5.1.1's `Local.AdjustConnectionLimits` on the go-generated rows
    /// (`tools/config-adjust-oracle`, `tests/fixtures/adjust_connection_limits.jsonl`):
    /// every combination of required/max descriptors (including deltas above
    /// `i64::MAX`, where v5.0's int conversion wrapped), REST limits, incoming
    /// limits (negative, huge) and listen modes.
    #[test]
    fn adjust_connection_limits_matches_go_on_every_oracle_row() {
        const ROWS: &str = include_str!("../tests/fixtures/adjust_connection_limits.jsonl");
        let u =
            |v: &serde_json::Value, k: &str| v[k].as_u64().unwrap_or_else(|| panic!("{k}: {v}"));
        let i =
            |v: &serde_json::Value, k: &str| v[k].as_i64().unwrap_or_else(|| panic!("{k}: {v}"));
        let mut n = 0;
        for line in ROWS.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let mut cfg = Local {
                enable_p2p: row["enable_p2p"].as_bool().unwrap(),
                enable_p2p_hybrid_mode: row["hybrid"].as_bool().unwrap(),
                rest_connections_soft_limit: u(&row, "soft"),
                rest_connections_hard_limit: u(&row, "hard"),
                incoming_connections_limit: i(&row, "incoming"),
                p2p_hybrid_incoming_connections_limit: i(&row, "p2p_incoming"),
                ..Local::default()
            };
            let net = row["net"].as_str().unwrap();
            let p2p_net = row["p2p_net"].as_str().unwrap();
            let updated = cfg.adjust_connection_limits(
                u(&row, "required"),
                u(&row, "max"),
                Some(net),
                Some(p2p_net),
            );
            assert_eq!(updated, row["updated"].as_bool().unwrap(), "{row}");
            assert_eq!(
                cfg.rest_connections_soft_limit,
                u(&row, "soft_out"),
                "{row}"
            );
            assert_eq!(
                cfg.rest_connections_hard_limit,
                u(&row, "hard_out"),
                "{row}"
            );
            assert_eq!(
                cfg.incoming_connections_limit,
                i(&row, "incoming_out"),
                "{row}"
            );
            assert_eq!(
                cfg.p2p_hybrid_incoming_connections_limit,
                i(&row, "p2p_incoming_out"),
                "{row}"
            );
            n += 1;
        }
        assert!(n > 3000, "only {n} oracle rows");
    }

    // --- AdjustConnectionLimits (issue #949) --------------------------------
    //
    // Ported verbatim from go's `TestLocal_RecalculateConnectionLimits`
    // (`config/config_test.go:736`) — same rows, same expected outputs — so
    // any future edit to `adjust_connection_limits` that silently diverges
    // from go's FD-pressure rebalancing algorithm fails this test, not just
    // a freshly invented one.
    #[test]
    fn adjust_connection_limits_matches_go_table() {
        struct Case {
            max_fds: u64,
            reserved: u64,
            rest_soft_in: u64,
            rest_hard_in: u64,
            incoming_in: i64,
            p2p_incoming_in: i64,
            updated: bool,
            rest_soft_exp: u64,
            rest_hard_exp: u64,
            incoming_exp: i64,
            p2p_incoming_exp: i64,
        }

        let cases = [
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 20,
                rest_hard_in: 40,
                incoming_in: 50,
                p2p_incoming_in: 0,
                updated: false,
                rest_soft_exp: 20,
                rest_hard_exp: 40,
                incoming_exp: 50,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 20,
                rest_hard_in: 50,
                incoming_in: 50,
                p2p_incoming_in: 0,
                updated: true,
                rest_soft_exp: 20,
                rest_hard_exp: 40,
                incoming_exp: 50,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 25,
                rest_hard_in: 50,
                incoming_in: 50,
                p2p_incoming_in: 0,
                updated: true,
                rest_soft_exp: 25,
                rest_hard_exp: 40,
                incoming_exp: 50,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 25,
                rest_hard_in: 50,
                incoming_in: 50,
                p2p_incoming_in: 50,
                updated: true,
                rest_soft_exp: 10,
                rest_hard_exp: 10,
                incoming_exp: 40,
                p2p_incoming_exp: 40,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 50,
                rest_hard_in: 50,
                incoming_in: 50,
                p2p_incoming_in: 0,
                updated: true,
                rest_soft_exp: 40,
                rest_hard_exp: 40,
                incoming_exp: 50,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 50,
                rest_hard_in: 50,
                incoming_in: 40,
                p2p_incoming_in: 10,
                updated: true,
                rest_soft_exp: 40,
                rest_hard_exp: 40,
                incoming_exp: 40,
                p2p_incoming_exp: 10,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 9,
                rest_hard_in: 19,
                incoming_in: 81,
                p2p_incoming_in: 0,
                updated: true,
                rest_soft_exp: 9,
                rest_hard_exp: 10,
                incoming_exp: 80,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 10,
                rest_soft_in: 9,
                rest_hard_in: 19,
                incoming_in: 41,
                p2p_incoming_in: 41,
                updated: true,
                rest_soft_exp: 9,
                rest_hard_exp: 10,
                incoming_exp: 40,
                p2p_incoming_exp: 40,
            },
            Case {
                max_fds: 100,
                reserved: 90,
                rest_soft_in: 10,
                rest_hard_in: 30,
                incoming_in: 40,
                p2p_incoming_in: 0,
                updated: true,
                rest_soft_exp: 10,
                rest_hard_exp: 10,
                incoming_exp: 0,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 90,
                rest_soft_in: 10,
                rest_hard_in: 30,
                incoming_in: 40,
                p2p_incoming_in: 40,
                updated: true,
                rest_soft_exp: 10,
                rest_hard_exp: 10,
                incoming_exp: 0,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 100,
                reserved: 90,
                rest_soft_in: 10,
                rest_hard_in: 30,
                incoming_in: 50,
                p2p_incoming_in: 40,
                updated: true,
                rest_soft_exp: 10,
                rest_hard_exp: 10,
                incoming_exp: 0,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 4096,
                reserved: 256,
                rest_soft_in: 1024,
                rest_hard_in: 2048,
                incoming_in: 2400,
                p2p_incoming_in: 0,
                updated: true,
                rest_soft_exp: 1024,
                rest_hard_exp: 1440,
                incoming_exp: 2400,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 5000,
                reserved: 256,
                rest_soft_in: 1024,
                rest_hard_in: 2048,
                incoming_in: 2400,
                p2p_incoming_in: 0,
                updated: false,
                rest_soft_exp: 1024,
                rest_hard_exp: 2048,
                incoming_exp: 2400,
                p2p_incoming_exp: 0,
            },
            Case {
                max_fds: 4096,
                reserved: 256,
                rest_soft_in: 1024,
                rest_hard_in: 2048,
                incoming_in: 2400,
                p2p_incoming_in: 1200,
                updated: true,
                rest_soft_exp: 240,
                rest_hard_exp: 240,
                incoming_exp: 2400,
                p2p_incoming_exp: 1200,
            },
            Case {
                max_fds: 6000,
                reserved: 256,
                rest_soft_in: 1024,
                rest_hard_in: 2048,
                incoming_in: 2400,
                p2p_incoming_in: 1200,
                updated: false,
                rest_soft_exp: 1024,
                rest_hard_exp: 2048,
                incoming_exp: 2400,
                p2p_incoming_exp: 1200,
            },
        ];

        for (i, case) in cases.iter().enumerate() {
            let mut cfg = Local {
                rest_connections_soft_limit: case.rest_soft_in,
                rest_connections_hard_limit: case.rest_hard_in,
                incoming_connections_limit: case.incoming_in,
                p2p_hybrid_incoming_connections_limit: case.p2p_incoming_in,
                enable_p2p_hybrid_mode: case.p2p_incoming_in > 0,
                ..Local::default()
            };
            let p2p_net_address = if case.p2p_incoming_in > 0 {
                Some(":4190")
            } else {
                None
            };
            let required_fds = case.reserved
                + case.rest_hard_in
                + case.incoming_in as u64
                + case.p2p_incoming_in as u64;
            let updated = cfg.adjust_connection_limits(
                required_fds,
                case.max_fds,
                Some(":4160"),
                p2p_net_address,
            );
            assert_eq!(updated, case.updated, "case {i}: updated mismatch");
            assert_eq!(
                cfg.rest_connections_soft_limit, case.rest_soft_exp,
                "case {i}: rest_soft mismatch"
            );
            assert_eq!(
                cfg.rest_connections_hard_limit, case.rest_hard_exp,
                "case {i}: rest_hard mismatch"
            );
            assert_eq!(
                cfg.incoming_connections_limit, case.incoming_exp,
                "case {i}: incoming mismatch"
            );
            assert_eq!(
                cfg.p2p_hybrid_incoming_connections_limit, case.p2p_incoming_exp,
                "case {i}: p2p_incoming mismatch"
            );
        }
    }

    #[test]
    fn adjust_connection_limits_no_change_when_fds_sufficient() {
        let mut cfg = Local::default();
        let before = cfg.clone();
        assert!(!cfg.adjust_connection_limits(100, 200, Some(":4160"), None));
        assert_eq!(cfg, before);
    }

    #[test]
    fn p2p_hybrid_incoming_connections_limit_default_matches_go() {
        // go: `P2PHybridIncomingConnectionsLimit int` `version[34]:"1200"`.
        assert_eq!(
            Local::default().p2p_hybrid_incoming_connections_limit,
            1_200
        );
        assert_eq!(
            Local::default_at_version(33).p2p_hybrid_incoming_connections_limit,
            0
        );
        assert_eq!(
            Local::default_at_version(34).p2p_hybrid_incoming_connections_limit,
            1_200
        );
    }

    // --- FalconBackend (DIV-001, issue #1929) -----------------------------

    /// The first algod-rust-only config field: defaults to `"rust"`,
    /// round-trips through JSON, and is absent from a minimized save when
    /// unset.
    #[test]
    fn falcon_backend_defaults_to_rust_and_round_trips() {
        let cfg = Local::default();
        assert_eq!(cfg.falcon_backend, "rust");
        assert_eq!(
            Local::default_at_version(0).falcon_backend,
            cfg.falcon_backend
        );
        assert_eq!(
            Local::default_at_version(27).falcon_backend,
            cfg.falcon_backend
        );

        let loaded = Local::load_from_str(r#"{"FalconBackend": "c"}"#).expect("loads");
        assert_eq!(loaded.falcon_backend, "c");
        let full: serde_json::Value =
            serde_json::from_str(&loaded.to_json_full().expect("serializes")).unwrap();
        assert_eq!(full["FalconBackend"], "c");

        let minimized = cfg.to_json_minimized().expect("serializes");
        assert!(!minimized.contains("FalconBackend"), "{minimized}");
        assert_eq!(
            crate::algocfg::get_property(&cfg, "FalconBackend").unwrap(),
            cfg.falcon_backend
        );
        let mut edited = cfg.clone();
        crate::algocfg::set_property(&mut edited, "FalconBackend", "c").unwrap();
        assert_eq!(edited.falcon_backend, "c");
    }

    // --- config.json.example regression check (issue #1086) --------------
    //
    // Mirrors go-algorand's `TestLocal_ConfigExampleIsCorrect`
    // (`config/config_test.go:212`), which decodes `installer/config.json.example`
    // onto a zero-valued `Local{}` and asserts the result equals `defaultLocal`.
    // That go test's real regression-catching power comes from decoding onto a
    // *zero-valued* struct rather than a defaulted one: any field the example
    // omits stays zero, so an example that drifts out of sync with a field's
    // real default fails the comparison.
    //
    // algod-rust's `Local` instead gives every field its own
    // `#[serde(default = "...")]`, so decoding the example through the normal
    // `Deserialize` impl would fill in every gap from the compiled defaults
    // regardless of what the file actually contains — even `{}` would "pass".
    // To get the same regression-catching power, this test instead compares
    // the example file's parsed JSON `Value` directly against
    // `Local::default()`'s own full JSON serialization: any missing, extra,
    // renamed, or stale-valued key in the example fails the comparison, and a
    // key order difference does not (object `Value` equality is order-independent).
    #[test]
    fn config_json_example_matches_compiled_defaults() {
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.json.example");
        let example_text = fs::read_to_string(&example_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", example_path.display()));
        let example: serde_json::Value =
            serde_json::from_str(&example_text).expect("config.json.example must be valid JSON");

        let default_text = Local::default().to_json_full().expect("serializes");
        let default_value: serde_json::Value =
            serde_json::from_str(&default_text).expect("Local::default() JSON always parses");

        assert_eq!(
            example, default_value,
            "crates/node/algo-config/config.json.example has drifted from Local::default() \
             — regenerate it from Local::default().to_json_full()"
        );
    }
}
