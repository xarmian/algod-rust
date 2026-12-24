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

//! `algod-rust node start` — run a node: serve the algod v2 REST API backed by
//! a genesis-initialized local ledger (TASK-263 / PLAN-262).
//!
//! This is the localnet / dev entry point. Unlike `participate`, it requires no
//! participation keys or peers — it boots a ledger from `genesis.json` (or
//! initializes a fresh one) and serves the REST API, following the data-dir
//! layout Go uses so `goal -d <datadir> …` works unchanged.
//!
//! By default this is a **read-serving** node: status, blocks, account, and
//! genesis endpoints. With `--dev` (or a `"devmode": true` genesis), it also
//! attaches a transaction pool and produces one block per submitted group
//! (single-node, no agreement) — giving instant submit→confirm (TASK-264).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use algo_codec::{canonical_encode_block, canonical_encode_block_header_from_block};
use algo_ledger::participation::ParticipationStore;
use algo_ledger::store_trait::LedgerStore;
use algo_ledger::{
    make_genesis_block, parse_genesis_json, populate_store, seed_account_totals_from_genesis,
    SqliteLedger,
};
use algo_pool::TransactionPool;
use algo_rest_api::node::BuildVersion;
use algo_rest_api::server::{ApiServer, ApiServerConfig};
use algo_types::Digest;
use anyhow::Context;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::cli::NodeCommands;
use crate::commands::participate::PoolLedgerAdapter;
use crate::live_catchup::{
    LiveCatchupManager, LiveCatchupParams, NormalSyncControl, OrchestratorCatchupRunner,
};
use crate::node_interface_impl::{AlgodNodeInterface, FollowerSyncRoundState, NodeInterfaceConfig};

/// Default REST bind address when `--listen` is not provided. Matches
/// go-algorand's default algod endpoint port.
const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

/// Resolve `node start`'s REST listen address: an explicit `--listen`/`-l`
/// CLI flag always wins (issue #757, mirroring `participate`'s
/// `RestOptions::resolve` CLI-flag-overrides-config.json precedence,
/// `commands/participate.rs`); otherwise fall back to config.json's
/// `EndpointAddress` when non-empty; otherwise [`DEFAULT_LISTEN`].
///
/// Unlike `participate` (where REST is optional and an explicit empty
/// `EndpointAddress` opts out of serving it at all), `node start`'s entire
/// purpose is to serve the REST API, so an empty/unset config value falls
/// through to `DEFAULT_LISTEN` rather than disabling the server.
fn resolve_listen_addr(cli_listen: Option<&str>, config_endpoint_address: &str) -> String {
    cli_listen
        .map(str::to_string)
        .or_else(|| Some(config_endpoint_address.to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| DEFAULT_LISTEN.to_string())
}

/// Whether `config.json`'s `DNSBootstrapID` is set to a value `node start`
/// cannot act on. Returns `true` (a warning is owed) whenever the field is
/// non-empty — `node start` is REST-only by design (issue #779) and has no
/// gossip/relay networking layer that could ever resolve a DNS-SRV bootstrap
/// peer, unlike `participate`/`relay`. Pulled out as its own function so the
/// decision is independently testable rather than only reachable by running
/// the full `run_start` startup sequence.
fn dns_bootstrap_unconsumed(dns_bootstrap_id: &str) -> bool {
    !dns_bootstrap_id.is_empty()
}

/// Whether the follower-node dev-mode-genesis warning (issue #951) is owed
/// at startup — go's `MakeFollower` (`node/follower_node.go`) logs "Follower
/// running on a devMode network. Must submit txns to a different node."
/// whenever a real follower node's own genesis has `DevMode: true`,
/// unconditionally (it does not depend on what the followed peer's genesis
/// says — go's `AlgorandFollowerNode` reads only its *own* `genesis.DevMode`
/// field). Pulled out as its own pure function, mirroring
/// [`dns_bootstrap_unconsumed`], so the decision is independently testable.
fn follower_devmode_warning_needed(follower_mode: bool, genesis_devmode: bool) -> bool {
    follower_mode && genesis_devmode
}

/// Issue #2210: replay the archived rounds above the tracker round into the
/// trackers (go `trackerRegistry.loadFromDisk`) before the node reads its
/// round. Only for a seeded ledger; never fatal, what cannot be replayed is
/// left for catchup. Call after `set_devmode_chain`.
pub(crate) fn replay_archive_at_startup(ledger: &mut SqliteLedger) {
    if !ledger.has_account_totals().unwrap_or(false) {
        return;
    }
    match algo_ledger::replay_archived_tail(ledger) {
        Ok(report) if report.applied > 0 || report.stopped.is_some() => {
            info!(
                from_round = report.from_round,
                applied = report.applied,
                stopped = ?report.stopped,
                "startup archive replay"
            );
        }
        Ok(_) => {}
        Err(e) => warn!(error = %e, "startup archive replay failed; continuing"),
    }
}

/// Open `node start`'s ledger, applying `config.json`'s per-resource
/// directory overrides (`HotDataDir`/`ColdDataDir`/`TrackerDBDir`/
/// `BlockDBDir`) via [`crate::commands::participate::resolve_resource_paths`]
/// — the same resolution issue #953 wired for `participate`.
///
/// Applied uniformly to every `node start` invocation, `--follow` or not:
/// go-algorand resolves `Local.EnsureAndResolveGenesisDirs`
/// (`../go-algorand/config/localTemplate.go:897-985`) identically from both
/// `MakeFull` and `MakeFollower` (`node/node.go`, `node/follower_node.go`),
/// so there is no follower-specific variant to special-case here (issue
/// #1030, closing the gap `node/follower_node_test.go`'s
/// `TestDefaultResourcePaths_Follower` / `TestConfiguredDataDirs_Follower` /
/// `TestConfiguredResourcePaths_Follower` cover upstream).
fn open_resource_ledger(
    ledger_prefix: &Path,
    cfg: &algo_config::Local,
) -> anyhow::Result<SqliteLedger> {
    crate::commands::participate::migrate_cold_data_files(ledger_prefix, cfg)?;
    let resolved = crate::commands::participate::resolve_resource_paths(ledger_prefix, cfg);
    for dir in [resolved.tracker_path.parent(), resolved.block_path.parent()]
        .into_iter()
        .flatten()
    {
        std::fs::create_dir_all(dir).map_err(|e| {
            anyhow::anyhow!(
                "failed to create resource directory {}: {}",
                dir.display(),
                e
            )
        })?;
    }
    SqliteLedger::open_split(
        &resolved.tracker_path,
        &resolved.block_path,
        Some(ledger_prefix.to_path_buf()),
    )
    .map(|mut ledger| {
        // Issue #2148: undo data of the last rounds, so simulate serves a
        // past `Request.Round` as go does back to its `dbRound`.
        ledger.set_undo_window(algo_ledger::undo_journal::NODE_UNDO_WINDOW_ROUNDS);
        crate::commands::participate::trace_group_deltas(&mut ledger, cfg);
        ledger
    })
    .map_err(|e| anyhow::anyhow!("{e}"))
}

pub async fn run(cmd: NodeCommands) -> anyhow::Result<()> {
    match cmd {
        NodeCommands::Start {
            data_dir,
            listen,
            genesis,
            dev,
            follow,
            follow_token,
        } => {
            run_start(
                &data_dir,
                listen.as_deref(),
                genesis.as_deref(),
                dev,
                follow.as_deref(),
                &follow_token,
            )
            .await
        }
    }
}

/// Create (or reuse) the per-genesis ledger subdirectory `<data_dir>/<genesis_id>`,
/// mirroring go's `os.MkdirAll` check in `node.MakeFull`/`EnsureAndResolveGenesisDirs`
/// (`node/node.go`) that `TestMismatchingGenesisDirectoryPermissions`
/// (`node/node_test.go`) exercises: when `data_dir` itself denies write access,
/// directory creation fails and the caller must surface a "permission denied"
/// error rather than a node object. Extracted from `run_start` so this
/// failure path is directly unit-testable without booting a full node.
fn create_genesis_ledger_dir(
    data_dir: &Path,
    genesis_id: &str,
) -> anyhow::Result<std::path::PathBuf> {
    // Go's `ensureAbsGenesisDir` (`config/config.go`) resolves `data_dir` to
    // an absolute, lexically-cleaned path via `filepath.Abs` *before* joining
    // the genesis id, so a relative or `..`-containing `data_dir` still
    // yields a clean absolute result (`TestEnsureAbsDir`,
    // `config/config_test.go`, issue #1498). `lexical_absolute` below is the
    // closest Rust match: purely lexical (prepends the cwd, collapses `.`/
    // `..` components) with no filesystem access, unlike `canonicalize()`
    // which would also resolve symlinks and require the path to exist. (Not
    // `std::path::absolute`: it does NOT collapse `..` components, which
    // `filepath.Abs` and `TestEnsureAbsDir` require.)
    let abs_data_dir = lexical_absolute(data_dir)
        .with_context(|| format!("resolving absolute path for {}", data_dir.display()))?;
    let ledger_dir = abs_data_dir.join(genesis_id);
    std::fs::create_dir_all(&ledger_dir)
        .with_context(|| format!("creating ledger directory {}", ledger_dir.display()))?;
    Ok(ledger_dir)
}

/// Resolve `path` to an absolute path the way go's `filepath.Abs` does:
/// join onto the current working directory if relative, then lexically
/// clean `.`/`..` components -- no filesystem access, no symlink
/// resolution, and no requirement that the path exist (unlike
/// `Path::canonicalize`). Not `std::path::absolute`, which leaves `..`
/// components in place.
fn lexical_absolute(path: &Path) -> std::io::Result<std::path::PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut cleaned = std::path::PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::ParentDir => {
                cleaned.pop();
            }
            std::path::Component::CurDir => {}
            other => cleaned.push(other.as_os_str()),
        }
    }
    Ok(cleaned)
}

async fn run_start(
    data_dir: &Path,
    listen: Option<&str>,
    genesis_path_arg: Option<&Path>,
    dev_flag: bool,
    follow_url: Option<&str>,
    follow_token: &str,
) -> anyhow::Result<()> {
    // -----------------------------------------------------------------------
    // 1. Resolve + parse genesis.json.
    // -----------------------------------------------------------------------
    let genesis_path = genesis_path_arg
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.join("genesis.json"));
    let genesis_str = algo_ledger::read_genesis_text(&genesis_path)
        .with_context(|| format!("reading genesis.json at {}", genesis_path.display()))?;
    let genesis = parse_genesis_json(&genesis_str)
        .map_err(|e| anyhow::anyhow!("parsing genesis.json: {e}"))?;
    // `--dev` (self-produced blocks) and `--follow` (syncing someone else's
    // blocks) are mutually exclusive block-production sources.
    if dev_flag && follow_url.is_some() {
        anyhow::bail!("--dev and --follow are mutually exclusive");
    }
    // Go's `Genesis.ID()` = "<network>-<schemaID>" (the `id` field is the
    // schema id). Used as the per-genesis ledger subdirectory + reported by
    // `/v2/status` and `/genesis`.
    let genesis_id = format!("{}-{}", genesis.network, genesis.id);
    let gh = algo_ledger::genesis::genesis_hash(&genesis);

    // -----------------------------------------------------------------------
    // 1b. Load `<data_dir>/config.json` (go-algorand `config.Local`
    //     equivalent, issue #754) *before* opening the ledger, so its
    //     per-resource directory overrides (`HotDataDir`/`ColdDataDir`/
    //     `TrackerDBDir`/`BlockDBDir`, issue #953) apply to the very first
    //     ledger open — including a follower node's (`--follow`) first boot
    //     (issue #1030). Moved up from its previous post-ledger-open
    //     position; nothing below this point needs it any earlier.
    //     A missing file falls back to `Local::default()` (go-matching
    //     defaults, same as `participate`'s handling in `main.rs`); a
    //     malformed one is logged and defaults are used rather than
    //     refusing to start — `node start` is the localnet/dev entry point
    //     and a bad hand-edited config.json shouldn't brick it.
    let file_config = match algo_config::Local::load_from_data_dir(data_dir) {
        Ok(cfg) => {
            info!(
                version = cfg.version,
                endpoint_address = %cfg.endpoint_address,
                dns_bootstrap_id = %cfg.dns_bootstrap_id,
                enable_developer_api = cfg.enable_developer_api,
                "loaded config.json"
            );
            cfg
        }
        Err(e) => {
            warn!(error = %e, "failed to load config.json; continuing with defaults");
            algo_config::Local::default()
        }
    };
    crate::falcon_backend::apply_falcon_backend(&file_config)?;

    // -----------------------------------------------------------------------
    // 2. Open the ledger (Go layout: <datadir>/<genesisID>/ledger.*), seeding
    //    genesis state on first boot. `open_resource_ledger` applies
    //    `file_config`'s per-resource directory overrides identically for
    //    every `node start` invocation, matching go-algorand's
    //    `EnsureAndResolveGenesisDirs` being shared unchanged between
    //    `MakeFull` and `MakeFollower` (issue #1030).
    // -----------------------------------------------------------------------
    let ledger_dir = create_genesis_ledger_dir(data_dir, &genesis_id)?;
    let ledger_prefix = ledger_dir.join("ledger");
    let mut sqlite_ledger = open_resource_ledger(&ledger_prefix, &file_config)
        .map_err(|e| anyhow::anyhow!("opening ledger at {}: {e}", ledger_prefix.display()))?;

    // Explicit upgrade step for a database synced before the online-account
    // history was kept (issue #1819): `open` no longer writes, so tools can
    // reopen a live ledger without contending for the write lock.
    sqlite_ledger
        .upgrade_legacy_online_history()
        .map_err(|e| anyhow::anyhow!("upgrading legacy online-account history: {e}"))?;

    // A go devmode chain's blocks have no proposer, so sync-applied blocks
    // cannot be held to `validateForPayouts` (issue #1803).
    sqlite_ledger.set_devmode_chain(genesis.devmode);
    // Issue #2210: the block archive commits before the tracker, so a crash
    // (or a sync that wrote blocks ahead) leaves archived rounds the tracker
    // has not applied. go replays them at open (`trackerRegistry.loadFromDisk`);
    // so does this, before anything reads the round. Not fatal: what cannot
    // be replayed is left for catchup.
    replay_archive_at_startup(&mut sqlite_ledger);
    let latest = sqlite_ledger.current_round().0;
    // "Already seeded" is the presence of the accounttotals row, not nonzero
    // online stake (a network with every allocation offline legitimately has
    // online=0 after seeding). Mirrors the relay command's check.
    let already_seeded = sqlite_ledger.has_account_totals().unwrap_or(false);
    if already_seeded {
        info!(round = latest, genesis_id = %genesis_id, "opened existing ledger");
    } else {
        if latest > 0 {
            anyhow::bail!(
                "ledger at {} has block history (round {latest}) but no account totals — \
                 refusing to re-seed genesis over existing history. Purge the data dir and \
                 restart to rebuild cleanly.",
                ledger_prefix.display()
            );
        }
        info!(genesis_id = %genesis_id, "initializing a fresh ledger from genesis");
        sqlite_ledger
            .begin_block()
            .map_err(|e| anyhow::anyhow!("begin_block during genesis seed: {e}"))?;
        populate_store(&mut sqlite_ledger, &genesis)
            .map_err(|e| anyhow::anyhow!("populate_store from genesis: {e}"))?;
        seed_account_totals_from_genesis(&mut sqlite_ledger, &genesis)
            .map_err(|e| anyhow::anyhow!("seed_account_totals_from_genesis: {e}"))?;
        // Store the round-0 genesis block so the ledger has a tip header for the
        // pool evaluator to chain block 1 from, and so /v2/blocks/0 serves. No
        // apply — genesis state is already seeded above (mirrors relay's
        // round-0 handling).
        let genesis_block = make_genesis_block(&genesis)
            .map_err(|e| anyhow::anyhow!("building genesis block: {e}"))?;
        let blk_data = canonical_encode_block(&genesis_block);
        let hdr_data = canonical_encode_block_header_from_block(&genesis_block);
        sqlite_ledger
            .put_block(0, &genesis_block.current_protocol, &hdr_data, &blk_data)
            .map_err(|e| anyhow::anyhow!("put_block(0) for genesis: {e}"))?;
        // Seed the running txn-counter state from the genesis block (1000 under
        // modern protocols). The block-0 header carries it, but only block
        // *apply* advances the counter and we don't apply block 0 — so without
        // this the first produced block's id generation would start from 0
        // (first created asset/app id 1 instead of 1001), diverging from go and
        // from the block header's own txn_counter. TASK-279.
        sqlite_ledger.set_txn_counter(genesis_block.txn_counter);
        // No certificate for the genesis block — it isn't agreed upon. Leaving
        // certdata NULL makes `get_block_cert(0)` return None, so the
        // `/v2/blocks/0` envelope is a valid `{block}` map (an empty-bytes cert
        // would emit a `cert` key with no value → invalid msgpack).
        sqlite_ledger
            .commit_block()
            .map_err(|e| anyhow::anyhow!("commit_block during genesis seed: {e}"))?;
    }

    // Dev mode is enabled by the `--dev` flag or a `"devmode": true` genesis
    // -- unless `--follow` was explicitly requested, in which case follow
    // mode wins over the genesis field: a genesis shared with a dev-mode
    // peer (e.g. the `validate-api` harness's go-algorand node, which
    // itself needs `devmode: true` to self-confirm submitted transactions)
    // would otherwise silently force this node into producing its own
    // blocks instead of syncing the peer's, defeating `--follow`'s purpose.
    let dev_mode = dev_flag || (genesis.devmode && follow_url.is_none());
    if genesis.devmode && follow_url.is_some() {
        info!("genesis sets \"devmode\": true but --follow was given — following the peer instead of self-producing blocks");
    }
    // Follower-node dev-mode-genesis warning (issue #951), matching go's
    // `MakeFollower` (`node/follower_node.go`) exactly — logged whenever a
    // real follower node's own genesis is dev-mode, since a follower can't
    // submit transactions to itself either way (no pool/broadcaster in
    // follower mode) and a dev-mode chain isn't produced by consensus
    // agreement other peers could also follow.
    if follower_devmode_warning_needed(follow_url.is_some(), genesis.devmode) {
        warn!("Follower running on a devMode network. Must submit txns to a different node.");
    }

    // Shorten per-upgrade wait-round delays for the Devnet/Betanet/Fnet
    // genesis networks (issue #1138; Go: `ApplyShorterUpgradeRoundsForDevNetworks`,
    // `config/config.go`), a no-op for every other network (Mainnet/Testnet
    // included). Applied to the *built-in* table before any `consensus.json`
    // override is merged on top, mirroring go-algorand's exact call order in
    // `cmd/algod/main.go:204-212` ("the configurable consensus protocols file
    // takes precedence over network-specific overrides").
    // The bundle (aramidmain, #2070) applies only when genesis id AND hash
    // match the preset, so a private net reusing the name gets none.
    let chain_id = crate::commands::network_common::ChainId {
        network: &genesis.network,
        genesis_id: Some(genesis_id.as_str()),
        genesis_hash: Some(gh),
    };

    // Load `<data_dir>/consensus.json` (if present) and merge it onto the
    // (possibly network-shortened) consensus table (issue #750; Go:
    // `PreloadConfigurableConsensusProtocols`, `config/config.go`). A missing
    // file falls back to that table unchanged; a malformed file is a real
    // startup error rather than being silently ignored.
    //
    // Installing the merge result via `install_consensus_overrides` (issue
    // #762) makes `consensus_params_for_version` itself override-aware, so
    // every one of its ~57 call sites throughout ledger apply, AVM
    // evaluation, agreement/committee logic, REST API handlers, and
    // simulation transparently observes these overrides from this point
    // onward -- mirroring go-algorand's single mutable package-level
    // `config.Consensus` map, which every `config.Consensus[version]` caller
    // sees update the instant `LoadConfigurableConsensusProtocols` runs. This
    // call happens once, here, on the node's single startup thread, strictly
    // before the ledger/participation/agreement machinery constructed below
    // ever evaluates a transaction or block -- see
    // `install_consensus_overrides`'s doc comment for the write-once /
    // thread-safety contract this relies on.
    crate::commands::network_common::install_consensus(
        &chain_id,
        Some(data_dir),
        crate::commands::network_common::InstallMode::Always,
    )?;

    // Dev-mode block production derives committed txids by restoring the
    // genesis fields a block strips, through the shared protocol-aware
    // `algo_types::genesis_restore::GenesisRestoreRule` (see
    // `dev_producer::restore_with_rule`). The rule itself handles legacy
    // optional-genesis-hash protocols, but the dev producer's pool and
    // proposer paths are only exercised under protocols that require a
    // genesis hash, so dev mode still refuses legacy optional-genesis-hash
    // protocols rather than ship an untested configuration.
    if dev_mode {
        // Override-aware lookup (the table was installed just above).
        let params = algo_types::consensus::consensus_params_for_version(&genesis.proto)
            .ok_or_else(|| {
                anyhow::anyhow!("dev mode: unknown genesis protocol '{}'", genesis.proto)
            })?;
        if !params.require_genesis_hash {
            anyhow::bail!(
                "dev mode requires a protocol that mandates a genesis hash (modern protocols); \
                 genesis protocol '{}' does not — refusing to start in dev mode",
                genesis.proto
            );
        }
    }

    let ledger = Arc::new(Mutex::new(sqlite_ledger));

    // `DNSBootstrapID` (config.json) has a real, exercised consumer on
    // `algod-rust participate`/`relay` (issue #748's `Discovery`/`Phonebook`
    // DNS-SRV peer bootstrap over the gossip WS protocol), but `node start`
    // has no gossip/relay networking layer at all — its only peer-syncing
    // affordance is `--follow <url>`, an explicit REST peer URL.
    //
    // Issue #779 investigated giving `node start` a DNS-bootstrap-driven
    // auto-follow path (resolving a peer via `Discovery`/`HickorySrvResolver`
    // and feeding it into `--follow`) and concluded that is not just
    // out-of-scope-for-now but architecturally incoherent: go-algorand's SRV
    // records (`DNSBootstrapID`) resolve *gossip*-protocol relay addresses
    // (the WS port `participate`/`relay` dial), not REST API addresses —
    // there is no protocol-level relationship between a discovered gossip
    // peer and a `--follow`-able REST endpoint. Auto-deriving one from the
    // other would be pure guesswork (same host, unrelated port), not a real
    // discovery mechanism. Consuming `DNSBootstrapID` for real would require
    // giving `node start` an actual gossip/relay networking layer first —
    // which would turn it into a second `participate`/`relay`, duplicating
    // machinery those commands already own — so this is formally
    // out-of-scope by design, not a follow-up to build. `node start` stays
    // REST-only: self-produced blocks (`--dev`) or one explicit REST peer
    // (`--follow`).
    if dns_bootstrap_unconsumed(&file_config.dns_bootstrap_id) {
        info!(
            dns_bootstrap_id = %file_config.dns_bootstrap_id,
            "config.json sets DNSBootstrapID, but `node start` is REST-only and has no \
             gossip-protocol networking layer to resolve DNS-SRV bootstrap peers for — \
             ignoring (see issue #779; use `algod-rust participate`/`relay` for \
             DNS-bootstrap-driven peer discovery, or `node start --follow <url>` for an \
             explicit REST peer)"
        );
    }

    // Participation-key registry. Lives at <genesisDir>/partregistry.sqlite,
    // matching go's `config.ParticipationRegistryFilename`
    // (../go-algorand/node/node.go:868). Backs the admin-only
    // /v2/participation* endpoints so `goal account addpartkey/listpartkeys/
    // deletepartkey` round-trip against the node.
    let part_registry_path = ledger_dir.join("partregistry.sqlite");
    let part_store = ParticipationStore::open(&part_registry_path).map_err(|e| {
        anyhow::anyhow!(
            "opening participation registry at {}: {e}",
            part_registry_path.display()
        )
    })?;
    let part_store = Arc::new(Mutex::new(part_store));

    // Cancellation token shared with the adapter and the server: cancelling it
    // on Ctrl-C also unblocks in-flight `wait-for-block-after` handlers promptly
    // instead of letting them poll to their 60s timeout (mirrors participate).
    let shutdown_token = CancellationToken::new();

    // -----------------------------------------------------------------------
    // 3. Build the node interface adapter. In dev mode it also gets a
    //    transaction pool and produces a block on each submitted group
    //    (single-node, no agreement); otherwise it stays read-serving.
    // -----------------------------------------------------------------------
    let node_config = NodeInterfaceConfig {
        genesis_id: genesis_id.clone(),
        genesis_hash: Digest(gh),
        genesis_json: genesis_str,
        build_version: BuildVersion::from_build_env(),
        default_protocol: genesis.proto.clone(),
    };
    // -----------------------------------------------------------------------
    // 3a. `--follow <peer>`: construct the pausable/resumable block-sync
    //     loop up front (rather than spawning it directly, as before), so
    //     it can double as the [`NormalSyncControl`] a
    //     [`LiveCatchupManager`] (issue #937) pauses while a live
    //     catchpoint catchup owns the ledger, and resumes afterward. The
    //     loop itself is unchanged — still `run_follow_loop`, still
    //     applying via `apply_block_caching_delta` — only its start/stop
    //     is now indirected through `FollowLoopControl`.
    // -----------------------------------------------------------------------
    let follow_control = follow_url.map(|url| {
        FollowLoopControl::new(
            ledger.clone(),
            Arc::new(algo_rest_client::AlgodClient::new(url, follow_token))
                as Arc<dyn algo_rest_client::BlockSource>,
        )
    });
    if let Some(control) = &follow_control {
        info!(
            peer = follow_url.unwrap(),
            "follow mode enabled — syncing blocks from peer"
        );
        control.resume().await;
    }

    // -----------------------------------------------------------------------
    // 3a-bis. Real, ledger-owning follower-node state (issue #951): only
    //     `--follow <peer>` makes this a follower node in go-algorand's
    //     sense (`AlgorandFollowerNode` vs `AlgorandFullNode`) — plain
    //     read-serving/`--dev` `node start` stays a full node. Constructed
    //     up front (before the catchup manager below) so both the
    //     `NodeInterface` adapter and the live catchpoint-catchup toggle
    //     share the exact same sync-round state, matching go's single
    //     `AlgorandFollowerNode` owning both.
    // -----------------------------------------------------------------------
    let follower_sync_round = follow_url
        .map(|_| FollowerSyncRoundState::new(ledger.clone(), file_config.max_acct_lookback));

    // Live catchpoint-catchup mode (issue #937): only meaningful when
    // there's a known peer (`--follow`'s URL) to fetch the catchpoint and
    // blocks from, and a running sync loop against that same peer to pause
    // while the catchup owns the ledger. Without `--follow` (plain
    // read-serving or `--dev`), `start_catchup`/`abort_catchup` stay
    // `NotImplemented` — there's no peer to catch up *from*. Also skipped
    // on an archival node (`config.json`'s `Archival`), mirroring go's own
    // refusal — `AlgorandFullNode.StartCatchup`, "catching up using a
    // catchpoint is not supported on archive nodes" (`node/node.go`).
    let catchup_manager = match (&follow_control, follow_url) {
        (Some(control), Some(url)) if !file_config.archival => {
            let params = LiveCatchupParams {
                algod_url: url.to_string(),
                algod_token: follow_token.to_string(),
                db_path: ledger_prefix.clone(),
                genesis_id: genesis_id.clone(),
                genesis_hash: gh,
                concurrency: 8,
                catchpoint_peer_urls: Vec::new(),
                // `node start --follow` doesn't run a P2P transport yet
                // (see `crate::commands::p2p_transport`'s module doc
                // comment on `participate` being the only P2P call site
                // today) — HTTP-peer-only, unaffected by issue #1130.
                p2p_transport: None,
            };
            let runner = Arc::new(OrchestratorCatchupRunner::new(params));
            let manager =
                LiveCatchupManager::new(runner, control.clone() as Arc<dyn NormalSyncControl>);
            // Issue #951: a completed live catchup must reset the follower
            // node's sync round before resuming normal sync, mirroring
            // go's `SetCatchpointCatchupMode(false)` — see
            // `TestFastCatchupResume` (`node/follower_node_test.go`).
            if let Some(state) = &follower_sync_round {
                manager.set_sync_round_reset_hook(
                    state.clone() as Arc<dyn crate::live_catchup::SyncRoundResetHook>
                );
            }
            Some(manager)
        }
        _ => None,
    };

    let mut node_interface = AlgodNodeInterface::new(ledger.clone(), node_config)
        .with_shutdown_token(shutdown_token.clone())
        .with_participation_store(part_store)
        // config.json's `EnableDeveloperAPI` (issue #751/#757) — mirrors
        // `participate`'s wiring. `enable_developer_api()` itself already
        // ORs this with dev-mode (see
        // `AlgodNodeInterface::enable_developer_api`), so `--dev` keeps
        // working unchanged whether or not this is set.
        .with_enable_developer_api(file_config.enable_developer_api)
        // `config.json`'s `EnableRuntimeMetrics`/`EnableNetDevMetrics`
        // (issue #776): process-wide `/metrics` counters, independent of
        // consensus participation, so `node start` wires them the same way
        // `participate` does.
        .with_enable_runtime_metrics(file_config.enable_runtime_metrics)
        .with_enable_netdev_metrics(file_config.enable_netdev_metrics)
        // `config.json`'s `Archival` (issue #1318): rejects `start_catchup`
        // outright on an archival node, matching go's `node.config.Archival`
        // guard in `node/node.go`.
        .with_archival(file_config.archival);
    if dev_mode {
        let pool = Arc::new(TransactionPool::new(
            crate::commands::participate::pool_config_from_local(&file_config),
            Arc::new(PoolLedgerAdapter::for_node(ledger.clone(), &file_config))
                as Arc<dyn algo_pool::traits::PoolLedger>,
        ));
        // go's pool has its evaluator from the start.
        pool.ensure_evaluator_primed();
        node_interface = node_interface.with_pool(pool).with_dev_mode();
        info!("dev mode enabled — each submitted transaction group produces a block");
    }
    if let Some(control) = &follow_control {
        node_interface = node_interface.with_sync_timer(control.sync_timer.clone());
    }
    if let Some(mgr) = &catchup_manager {
        node_interface = node_interface.with_catchup_manager(mgr.clone());
    }
    if let Some(state) = &follower_sync_round {
        node_interface = node_interface.with_follower_mode(state.clone());
    }
    let node = Arc::new(node_interface);

    // -----------------------------------------------------------------------
    // 4. Serve the REST API. `ApiServer::serve` writes algod.net /
    //    algod.token / algod.admin.token into the data dir for `goal` to read.
    // -----------------------------------------------------------------------
    let listen_str = resolve_listen_addr(listen, &file_config.endpoint_address);
    let listen_addr: SocketAddr = listen_str
        .parse()
        .with_context(|| format!("parsing listen address {listen_str:?}"))?;
    let api_config = ApiServerConfig {
        listen_addr,
        data_dir: Some(data_dir.to_path_buf()),
        api_token: None,
        admin_token: None,
        disable_api_auth: false,
        enable_private_network_access_header: false,
        rest_read_timeout_seconds: file_config.rest_read_timeout_seconds,
        rest_write_timeout_seconds: file_config.rest_write_timeout_seconds,
        rest_connections_soft_limit: file_config.rest_connections_soft_limit,
        rest_connections_hard_limit: file_config.rest_connections_hard_limit,
    };
    let shutdown_future = {
        let token = shutdown_token.clone();
        async move { token.cancelled().await }
    };
    let (bound_addr, join_handle) = ApiServer::new(api_config)
        .serve(node, shutdown_future)
        .await
        .map_err(|e| anyhow::anyhow!("binding REST API listener: {e}"))?;
    info!(
        address = %bound_addr,
        data_dir = %data_dir.display(),
        "algod-rust node serving REST API — press Ctrl-C to stop"
    );

    // -----------------------------------------------------------------------
    // 5. Run until Ctrl-C, then shut the server down gracefully. The
    //    `--follow` block-sync loop (started in step 3a, via
    //    `FollowLoopControl::resume`) is stopped through the same
    //    pause/resume interface a live catchpoint catchup uses (issue
    //    #937), rather than a directly-held `JoinHandle` — `pause()`
    //    cancels and joins it exactly like the old direct-join code did.
    // -----------------------------------------------------------------------
    if let Err(e) = super::wait_for_shutdown_signal().await {
        warn!("failed to listen for Ctrl-C ({e}); shutting down");
    }
    info!("shutdown requested");
    shutdown_token.cancel();
    // Issue #2121: stop a live catchpoint catchup first and wait for it, so
    // its block fetches do not outlive the runtime.
    if let Some(mgr) = &catchup_manager {
        // (No export wait follows here; the result only matters to
        // `participate`.)
        let _ = mgr
            .shutdown(crate::live_catchup::LIVE_CATCHUP_SHUTDOWN_TIMEOUT)
            .await;
    }
    let _ = join_handle.await;
    if let Some(control) = &follow_control {
        control.pause().await;
    }
    Ok(())
}

/// Poll interval between `--follow` peer status checks / block fetches when
/// caught up to (or briefly behind on) the peer's tip.
const FOLLOW_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Continuously fetch new blocks from `client` (a REST peer, in real usage
/// `AlgodClient`) one round at a time, starting from `ledger`'s own current
/// round + 1, and apply each through `apply_block_caching_delta` — the same
/// real sync-path call `algod-rust sync` makes for non-comparison runs (see
/// `commands/sync.rs`) — so the delta cache backing `GET /v2/deltas/{round}`
/// is populated exactly as it would be for a node syncing from a genuine
/// peer, not a `--dev` self-produced block.
///
/// Runs until `cancel` fires. Fetch/apply errors are logged and retried
/// after [`FOLLOW_POLL_INTERVAL`] rather than aborting the loop, mirroring
/// `commands/catchpoint_sync.rs`'s gossip-handoff follow loop.
///
/// `timer` runs from the first round the peer is ahead until its tip is
/// reached or a round fails, as go's sync timer does over one pass.
async fn run_follow_loop(
    ledger: Arc<Mutex<SqliteLedger>>,
    client: Arc<dyn algo_rest_client::BlockSource>,
    cancel: CancellationToken,
    timer: algo_ledger::SyncTimer,
) {
    use algo_ledger::LedgerStore;

    loop {
        if cancel.is_cancelled() {
            timer.clear();
            return;
        }

        let current = {
            let l = ledger.lock().expect("ledger mutex poisoned");
            l.current_round().0
        };

        let status = match client.get_status().await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "follow: failed to fetch peer status, retrying");
                timer.clear();
                tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
                continue;
            }
        };

        if current >= status.last_round {
            timer.clear();
            tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
            continue;
        }

        timer.start();
        let next_round = current + 1;
        let block_resp = match client.get_block(algo_types::Round(next_round)).await {
            Ok(b) => b,
            Err(e) => {
                warn!(round = next_round, error = %e, "follow: block fetch failed, retrying");
                timer.clear();
                tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
                continue;
            }
        };

        // Kept in its own synchronous helper (no `.await` inside) so the
        // `std::sync::MutexGuard` never needs to be held across a suspend
        // point -- a `MutexGuard` is `!Send`, which would otherwise make
        // this whole loop's future not `Send` and reject it from
        // `tokio::spawn`.
        if !apply_one_block(&ledger, next_round, &block_resp.block) {
            timer.clear();
            tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
        }
    }
}

/// Synchronously locks `ledger`, applies `block` via the real sync-path
/// call (`apply_block_caching_delta`), and commits (or rolls back on
/// failure), logging either outcome. See [`run_follow_loop`] for why this
/// is split out as a plain (non-`async`) function. Returns whether the block is
/// in the ledger.
fn apply_one_block(ledger: &Mutex<SqliteLedger>, round: u64, block: &algo_types::Block) -> bool {
    let mut l = ledger.lock().expect("ledger mutex poisoned");
    if let Err(e) = l.begin_block() {
        warn!(round, error = %e, "follow: begin_block failed");
        return false;
    }
    match l.apply_block_caching_delta(block) {
        Ok(()) => match l.commit_block() {
            Ok(()) => {
                info!(round, "follow: applied block");
                true
            }
            Err(e) => {
                warn!(round, error = %e, "follow: commit_block failed");
                false
            }
        },
        Err(e) => {
            warn!(round, error = %e, "follow: apply_block failed");
            let _ = l.rollback_block();
            false
        }
    }
}

/// [`NormalSyncControl`] that pauses/resumes `--follow`'s background block-
/// sync loop (issue #937's live catchpoint-catchup toggle).
///
/// Each `resume()` spawns a *fresh* [`run_follow_loop`] task with its own
/// [`CancellationToken`], deliberately independent of `run_start`'s
/// process-wide `shutdown_token` — pausing for a live catchpoint catchup
/// must not look like (or race with) a full node shutdown, and the loop
/// needs to be resumable afterward. `run_start`'s own shutdown sequence
/// calls [`Self::pause`] directly instead of awaiting a stored
/// `JoinHandle`, so the two cancellation sources never overlap.
struct FollowLoopControl {
    ledger: Arc<Mutex<SqliteLedger>>,
    client: Arc<dyn algo_rest_client::BlockSource>,
    /// Read by the node's status.
    sync_timer: algo_ledger::SyncTimer,
    running: tokio::sync::Mutex<Option<(CancellationToken, tokio::task::JoinHandle<()>)>>,
}

impl FollowLoopControl {
    fn new(
        ledger: Arc<Mutex<SqliteLedger>>,
        client: Arc<dyn algo_rest_client::BlockSource>,
    ) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            client,
            sync_timer: algo_ledger::SyncTimer::default(),
            running: tokio::sync::Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl NormalSyncControl for FollowLoopControl {
    async fn pause(&self) {
        let mut guard = self.running.lock().await;
        if let Some((cancel, handle)) = guard.take() {
            cancel.cancel();
            let _ = handle.await;
        }
    }

    async fn resume(&self) {
        let mut guard = self.running.lock().await;
        if guard.is_none() {
            let cancel = CancellationToken::new();
            let ledger = self.ledger.clone();
            let client = self.client.clone();
            let timer = self.sync_timer.clone();
            let cancel_task = cancel.clone();
            let handle =
                tokio::spawn(
                    async move { run_follow_loop(ledger, client, cancel_task, timer).await },
                );
            *guard = Some((cancel, handle));
        }
    }
}

#[cfg(test)]
mod follow_loop_tests {
    use super::*;
    use algo_rest_client::NodeStatus;
    use algo_types::BlockResponse;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::RwLock;

    /// A minimal in-memory `BlockSource` mock: serves pre-built blocks by
    /// round and reports the highest round it holds as the peer's tip, so
    /// `run_follow_loop` can be pinned without any live process or network.
    struct MockPeer {
        blocks: RwLock<std::collections::BTreeMap<u64, algo_types::Block>>,
        fetch_count: AtomicU64,
        /// The loop's sync timer, and the fetches that found it stopped.
        timer: algo_ledger::SyncTimer,
        fetches_without_timer: AtomicU64,
    }

    #[async_trait]
    impl algo_rest_client::BlockSource for MockPeer {
        async fn get_block_raw(&self, round: algo_types::Round) -> algo_error::Result<Vec<u8>> {
            let resp = self.get_block(round).await?;
            // Wrap like the real `GET /v2/blocks/{round}?format=msgpack`
            // response envelope (`BlockResponse { block, cert }`), not a
            // bare `canonical_encode_block` -- `decode_block_response`
            // (what `AlgodClient::get_block` and this mock's own
            // `get_block` below call) expects the wrapped shape.
            rmp_serde::to_vec_named(&resp).map_err(|e| algo_error::AlgoError::Ledger {
                message: format!("encoding block response {}: {e}", round.0),
            })
        }

        async fn get_block(&self, round: algo_types::Round) -> algo_error::Result<BlockResponse> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(1));
            if self.timer.synchronizing_time().is_zero() {
                self.fetches_without_timer.fetch_add(1, Ordering::SeqCst);
            }
            let blocks = self.blocks.read().unwrap();
            let block =
                blocks
                    .get(&round.0)
                    .cloned()
                    .ok_or_else(|| algo_error::AlgoError::Ledger {
                        message: format!("no block at round {}", round.0),
                    })?;
            Ok(BlockResponse { block, cert: None })
        }

        async fn get_status(&self) -> algo_error::Result<NodeStatus> {
            let blocks = self.blocks.read().unwrap();
            let last_round = blocks.keys().next_back().copied().unwrap_or(0);
            Ok(NodeStatus {
                last_round,
                ..Default::default()
            })
        }

        async fn wait_for_round(
            &self,
            _round: algo_types::Round,
        ) -> algo_error::Result<NodeStatus> {
            self.get_status().await
        }
    }

    /// Pins the target `run_follow_loop` behavior: starting from a fresh
    /// (round-0) ledger, it must fetch and apply every block the mock peer
    /// holds — through `apply_block_caching_delta`, so the delta cache is
    /// populated exactly as the real sync path populates it — and then stop
    /// issuing new fetches once caught up (idle-polling instead).
    #[tokio::test(flavor = "multi_thread")]
    async fn follow_loop_applies_peer_blocks_via_sync_path_and_populates_delta_cache() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("debug")
            .with_test_writer()
            .try_init();
        let fee_sink = algo_types::Address([3u8; 32]);

        // Two trivial, empty-payset blocks (round 1, round 2) the mock peer
        // will serve — enough to prove the loop advances more than one
        // round and then idles. Mirrors
        // `sqlite.rs`'s `apply_block_caching_delta_caches_full_delta_for_appl_with_inner_acfg`,
        // which applies a hand-built `Block` directly to a fresh ledger with
        // no genesis chain (block *application* here doesn't validate
        // header linkage — that's `algo-validate`'s job, orthogonal to what
        // this loop exercises).
        let mut blocks = std::collections::BTreeMap::new();
        for round in 1..=2u64 {
            let block = algo_ledger::block_header::with_valid_payout_header(algo_types::Block {
                round: algo_types::Round(round),
                fee_sink,
                current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
                ..algo_types::Block::default()
            });
            blocks.insert(round, block);
        }

        let store = crate::commands::test_support::funded_sqlite_ledger();
        let timer = algo_ledger::SyncTimer::default();
        let peer = Arc::new(MockPeer {
            blocks: RwLock::new(blocks),
            fetch_count: AtomicU64::new(0),
            timer: timer.clone(),
            fetches_without_timer: AtomicU64::new(0),
        });
        let ledger = Arc::new(Mutex::new(store));
        let cancel = CancellationToken::new();

        let loop_handle = {
            let ledger = ledger.clone();
            let peer: Arc<dyn algo_rest_client::BlockSource> = peer.clone();
            let cancel = cancel.clone();
            let timer = timer.clone();
            tokio::spawn(async move { run_follow_loop(ledger, peer, cancel, timer).await })
        };

        // Wait until both blocks are applied (bounded poll, not a fixed sleep).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let round = {
                use algo_ledger::LedgerStore;
                ledger.lock().unwrap().current_round().0
            };
            if round >= 2 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "follow loop did not reach round 2 in time (stuck at {round})"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // The real sync-path call (`apply_block_caching_delta`) must have
        // populated the delta cache for both applied rounds — this is the
        // assertion that actually distinguishes the sync path from a
        // `cache_state_delta`-direct dev-mode apply.
        {
            let l = ledger.lock().unwrap();
            assert!(
                l.get_cached_state_delta(1).is_some(),
                "round 1 delta must be cached via apply_block_caching_delta"
            );
            assert!(
                l.get_cached_state_delta(2).is_some(),
                "round 2 delta must be cached via apply_block_caching_delta"
            );
        }
        assert_eq!(
            peer.fetch_count.load(Ordering::SeqCst),
            2,
            "loop must fetch exactly the two available rounds, not re-fetch once caught up"
        );

        // The sync timer ran while the loop was behind and stops at the tip
        // (`catchup-time`, issue #2905).
        assert_eq!(peer.fetches_without_timer.load(Ordering::SeqCst), 0);
        while !timer.synchronizing_time().is_zero() {
            assert!(
                std::time::Instant::now() < deadline,
                "the timer still runs at the tip"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        cancel.cancel();
        let _ = loop_handle.await;
    }
}

#[cfg(test)]
mod config_json_wiring_tests {
    use super::*;

    // -------------------------------------------------------------------
    // `resolve_listen_addr` — issue #757's CLI-flag-overrides-config.json
    // precedence for `node start`'s REST listen address.
    // -------------------------------------------------------------------

    #[test]
    fn cli_listen_flag_wins_over_config_endpoint_address() {
        assert_eq!(
            resolve_listen_addr(Some("127.0.0.1:9999"), "0.0.0.0:8080"),
            "127.0.0.1:9999",
            "an explicit --listen must override config.json's EndpointAddress"
        );
    }

    #[test]
    fn config_endpoint_address_used_when_no_cli_flag() {
        assert_eq!(
            resolve_listen_addr(None, "0.0.0.0:8080"),
            "0.0.0.0:8080",
            "with no --listen, config.json's EndpointAddress must be honored \
             (this is the fix for issue #757 — previously `node start` never \
             consulted config.json at all and always fell back to \
             DEFAULT_LISTEN here)"
        );
    }

    #[test]
    fn default_listen_used_when_neither_cli_nor_config_set() {
        assert_eq!(
            resolve_listen_addr(None, ""),
            DEFAULT_LISTEN,
            "an empty config.json EndpointAddress must not disable REST for \
             `node start` (unlike `participate`, which treats that as an \
             opt-out) — it falls through to DEFAULT_LISTEN"
        );
    }

    // -------------------------------------------------------------------
    // The real `docker/localnet-rust/data/config.json` fixture must parse
    // cleanly via the same `Local::load_from_data_dir` mechanism `node
    // start` now calls, and its fields must be exactly what
    // docker/Dockerfile's `localnet` CMD / this test's expectations agree
    // on -- proving the file is a genuine input, not decoration.
    // -------------------------------------------------------------------

    #[test]
    fn docker_localnet_rust_config_json_loads_and_matches_expected_fields() {
        // CARGO_MANIFEST_DIR is `bin/algod-rust`; the fixture lives at the
        // repo root's `docker/localnet-rust/data/`.
        let data_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docker/localnet-rust/data");
        let cfg = algo_config::Local::load_from_data_dir(&data_dir)
            .expect("docker/localnet-rust/data/config.json must parse as a valid Local config");
        assert_eq!(cfg.endpoint_address, "0.0.0.0:8080");
        assert_eq!(cfg.dns_bootstrap_id, "");
        assert!(cfg.enable_developer_api);
    }

    // -------------------------------------------------------------------
    // `dns_bootstrap_unconsumed` — issue #779's disposition: `node start`
    // is REST-only by design and must warn (not silently ignore, and not
    // pretend to act on) a non-empty `DNSBootstrapID`, since it has no
    // gossip-protocol networking layer to resolve DNS-SRV bootstrap peers
    // for (unlike `participate`/`relay`, whose `Discovery`/`Phonebook`
    // machinery is the real consumer — issue #748).
    // -------------------------------------------------------------------

    #[test]
    fn dns_bootstrap_unconsumed_true_when_set() {
        assert!(
            dns_bootstrap_unconsumed("<network>.algorand.network"),
            "a non-empty DNSBootstrapID must be flagged as unconsumed — node start has \
             no networking layer to act on it"
        );
    }

    #[test]
    fn dns_bootstrap_unconsumed_false_when_unset() {
        assert!(
            !dns_bootstrap_unconsumed(""),
            "an empty (unset) DNSBootstrapID — the stock docker/localnet-rust/data/config.json \
             default — must not trigger a warning; there is nothing to ignore"
        );
    }

    #[test]
    fn resolve_listen_addr_matches_docker_config_when_no_cli_override() {
        // Pins that, absent a --listen flag, `node start` would resolve to
        // exactly the address docker/Dockerfile's `localnet` CMD passes
        // explicitly via `-l 0.0.0.0:8080` — i.e. the CLI flag and the
        // config.json file agree, so keeping both (rather than dropping
        // one) is a no-op precedence-wise, just an explicit-override
        // safety net matching go-algorand's own CLI-overrides-config.json
        // precedent.
        let data_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docker/localnet-rust/data");
        let cfg = algo_config::Local::load_from_data_dir(&data_dir).expect("loads");
        assert_eq!(
            resolve_listen_addr(None, &cfg.endpoint_address),
            "0.0.0.0:8080"
        );
        assert_eq!(
            resolve_listen_addr(Some("0.0.0.0:8080"), &cfg.endpoint_address),
            "0.0.0.0:8080"
        );
    }

    // -------------------------------------------------------------------
    // `follower_devmode_warning_needed` — issue #951's `TestDevModeWarning`
    // (`node/follower_node_test.go#L125`) equivalent: go's `MakeFollower`
    // logs "Follower running on a devMode network. Must submit txns to a
    // different node." whenever a real follower node's own genesis is
    // dev-mode, regardless of anything about the peer it follows.
    // -------------------------------------------------------------------

    #[test]
    fn follower_devmode_warning_needed_when_following_devmode_genesis() {
        assert!(
            follower_devmode_warning_needed(true, true),
            "a follower node running against its own dev-mode genesis must warn, \
             matching go's MakeFollower"
        );
    }

    #[test]
    fn follower_devmode_warning_not_needed_when_not_following() {
        assert!(
            !follower_devmode_warning_needed(false, true),
            "plain `node start` (not `--follow`) is never a real follower node in \
             go's sense, so this warning does not apply to it even with a dev-mode genesis"
        );
    }

    #[test]
    fn follower_devmode_warning_not_needed_for_non_devmode_genesis() {
        assert!(
            !follower_devmode_warning_needed(true, false),
            "a follower node against a non-dev-mode genesis must not warn"
        );
    }

    // -------------------------------------------------------------------
    // `create_genesis_ledger_dir` — issue #958 theme 6's
    // `TestMismatchingGenesisDirectoryPermissions` (`node/node_test.go`):
    // a data dir that denies write access must fail directory creation
    // with a "permission denied" error, not silently succeed or panic.
    // Unix-only: Windows ACLs don't honor the same `chmod`-based
    // write-denial this go test (and this port of it) rely on.
    // -------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn create_genesis_ledger_dir_fails_with_permission_denied_on_readonly_parent() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("create temp dir");
        let data_dir = tmp.path();
        // 0o200: write-only, no execute -- mirrors go's `os.Chmod(testDirectroy, 0200)`,
        // which is enough to make `os.MkDir`'s child-creation fail on the parent.
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o200))
            .expect("chmod data dir to write-only");

        let result = create_genesis_ledger_dir(data_dir, "test-genesis-id");

        // Restore permissions before the `TempDir` guard tries to clean up,
        // mirroring go's own `os.Chmod(testDirectroy, 1700)` restoration.
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore data dir permissions");

        let err = result.expect_err("directory creation under a write-only parent must fail");
        let msg = format!("{err:#}").to_lowercase();
        assert!(
            msg.contains("permission denied"),
            "expected a permission-denied error, got: {msg}"
        );
    }

    #[test]
    fn create_genesis_ledger_dir_succeeds_and_is_idempotent() {
        let tmp = tempfile::tempdir().expect("create temp dir");
        let dir1 = create_genesis_ledger_dir(tmp.path(), "test-genesis-id")
            .expect("first creation succeeds");
        assert!(dir1.is_dir());
        // Calling again (the `run_start` restart path) must not error.
        let dir2 = create_genesis_ledger_dir(tmp.path(), "test-genesis-id")
            .expect("second creation is a no-op success");
        assert_eq!(dir1, dir2);
    }

    /// Issue #1498 / `TestEnsureAbsDir` (`config/config_test.go#L839`)
    /// second case: a `data_dir` containing a `..` segment must resolve to
    /// the clean absolute path (`<parent>/<genesis_id>`, with the `..`
    /// segment and the directory it backs out of both gone), not stay
    /// relative/unclean in the returned ledger dir.
    #[test]
    fn create_genesis_ledger_dir_resolves_unclean_relative_data_dir() {
        let tmp = tempfile::tempdir().expect("create temp dir");
        let test_directory = tmp
            .path()
            .canonicalize()
            .expect("canonicalize temp dir for comparison");

        // Mirrors go's `filepath.Join(testDirectory, "test2", "..")`: joins
        // on a "test2" segment and then immediately backs out of it via
        // "..", leaving `data_dir` pointing back at `test_directory` itself
        // but with an unclean path string.
        let unclean_data_dir = test_directory.join("test2").join("..");

        let ledger_dir = create_genesis_ledger_dir(&unclean_data_dir, "myGenesisID")
            .expect("creation succeeds despite the unclean input path");

        assert!(ledger_dir.is_dir());
        assert_eq!(ledger_dir, test_directory.join("myGenesisID"));
    }
}

#[cfg(test)]
mod follower_resource_path_tests {
    //! Issue #1030: `node start --follow`'s ledger-open path must honor
    //! `config.json`'s per-resource directory overrides (`HotDataDir`/
    //! `ColdDataDir`/`TrackerDBDir`/`BlockDBDir`), the same as issue #953
    //! already wired for `participate`. These are genuine parity tests for
    //! go-algorand's `TestDefaultResourcePaths_Follower`,
    //! `TestConfiguredDataDirs_Follower`, and `TestConfiguredResourcePaths_Follower`
    //! (`node/follower_node_test.go`): they exercise the real
    //! `open_resource_ledger` function `run_start` calls for *every*
    //! `node start` invocation (follower or not — go's
    //! `EnsureAndResolveGenesisDirs` is likewise shared unchanged between
    //! `MakeFull` and `MakeFollower`), opening real SQLite files on a real
    //! temp directory rather than asserting against a `MockNode` surface.

    use super::*;

    fn genesis_relative_prefix(root: &std::path::Path) -> std::path::PathBuf {
        // Mirrors `run_start`'s own `data_dir.join(&genesis_id).join("ledger")`
        // layout.
        root.join("go-test-node-genesis").join("ledger")
    }

    /// `TestDefaultResourcePaths_Follower`: with no per-resource overrides
    /// configured, both the tracker and block databases land directly next
    /// to the ledger prefix inside the genesis directory.
    #[test]
    fn default_resource_paths_follower() {
        let root = tempfile::tempdir().unwrap();
        let ledger_prefix = genesis_relative_prefix(root.path());
        std::fs::create_dir_all(ledger_prefix.parent().unwrap()).unwrap();

        let cfg = algo_config::Local::default();
        let ledger = open_resource_ledger(&ledger_prefix, &cfg).expect("opens");
        drop(ledger);

        assert!(
            ledger_prefix
                .parent()
                .unwrap()
                .join("ledger.tracker.sqlite")
                .exists(),
            "tracker db must exist directly in the genesis dir when no overrides are set"
        );
        assert!(
            ledger_prefix
                .parent()
                .unwrap()
                .join("ledger.block.sqlite")
                .exists(),
            "block db must exist directly in the genesis dir when no overrides are set"
        );
    }

    /// `TestConfiguredDataDirs_Follower`: with `HotDataDir`/`ColdDataDir`
    /// set, the tracker db follows `HotDataDir` and the block db follows
    /// `ColdDataDir`.
    #[test]
    fn configured_data_dirs_follower() {
        let root = tempfile::tempdir().unwrap();
        let hot = tempfile::tempdir().unwrap();
        let cold = tempfile::tempdir().unwrap();
        let ledger_prefix = genesis_relative_prefix(root.path());
        std::fs::create_dir_all(ledger_prefix.parent().unwrap()).unwrap();

        let cfg = algo_config::Local {
            hot_data_dir: hot.path().to_string_lossy().into_owned(),
            cold_data_dir: cold.path().to_string_lossy().into_owned(),
            ..Default::default()
        };

        let ledger = open_resource_ledger(&ledger_prefix, &cfg).expect("opens");
        drop(ledger);

        assert!(
            hot.path().join("ledger.tracker.sqlite").exists(),
            "tracker db must follow HotDataDir"
        );
        assert!(
            cold.path().join("ledger.block.sqlite").exists(),
            "block db must follow ColdDataDir"
        );
        assert!(
            !ledger_prefix
                .parent()
                .unwrap()
                .join("ledger.tracker.sqlite")
                .exists(),
            "tracker db must not also be created in the default genesis dir"
        );
        assert!(
            !ledger_prefix
                .parent()
                .unwrap()
                .join("ledger.block.sqlite")
                .exists(),
            "block db must not also be created in the default genesis dir"
        );
    }

    /// `TestConfiguredResourcePaths_Follower`: individual `TrackerDBDir`/
    /// `BlockDBDir` overrides win over `HotDataDir`/`ColdDataDir`.
    #[test]
    fn configured_resource_paths_follower() {
        let root = tempfile::tempdir().unwrap();
        let hot = tempfile::tempdir().unwrap();
        let cold = tempfile::tempdir().unwrap();
        let tracker_dir = root.path().join("custom_tracker");
        let block_dir = root.path().join("custom_block");
        let ledger_prefix = genesis_relative_prefix(root.path());
        std::fs::create_dir_all(ledger_prefix.parent().unwrap()).unwrap();

        let cfg = algo_config::Local {
            hot_data_dir: hot.path().to_string_lossy().into_owned(),
            cold_data_dir: cold.path().to_string_lossy().into_owned(),
            tracker_db_dir: tracker_dir.to_string_lossy().into_owned(),
            block_db_dir: block_dir.to_string_lossy().into_owned(),
            ..Default::default()
        };

        let ledger = open_resource_ledger(&ledger_prefix, &cfg).expect("opens");
        drop(ledger);

        assert!(
            !hot.path().join("ledger.tracker.sqlite").exists(),
            "tracker db must not land in HotDataDir once TrackerDBDir overrides it"
        );
        assert!(
            tracker_dir.join("ledger.tracker.sqlite").exists(),
            "tracker db must follow the explicit TrackerDBDir override"
        );
        assert!(
            !cold.path().join("ledger.block.sqlite").exists(),
            "block db must not land in ColdDataDir once BlockDBDir overrides it"
        );
        assert!(
            block_dir.join("ledger.block.sqlite").exists(),
            "block db must follow the explicit BlockDBDir override"
        );
    }

    /// go: `TestEnsureAndResolveGenesisDirsError`
    /// (`config/config_test.go`) chmods a temp dir to write-denied
    /// (`0200`) and asserts `EnsureAndResolveGenesisDirs` fails with a
    /// "permission denied" error rather than silently creating nothing.
    /// `resolve_resource_paths` itself is a pure, infallible path-string
    /// computation (phase17 `parity_config_proto_sp.md`'s own note on this
    /// row), so go's constructor-error scenario doesn't map onto it
    /// directly -- but the real fallible step is the wiring call site's
    /// `create_dir_all` in [`open_resource_ledger`] (the same function
    /// `default_resource_paths_follower` above exercises on the happy
    /// path), which had no negative test. This closes that gap the same
    /// way `create_genesis_ledger_dir_fails_with_permission_denied_on_readonly_parent`
    /// (this file, `run_start_tests`) already closed it for the
    /// genesis-directory creation step.
    ///
    /// Unix-only: Windows ACLs don't honor the same `chmod`-based
    /// write-denial this go test (and this port of it) rely on.
    #[cfg(unix)]
    #[test]
    fn open_resource_ledger_fails_with_permission_denied_on_readonly_tracker_dir() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let ledger_prefix = genesis_relative_prefix(root.path());
        std::fs::create_dir_all(ledger_prefix.parent().unwrap()).unwrap();

        // A `TrackerDBDir` override pointing at a not-yet-created child of a
        // write-denied parent: `create_dir_all` must fail rather than
        // silently succeed or panic, mirroring go's `os.Chmod(dir, 0200)`.
        let readonly_parent = root.path().join("readonly_parent");
        std::fs::create_dir_all(&readonly_parent).unwrap();
        let tracker_dir = readonly_parent.join("custom_tracker");
        std::fs::set_permissions(&readonly_parent, std::fs::Permissions::from_mode(0o200))
            .expect("chmod parent dir to write-only");

        let cfg = algo_config::Local {
            tracker_db_dir: tracker_dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let result = open_resource_ledger(&ledger_prefix, &cfg);

        // Restore permissions before the `TempDir` guard tries to clean up,
        // mirroring go's own permission restoration.
        std::fs::set_permissions(&readonly_parent, std::fs::Permissions::from_mode(0o700))
            .expect("restore parent dir permissions");

        // `.err().expect(..)` rather than `.expect_err(..)`: the latter
        // requires the `Ok` type (`SqliteLedger`, which wraps a
        // `rusqlite::Connection` with no `Debug` impl) to implement `Debug`
        // for its panic message, which it doesn't.
        let err = result
            .err()
            .expect("directory creation under a write-only parent must fail");
        let msg = format!("{err:#}").to_lowercase();
        assert!(
            msg.contains("permission denied"),
            "expected a permission-denied error, got: {msg}"
        );
    }
}
