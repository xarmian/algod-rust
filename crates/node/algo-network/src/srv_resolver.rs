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

//! Async DNS SRV resolution for peer discovery.
//!
//! Matches the behaviour of go-algorand's `tools/network/bootstrap.go`:
//! resolves `_<service>._<protocol>.<name>` SRV records, stripping trailing
//! dots from targets.
//!
//! The [`SrvResolver`] trait abstracts DNS lookups for testability.
//! [`HickorySrvResolver`] is the production implementation backed by
//! [`hickory_resolver::Resolver`] with DNSSEC enabled by default.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use hickory_resolver::config::{ResolverConfig, ResolverOpts, ServerGroup, CLOUDFLARE, GOOGLE};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError as ResolveError};
use hickory_resolver::proto::op::{Query, ResponseCode};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use hickory_resolver::TokioResolver;
use thiserror::Error;
use tracing::{debug, info, warn};

/// Per-stage wall-clock budget for a single [`HickorySrvResolver`] lookup
/// attempt (issue #1614).
///
/// # Why this exists
///
/// `hickory_proto::dnssec::dnssec_dns_handle::DnssecDnsHandle::verify_response`
/// (confirmed by reading the pinned `hickory-proto` 0.25.2 source under
/// `~/.cargo/registry/src/.../hickory-proto-0.25.2/src/dnssec/dnssec_dns_handle/mod.rs`)
/// validates the DNSSEC signatures of the response's `answers`,
/// `name_servers`, **and `additionals`** sections — not just the RRset the
/// caller actually queried for. For an SRV lookup against
/// `mainnet.algorand.network` that means every relay hostname's own
/// additional-section glue record gets its own independent, recursive
/// DNSKEY/DS chain-of-trust walk (`verify_default_rrset` ->
/// `find_ds_records`/`fetch_ds_records` -> `handle.lookup(DNSKEY/DS query)`,
/// each hop re-entering `DnssecDnsHandle::send` via `clone_with_context`),
/// sequentially, one rrset at a time (`verify_rrsets`'s `for` loop `.await`s
/// each rrset before starting the next) — even though algod-rust's own
/// bootstrap flow (`discovery.rs` -> `resolve_addresses` -> plain
/// `"host:port"` strings later resolved by `TcpStream::connect`'s own,
/// separate, non-DNSSEC system resolution) never reads that additional
/// section at all. go-algorand's own `tools/network/dnssec` trustchain
/// walker has no equivalent: it authenticates only the queried RRset via a
/// fixed, shallow zone-ancestry walk.
///
/// A single problematic additional-section name is, by itself, non-fatal —
/// `verify_rrsets` degrades a failed rrset to `Proof::Bogus`/`Insecure`
/// rather than erroring the whole response — but hickory-proto's internal
/// `max_request_depth = 26` backstop (`xfer/dns_request.rs`) is neither
/// exposed on `ResolverOpts` nor overridable through the public
/// `TokioResolver`/`ResolverBuilder` API, so a pathological chain (one that
/// keeps re-fetching the same DS/SOA data, as documented upstream in
/// <https://github.com/hickory-dns/hickory-dns/issues/3974> for a related,
/// still-open DNSSEC-validation defect around insecure delegations) can
/// burn real wall-clock time retrying network round trips across up to ~70
/// candidate relay names before finally giving up on each one. On a
/// GitHub-Actions-runner network path that reproduced as ~70 "exceeded max
/// validation depth" log lines clustered in the final ~54ms of a 2-minute
/// `participate` startup window (issue #1614) — i.e. the *lookup itself*
/// doesn't necessarily error, it just consumes the caller's entire startup
/// budget before the (still-correct) SRV answer is ever returned. This was
/// **not reproducible** from this repo's own dev machine (a DNSSEC-validating
/// mainnet SRV lookup here completes in about a second every time — see
/// `dns_integration::test_mainnet_relay_srv_resolution`), consistent with
/// #1614's own framing that this is network-path-sensitive (a
/// systemd-resolved stub resolver in the runner's `/etc/resolv.conf`, or
/// simply higher real RTT/packet loss than this machine sees) rather than an
/// inherent defect in every DNSSEC-validating resolution of this response
/// shape.
///
/// Since hickory-resolver's public API offers no way to (a) scope DNSSEC
/// validation to only the queried RRset or (b) raise/override
/// `max_request_depth`, this bounds each individual resolver-stage attempt
/// (`system`/`fallback`/`default`, and the DNSSEC-disabled last-resort
/// fallback added below) so that one hung/slow validation walk can never by
/// itself consume the caller's whole startup window — it fails that one
/// stage and lets `lookup_srv`'s existing `system -> fallback -> default`
/// chain (plus the new last-resort stage) keep moving.
///
/// Worst case (issue #1702): a stage whose resolver cannot serve the root
/// DNSKEY fails after at most [`DNSSEC_PROBE_ATTEMPTS`] x
/// [`DNSSEC_PROBE_ATTEMPT_TIMEOUT`] = 10 s plus one 200 ms retry pause
/// (about 10.2 s), without ever starting the glue walk; a stage that passes
/// the probe is bounded by this 15 s budget *including* the probe. Three
/// validating stages therefore cost at most about 31 s against non-DNSSEC
/// resolvers (45 s if each stage passed its probe and then hung), plus the
/// last-resort lookup (15 s, no probe), still leaving headroom inside a
/// typical multi-minute node-startup window.
const DNSSEC_STAGE_TIMEOUT: Duration = Duration::from_secs(15);

/// Number of root-DNSKEY probe attempts per validating stage (issue #1702).
/// A timed-out attempt and a transient resolver error (SERVFAIL, transport
/// error; see [`HickorySrvResolver::probe_error_is_transient`]) are retried;
/// a definitive negative answer (empty, NXDOMAIN, NSEC-proven) is final.
const DNSSEC_PROBE_ATTEMPTS: u32 = 2;

/// Budget of one root-DNSKEY probe attempt (issue #1702), so a probe costs at
/// most `DNSSEC_PROBE_ATTEMPTS x DNSSEC_PROBE_ATTEMPT_TIMEOUT` = 10 s. The
/// generous per-attempt budget lets hickory's own UDP retry and a TCP
/// fallback for the ~1.2 KB root DNSKEY answer complete on a lossy or
/// high-RTT link, so a slow but working resolver is not cut off.
///
/// Every DNSSEC chain of trust starts at the root DNSKEY RRset: go's
/// `trustChain.ensure` (`tools/network/dnssec/trustchain.go`) authenticates
/// zones from `.` downwards, and go bounds each DNS query by
/// `dnssec.DefaultTimeout` = 1 s (`tools/network/dnssec/config.go:27`), so
/// against a resolver that carries no DNSSEC data go's stage *fails* after a
/// handful of one-second queries (`tools/network/bootstrap.go` then moves to
/// the next resolver; go never downgrades a stage to unvalidated data).
/// hickory instead walks DNSKEY/DS sub-queries for every additional-section
/// glue name (`DnssecDnsHandle::verify_rrsets`, hickory-proto 0.25.2
/// `dnssec/dnssec_dns_handle/mod.rs`), which against such a resolver runs to
/// [`DNSSEC_STAGE_TIMEOUT`] per stage. A resolver that cannot serve a
/// validating root DNSKEY answer cannot validate anything, so the probe fails
/// that stage fast, exactly as a failed validating lookup would, and the
/// chain moves on.
const DNSSEC_PROBE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// Pause before retrying a root-DNSKEY probe that failed with a transient
/// resolver error such as SERVFAIL (issue #1702).
const DNSSEC_PROBE_RETRY_DELAY: Duration = Duration::from_millis(200);

/// The time budgets of one resolver stage; production uses
/// [`StageTimeouts::PRODUCTION`], tests shrink them so stage behaviour can be
/// exercised against in-process stub servers in real (not mocked) time.
#[derive(Clone, Copy)]
struct StageTimeouts {
    /// Total budget of a stage, probe included.
    stage: Duration,
    /// Budget of one root-DNSKEY probe attempt.
    probe_attempt: Duration,
}

impl StageTimeouts {
    const PRODUCTION: Self = Self {
        stage: DNSSEC_STAGE_TIMEOUT,
        probe_attempt: DNSSEC_PROBE_ATTEMPT_TIMEOUT,
    };

    /// Worst-case duration of a stage whose probe fails: every attempt times
    /// out, with a retry pause between attempts, capped by the stage budget.
    #[cfg(test)]
    fn failed_probe_stage_worst_case(&self) -> Duration {
        (self.probe_attempt * DNSSEC_PROBE_ATTEMPTS
            + DNSSEC_PROBE_RETRY_DELAY * (DNSSEC_PROBE_ATTEMPTS - 1))
            .min(self.stage)
    }

    /// Worst-case probe time without pauses (attempts x attempt timeout).
    #[cfg(test)]
    fn probe_total(&self) -> Duration {
        self.probe_attempt * DNSSEC_PROBE_ATTEMPTS
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors produced during DNS SRV resolution.
#[derive(Debug, Error)]
pub enum SrvResolveError {
    /// The `name` argument was empty.
    #[error("no DNS lookup due to empty name")]
    EmptyName,

    /// The `protocol` argument was not one of `tcp`, `udp`, or `tls`.
    #[error("unsupported protocol '{0}' specified")]
    UnsupportedProtocol(String),

    /// All resolver attempts (system, fallback, default) failed.
    #[error("DNS SRV lookup failed: system({system}), fallback({fallback}), default({default})")]
    AllResolversFailed {
        /// Error from the system resolver.
        system: String,
        /// Error from the fallback resolver (or "not configured").
        fallback: String,
        /// Error from the default resolver.
        default: String,
    },

    /// A single resolver attempt failed.
    #[error("DNS SRV lookup failed: {0}")]
    ResolveFailed(#[from] ResolveError),

    /// A validated answer without records of the queried name, which go's
    /// `selectRRSet` refuses.
    #[error("no signature for {0} type SRV in DNS response")]
    NoSignature(String),

    /// [`HickorySrvResolver::lookup_srv_via_stage`] was called with
    /// [`ResolverStage::Fallback`] but no fallback address is configured (or
    /// the configured address does not parse as an IP).
    #[error("fallback resolver not configured or address invalid")]
    FallbackNotConfigured,

    /// The root-DNSKEY probe that precedes every validating stage failed
    /// (timeout, resolver error such as SERVFAIL, or empty answer): the
    /// resolver cannot serve DNSSEC data, as opposed to the SRV query itself
    /// failing. The stage is failed without starting the SRV lookup.
    #[error("DNS resolver cannot serve DNSSEC (root DNSKEY probe failed): {0}")]
    DnssecProbeFailed(String),

    /// A resolver-stage attempt did not complete within
    /// [`DNSSEC_STAGE_TIMEOUT`] (issue #1614: guards against a hung/slow
    /// DNSSEC chain-of-trust walk consuming the caller's entire startup
    /// budget).
    #[error("DNS SRV lookup timed out after {0:?}")]
    Timeout(Duration),
}

// ---------------------------------------------------------------------------
// ResolverStage
// ---------------------------------------------------------------------------

/// Selects a single stage of [`HickorySrvResolver`]'s
/// `system -> fallback -> default` resolution chain, bypassing the automatic
/// fallthrough that [`SrvResolver::lookup_srv`] performs.
///
/// Exists so tests can force resolution through exactly one named resolver
/// (mirroring go-algorand's `tools/network.ResolveController`, which exposes
/// `SystemResolver()`/`FallbackResolver()`/`DefaultResolver()` as separately
/// callable methods) without changing `lookup_srv`'s own default behaviour,
/// which always tries all three stages in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverStage {
    /// The OS-configured system resolver.
    System,
    /// The configured fallback DNS server (errors with
    /// [`SrvResolveError::FallbackNotConfigured`] if none is set or it fails
    /// to parse as an IP address).
    Fallback,
    /// The well-known public default resolver (Cloudflare + Google).
    Default,
}

// ---------------------------------------------------------------------------
// SrvRecord
// ---------------------------------------------------------------------------

/// A single DNS SRV record with the trailing dot stripped from the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// Target hostname (without trailing dot).
    pub target: String,
    /// Port number for the service.
    pub port: u16,
    /// Priority (lower is preferred).
    pub priority: u16,
    /// Weight (higher is preferred among equal-priority records).
    pub weight: u16,
}

// ---------------------------------------------------------------------------
// SrvResolver trait
// ---------------------------------------------------------------------------

/// Trait for DNS SRV resolution, enabling mock implementations in tests.
///
/// The method returns a boxed future because Rust 2021 does not support
/// `async fn` in traits without the `async-trait` crate.
pub trait SrvResolver: Send + Sync {
    /// Look up SRV records for `_<service>._<protocol>.<name>`.
    fn lookup_srv(
        &self,
        service: &str,
        protocol: &str,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SrvRecord>, SrvResolveError>> + Send + '_>>;
}

// ---------------------------------------------------------------------------
// Resolver options
// ---------------------------------------------------------------------------

/// Apply the `ResolverOpts` every [`HickorySrvResolver`]-built `TokioResolver`
/// must use, setting `validate` per the caller's DNSSEC-enforcement setting.
///
/// Split out from the resolver-builder methods so a test can assert on the
/// resulting `ResolverOpts` directly (mirrors [`Self::default_resolver_config`]
/// / [`Self::fallback_resolver_config`]'s testability split).
///
/// # `edns0` (issue #1600 root cause)
///
/// `hickory_resolver::config::ResolverOpts::edns0` defaults to `false`, and
/// none of this module's resolver builders used to override it. That default
/// only matters for the *initial* query hickory-resolver constructs
/// (`resolver.rs`'s `Resolver::lookup` sets `DnsRequestOptions::use_edns =
/// self.options.edns0`) — but that same `DnsRequestOptions` is threaded
/// through to every DNSKEY/DS sub-query hickory-proto's
/// `dnssec_dns_handle::verify_dnskey_rrset`/`find_ds_records` issue while
/// walking the chain of trust (`hickory_proto::xfer::dns_handle::build_request`
/// only attaches an EDNS OPT record — and only then sizes it to the
/// recommended 1232-byte payload — when `options.use_edns` is set).
///
/// With `edns0` left `false`, every one of those queries goes out with no
/// EDNS OPT record at all; `DnssecDnsHandle::send` (which unconditionally
/// needs DNSSEC-OK set to receive RRSIG/DNSKEY data) then has to insert one
/// itself via `Edns::default()`, whose `max_payload` is the bare legacy
/// non-EDNS minimum of 512 bytes (RFC 6891) — nowhere near enough for a
/// zone like `mainnet.algorand.network`, whose real SRV response carries
/// ~70 relay records plus RRSIGs and additional-section glue. Every UDP
/// response for that zone gets truncated (`TC=1`), forcing a TCP-fallback
/// retry for essentially every query the DNSSEC chain-of-trust walk makes;
/// each retry re-enters `DnssecDnsHandle::send` through a freshly cloned
/// handle (`clone_with_context`, which increments `request_depth`), and
/// enough of those compounding retries across the ~70 additional-section
/// names eventually exceed hickory-proto's fixed `max_request_depth = 26`
/// backstop (`dnssec_dns_handle/mod.rs`), surfacing as "exceeded max
/// validation depth" — even though the actual delegation chain (root ->
/// `.network` -> `algorand.network`) is only a few levels deep.
///
/// Setting `edns0 = true` makes hickory's own `build_request` attach an
/// EDNS OPT record sized to the recommended 1232-byte payload *before* the
/// DNSSEC handle ever touches it; `Edns::enable_dnssec` only flips the
/// DNSSEC-OK flag and never shrinks an existing `max_payload`, so every
/// query in the chain — not just the top-level SRV lookup — keeps the
/// larger buffer and stops triggering truncation-driven retries. This
/// mirrors what every production DNS resolver (including go-algorand's own
/// `tools/network/dnssec` resolver) does unconditionally; leaving `edns0`
/// at hickory's bare default was algod-rust's own configuration gap, not an
/// upstream hickory-dns defect.
fn apply_resolver_opts(opts: &mut ResolverOpts, validate: bool) {
    opts.validate = validate;
    opts.try_tcp_on_error = true;
    opts.edns0 = true;
    // hickory 0.26 (issue #1828): with the default `num_concurrent_reqs = 2`
    // the pool races two name servers; when a large DNSSEC answer (root or
    // `network.` DNSKEY, the SRV set) is truncated over UDP, the TCP retry of
    // one racer can lose to the other racer's still-in-flight truncated UDP
    // reply, which then fails the lookup with "response was truncated; TCP
    // already tried" and surfaces as `DnssecBogus` on the DS/DNSKEY chain.
    // Querying one name server at a time (falling through to the next only on
    // error) makes the TCP retry deterministic. Reproduced live against the
    // mainnet SRV set with 0.26.3; 0.25 did not race this way.
    opts.num_concurrent_reqs = 1;
}

// ---------------------------------------------------------------------------
// HickorySrvResolver
// ---------------------------------------------------------------------------

/// Production [`SrvResolver`] backed by hickory-resolver with DNSSEC.
///
/// Mirrors go-algorand's `readFromSRV` resolver chain:
/// 1. Try the system resolver (OS-configured DNS servers).
/// 2. If that fails and a fallback address is configured, try the fallback.
/// 3. If that also fails (or no fallback was provided), try a default
///    resolver (Cloudflare + Google).
pub struct HickorySrvResolver {
    /// Optional fallback DNS server address (IP or hostname).
    fallback_dns: Option<String>,

    /// Whether every resolver this instance builds validates DNSSEC.
    ///
    /// Mirrors go's `config.Local::DNSSecuritySRVEnforced()`
    /// (`config/localTemplate.go:729-731`), which `getDNSAddrs`
    /// (`network/wsNetwork.go`) passes as `resolveSRVRecords`'s `secure`
    /// argument, flowing into `tools/network/resolveController.go`'s
    /// `ResolveController` — a `false` there returns a plain non-validating
    /// `net.Resolver`-backed resolver instead of a
    /// `dnssec.MakeDnssecResolver(...)`-backed one. Issue #1314: this used
    /// to be hardcoded `true` unconditionally with no way to disable it.
    validate_dnssec: bool,
}

impl HickorySrvResolver {
    /// Create a new resolver with DNSSEC validation enabled (go's default:
    /// `DNSSecurityFlags`'s SRV bit set).
    ///
    /// `fallback_dns` is an optional IP address (e.g. `"8.8.8.8"`) used as a
    /// fallback when the system resolver fails, mirroring go-algorand's
    /// `fallbackDNSResolverAddress` parameter.
    pub fn new(fallback_dns: Option<String>) -> Self {
        Self {
            fallback_dns,
            validate_dnssec: true,
        }
    }

    /// Create a new resolver with an explicit DNSSEC-validation setting,
    /// mirroring go's `config.Local::DNSSecuritySRVEnforced()` (issue
    /// #1314). Callers with a loaded `Local` config (e.g. `participate`)
    /// should use this instead of [`Self::new`] so an operator's explicit
    /// `DNSSecurityFlags` override actually takes effect.
    pub fn new_with_dnssec_validation(fallback_dns: Option<String>, validate_dnssec: bool) -> Self {
        Self {
            fallback_dns,
            validate_dnssec,
        }
    }

    /// Build a hickory [`TokioResolver`] with the given config, enabling
    /// DNSSEC validation only when `validate` is set.
    fn build_resolver(config: ResolverConfig, validate: bool) -> TokioResolver {
        let provider = TokioRuntimeProvider::default();
        let mut builder = TokioResolver::builder_with_config(config, provider);
        apply_resolver_opts(builder.options_mut(), validate);
        builder
            .build()
            .expect("resolver build only fails on invalid TLS/QUIC config; ours is plain UDP/TCP")
    }

    /// Build a system resolver (uses OS DNS configuration).
    ///
    /// Uses `builder_tokio()` which reads `/etc/resolv.conf` on Unix or the
    /// registry on Windows to discover the system's DNS servers.
    fn system_resolver(validate: bool) -> Result<TokioResolver, ResolveError> {
        let mut builder = TokioResolver::builder_tokio().map_err(|e| {
            warn!("failed to read system DNS config: {e}");
            e
        })?;
        apply_resolver_opts(builder.options_mut(), validate);
        builder.build()
    }

    /// Build the [`ResolverConfig`] for a fallback resolver targeting a
    /// specific DNS server IP, or `None` if `addr` doesn't parse as an IP
    /// address.
    ///
    /// Split out from [`Self::fallback_resolver`] so tests can inspect the
    /// resulting name-server list without building a live `TokioResolver` —
    /// mirrors go-algorand's `ResolveController.FallbackResolver()`, whose
    /// tests (`tools/network/resolveController_test.go`'s
    /// `TestFallbackResolver`/`TestFallbackResolverInvalidAddress`) assert
    /// on `EffectiveResolverDNS()` (a valid address is used verbatim; an
    /// invalid one causes the fallback to be unavailable, so callers degrade
    /// to the default resolver instead of panicking).
    fn fallback_resolver_config(addr: &str) -> Option<ResolverConfig> {
        let ip: IpAddr = match addr.parse() {
            Ok(ip) => ip,
            Err(e) => {
                warn!("failed to parse fallback DNS address '{addr}': {e}");
                return None;
            }
        };
        let ips = [ip];
        let group = ServerGroup {
            ips: &ips,
            server_name: "",
            path: "",
        };
        Some(ResolverConfig::udp_and_tcp(&group))
    }

    /// Build a fallback resolver targeting a specific DNS server IP.
    fn fallback_resolver(addr: &str, validate: bool) -> Option<TokioResolver> {
        let config = Self::fallback_resolver_config(addr)?;
        Some(Self::build_resolver(config, validate))
    }

    /// Build the [`ResolverConfig`] for the default resolver, using
    /// well-known public DNS servers (Cloudflare + Google) — mirrors
    /// go-algorand's `ResolveController.DefaultResolver()`
    /// (`defaultDNSAddress`/`dnssec.DefaultDnssecAwareNSServers`). Split out
    /// from [`Self::default_resolver`] for the same testability reason as
    /// [`Self::fallback_resolver_config`].
    fn default_resolver_config() -> ResolverConfig {
        // Combine Cloudflare and Google name servers for redundancy.
        let mut name_servers: Vec<_> = CLOUDFLARE.udp_and_tcp().collect();
        name_servers.extend(GOOGLE.udp_and_tcp());
        ResolverConfig::from_name_servers(name_servers)
    }

    /// Build a default resolver using well-known public DNS servers
    /// (Cloudflare + Google), mirroring go-algorand's `DefaultResolver`.
    fn default_resolver(validate: bool) -> TokioResolver {
        Self::build_resolver(Self::default_resolver_config(), validate)
    }

    /// Perform an SRV lookup using the given resolver, returning parsed
    /// [`SrvRecord`]s, sorted by priority and weight-randomized within each
    /// priority tier (see [`sort_and_randomize_srv_records`]).
    ///
    /// `hickory_resolver`'s `srv_lookup` returns records in whatever order
    /// the DNS response carried them in — unlike Go's `net.Resolver`/
    /// `dnssec.Resolver` (`tools/network/resolver.go`'s `LookupSRV` doc
    /// comment: "The returned records are sorted by priority and randomized
    /// by weight within a priority"), it performs no RFC 2782 ordering, so
    /// that ordering has to be applied here explicitly.
    async fn do_lookup(
        resolver: &TokioResolver,
        srv_name: &str,
    ) -> Result<Vec<SrvRecord>, SrvResolveError> {
        let lookup = resolver.srv_lookup(srv_name).await?;
        let validated = resolver.options().validate;
        let mut records = srv_records(lookup.query(), lookup.answers(), validated)?;
        sort_and_randomize_srv_records(&mut records);
        Ok(records)
    }

    /// One resolver stage (the single production path used by
    /// [`SrvResolver::lookup_srv`] and [`Self::lookup_srv_via_stage`]).
    ///
    /// A validating `resolver` is first probed with
    /// [`Self::probe_root_dnskey`]; if it cannot serve a validating root
    /// DNSKEY answer the stage FAILS fast (like go, which fails the stage
    /// rather than downgrading it; unvalidated data is only ever returned by
    /// `lookup_srv`'s final last-resort step) and the glue-walking SRV lookup
    /// never starts. The probe and the lookup together are bounded by
    /// `timeouts.stage` (issue #1614/#1702).
    async fn lookup_stage(
        resolver: &TokioResolver,
        srv_name: &str,
        timeouts: StageTimeouts,
    ) -> Result<Vec<SrvRecord>, SrvResolveError> {
        let stage = async {
            if resolver.options().validate {
                Self::probe_root_dnskey(resolver, timeouts.probe_attempt).await?;
            }
            Self::do_lookup(resolver, srv_name).await
        };
        Self::bound(stage, timeouts.stage).await
    }

    /// Ask the validating `resolver` for the root DNSKEY RRset (validated
    /// against the trust anchor by hickory). A timeout, a resolver error
    /// (e.g. SERVFAIL) or an empty answer counts as "cannot validate" and
    /// fails the stage with [`SrvResolveError::DnssecProbeFailed`]. A
    /// timed-out attempt and a transient resolver error (see
    /// [`Self::probe_error_is_transient`]) are retried, up to
    /// [`DNSSEC_PROBE_ATTEMPTS`] attempts in total (after
    /// [`DNSSEC_PROBE_RETRY_DELAY`] for an error); the cause is logged at INFO
    /// and carried in the returned error.
    async fn probe_root_dnskey(
        resolver: &TokioResolver,
        attempt_timeout: Duration,
    ) -> Result<(), SrvResolveError> {
        for attempt in 1..=DNSSEC_PROBE_ATTEMPTS {
            let last_attempt = attempt == DNSSEC_PROBE_ATTEMPTS;
            let probe = resolver.lookup(".", RecordType::DNSKEY);
            match tokio::time::timeout(attempt_timeout, probe).await {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => {
                    if last_attempt || !Self::probe_error_is_transient(&e) {
                        info!("DNS root DNSKEY probe failed ({e}); failing this stage");
                        return Err(SrvResolveError::DnssecProbeFailed(e.to_string()));
                    }
                    info!("DNS root DNSKEY probe attempt {attempt} errored ({e}); retrying");
                    tokio::time::sleep(DNSSEC_PROBE_RETRY_DELAY).await;
                }
                Err(_elapsed) => {
                    info!("DNS root DNSKEY probe attempt {attempt} timed out");
                }
            }
        }
        let total = attempt_timeout * DNSSEC_PROBE_ATTEMPTS;
        info!("DNS root DNSKEY probe timed out after {total:?}; failing this stage");
        Err(SrvResolveError::DnssecProbeFailed(format!(
            "timed out after {total:?}"
        )))
    }

    /// A probe error worth one retry: everything except a definitive
    /// negative answer (an empty NOERROR or NXDOMAIN answer, or a
    /// DNSSEC-proven negative via NSEC). Note hickory's validating handle
    /// reports an unauthenticated negative response, which includes a
    /// SERVFAIL, as a plain protocol message error ("could not validate
    /// negative response missing SOA", `dnssec_dns_handle::check_nsec`), and
    /// drops records whose proof is bogus before that point, so a SERVFAIL
    /// and a validation failure cannot be told apart by error kind; both
    /// therefore get the single (cheap, 200 ms-paused) retry, which cannot
    /// turn a failure into a success unless the resolver answers properly.
    fn probe_error_is_transient(e: &ResolveError) -> bool {
        match e {
            ResolveError::Dns(DnsError::NoRecordsFound(no_records)) => !matches!(
                no_records.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            ),
            ResolveError::Dns(DnsError::Nsec { .. }) => false,
            _ => true,
        }
    }

    /// Runs `fut` under a `budget`-length [`tokio::time::timeout`],
    /// converting an elapsed deadline into [`SrvResolveError::Timeout`] and
    /// the future's own error into [`SrvResolveError`].
    ///
    /// The one timeout helper, used by [`Self::lookup_stage`] in production
    /// and by tests, which also drive it with a synthetic never-resolving
    /// future (`std::future::pending`) to exercise the timeout conversion
    /// without a real, network-bound lookup.
    async fn bound<T, E, F>(fut: F, budget: Duration) -> Result<T, SrvResolveError>
    where
        F: Future<Output = Result<T, E>>,
        E: Into<SrvResolveError>,
    {
        match tokio::time::timeout(budget, fut).await {
            Ok(result) => result.map_err(Into::into),
            Err(_elapsed) => Err(SrvResolveError::Timeout(budget)),
        }
    }

    /// Look up SRV records through exactly one named [`ResolverStage`],
    /// rather than `lookup_srv`'s automatic `system -> fallback -> default`
    /// fallthrough chain.
    ///
    /// This is the Rust equivalent of go-algorand's
    /// `ResolveController.SystemResolver()`/`FallbackResolver()`/
    /// `DefaultResolver()` being separately callable: it lets a test force
    /// resolution through (and observe the result/error of) one specific
    /// stage, matching `resolver_test.go`'s
    /// `TestResolverWithDefaultDNSResolution`/
    /// `TestResolverWithCloudflareDNSResolution`/
    /// `TestResolverWithInvalidDNSResolution` and
    /// `resolveController_test.go`'s `TestRealNamesWithResolver`. It does
    /// not change `lookup_srv`'s own default fallthrough behaviour at all.
    pub async fn lookup_srv_via_stage(
        &self,
        service: &str,
        protocol: &str,
        name: &str,
        stage: ResolverStage,
    ) -> Result<Vec<SrvRecord>, SrvResolveError> {
        if name.is_empty() {
            return Err(SrvResolveError::EmptyName);
        }
        if protocol != "tcp" && protocol != "udp" && protocol != "tls" {
            return Err(SrvResolveError::UnsupportedProtocol(protocol.to_string()));
        }
        let srv_name = format!("_{service}._{protocol}.{name}");

        match stage {
            ResolverStage::System => {
                let resolver = Self::system_resolver(self.validate_dnssec)?;
                Self::lookup_stage(&resolver, &srv_name, StageTimeouts::PRODUCTION).await
            }
            ResolverStage::Fallback => {
                let addr = self
                    .fallback_dns
                    .as_ref()
                    .ok_or(SrvResolveError::FallbackNotConfigured)?;
                let resolver = Self::fallback_resolver(addr, self.validate_dnssec)
                    .ok_or(SrvResolveError::FallbackNotConfigured)?;
                Self::lookup_stage(&resolver, &srv_name, StageTimeouts::PRODUCTION).await
            }
            ResolverStage::Default => {
                let resolver = Self::default_resolver(self.validate_dnssec);
                Self::lookup_stage(&resolver, &srv_name, StageTimeouts::PRODUCTION).await
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 2782 priority sort + weighted randomization
// ---------------------------------------------------------------------------

/// Sort `records` by priority (ascending) and, within each priority tier,
/// weighted-randomize the order per RFC 2782 — a direct port of go-algorand's
/// `tools/network/dnssec.srvRecArray.sortAndRand()`
/// (`tools/network/dnssec/sort.go`), which both go's stdlib `net.Resolver`
/// and go-algorand's own `dnssec.Resolver` apply to every `LookupSRV` result.
fn sort_and_randomize_srv_records(records: &mut [SrvRecord]) {
    records.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.weight.cmp(&b.weight))
    });

    let mut i = 0usize;
    for j in 1..records.len() {
        if records[i].priority != records[j].priority {
            randomize_weighted_range(records, i, j);
            i = j;
        }
    }
    randomize_weighted_range(records, i, records.len());
}

/// Weighted-random shuffle of `records[start..end]` (a single priority
/// tier), per RFC 2782's SRV selection algorithm — a direct port of go's
/// `srvRecArray.randomize`.
fn randomize_weighted_range(records: &mut [SrvRecord], start: usize, end: usize) {
    use rand::RngExt;

    let mut sum: u32 = records[start..end].iter().map(|r| r.weight as u32).sum();
    let mut start = start;
    let mut rng = rand::rng();
    while sum > 0 && end > start {
        // Choose a uniform random number between 0 and the sum (inclusive).
        let num = rng.random_range(0..=sum);
        let mut running_sum: u32 = 0;
        for i in start..end {
            running_sum += records[i].weight as u32;
            if running_sum >= num {
                records.swap(start, i);
                break;
            }
        }
        sum -= records[start].weight as u32;
        start += 1;
    }
}

impl SrvResolver for HickorySrvResolver {
    fn lookup_srv(
        &self,
        service: &str,
        protocol: &str,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SrvRecord>, SrvResolveError>> + Send + '_>> {
        let service = service.to_string();
        let protocol = protocol.to_string();
        let name = name.to_string();

        Box::pin(async move {
            // 1. Validate inputs.
            if name.is_empty() {
                debug!("no DNS lookup due to empty name");
                return Err(SrvResolveError::EmptyName);
            }
            if protocol != "tcp" && protocol != "udp" && protocol != "tls" {
                return Err(SrvResolveError::UnsupportedProtocol(protocol));
            }

            // 2. Construct the SRV query name: _<service>._<protocol>.<name>
            let srv_name = format!("_{service}._{protocol}.{name}");

            // 3. Build the stage resolvers and run the chain.
            let validate = self.validate_dnssec;
            let builders = ChainBuilders {
                system: Box::new(move || Self::system_resolver(validate)),
                fallback: self.fallback_dns.clone().map(|addr| {
                    let log_addr = addr.clone();
                    let build: FallbackBuilder =
                        Box::new(move || Self::fallback_resolver(&addr, validate));
                    (log_addr, build)
                }),
                default: Box::new(move || Self::default_resolver(validate)),
                last_resort: validate.then(|| -> Box<dyn FnOnce() -> TokioResolver + Send> {
                    Box::new(|| Self::default_resolver(false))
                }),
            };
            Self::run_chain(&srv_name, builders, StageTimeouts::PRODUCTION).await
        })
    }
}

/// Builder of the fallback resolver (`None`: the address does not parse).
type FallbackBuilder = Box<dyn FnOnce() -> Option<TokioResolver> + Send>;

/// Lazy builders for the resolvers of one `lookup_srv` chain: each is only
/// invoked when its stage is reached, so a successful first stage builds
/// exactly one resolver.
struct ChainBuilders {
    system: Box<dyn FnOnce() -> Result<TokioResolver, ResolveError> + Send>,
    /// Fallback address (for logging) and its builder (`None` result: the
    /// address does not parse).
    fallback: Option<(String, FallbackBuilder)>,
    default: Box<dyn FnOnce() -> TokioResolver + Send>,
    /// Non-validating resolver for the last resort; `None` when the operator
    /// disabled DNSSEC (every stage was already non-validating).
    last_resort: Option<Box<dyn FnOnce() -> TokioResolver + Send>>,
}

impl HickorySrvResolver {
    /// The `system -> fallback -> default -> last resort` chain of
    /// [`SrvResolver::lookup_srv`], over lazy resolver builders so tests can
    /// drive it with in-process stub servers.
    ///
    /// Every validating stage goes through [`Self::lookup_stage`]; a stage
    /// never returns unvalidated data. The last resort is tried exactly once,
    /// only after all validating stages failed.
    async fn run_chain(
        srv_name: &str,
        builders: ChainBuilders,
        timeouts: StageTimeouts,
    ) -> Result<Vec<SrvRecord>, SrvResolveError> {
        let ChainBuilders {
            system,
            fallback,
            default,
            last_resort,
        } = builders;
        // 1. System resolver first.
        let sys_err: String = match system() {
            Ok(resolver) => match Self::lookup_stage(&resolver, srv_name, timeouts).await {
                Ok(records) => return Ok(records),
                Err(e) => {
                    info!("DNS SRV lookup failed with system resolver: {e}");
                    e.to_string()
                }
            },
            Err(e) => {
                info!("failed to create system resolver: {e}");
                e.to_string()
            }
        };

        // 2. If system fails and fallback is configured, try fallback.
        let fb_err: String = match fallback {
            Some((fallback_addr, build)) => match build() {
                Some(resolver) => match Self::lookup_stage(&resolver, srv_name, timeouts).await {
                    Ok(records) => return Ok(records),
                    Err(e) => {
                        info!(
                            "DNS SRV lookup failed with fallback '{fallback_addr}' resolver: {e}"
                        );
                        e.to_string()
                    }
                },
                None => "fallback address could not be parsed".to_string(),
            },
            None => "not configured".to_string(),
        };

        // 3. Default resolver (well-known public DNS).
        let default_resolver = default();
        let default_err: String =
            match Self::lookup_stage(&default_resolver, srv_name, timeouts).await {
                Ok(records) => return Ok(records),
                Err(e) => {
                    info!("DNS SRV lookup failed with default resolver: {e}");
                    e.to_string()
                }
            };

        // 4. Last resort (issue #1614): every validating stage above failed
        //    or timed out, so retry once through the default resolver with
        //    DNSSEC validation switched off. This is the ONLY place
        //    unvalidated data can be returned, and only after ALL validating
        //    stages failed (a later DNSSEC-capable stage therefore always
        //    wins over an earlier resolver that cannot validate). It is a
        //    deliberate availability fallback that go-algorand does not have
        //    (go fails the whole lookup), kept from #1614 for hickory
        //    glue-walk failures the bootstrap flow never reads
        //    (`discovery.rs` re-resolves relay addresses separately). Only
        //    present when `validate_dnssec` is set: an operator who already
        //    disabled validation gets no extra stage.
        if let Some(build) = last_resort {
            let resolver = build();
            warn!(
                "all DNSSEC-validating DNS SRV lookup stages failed or timed out for '{srv_name}' \
                 (system: {sys_err}; fallback: {fb_err}; default: {default_err}); retrying \
                 once via the default resolver with DNSSEC validation disabled as a last \
                 resort (hickory-dns #3974, algod-rust #1614/#1702)"
            );
            match Self::lookup_stage(&resolver, srv_name, timeouts).await {
                Ok(records) => return Ok(records),
                Err(e) => {
                    info!(
                        "DNS SRV lookup also failed with the DNSSEC-disabled last-resort resolver: {e}"
                    );
                }
            }
        }

        Err(SrvResolveError::AllResolversFailed {
            system: sys_err,
            fallback: fb_err,
            default: default_err,
        })
    }
}

// ---------------------------------------------------------------------------
// Helper function
// ---------------------------------------------------------------------------

/// Resolve SRV records and return `"host:port"` address strings.
///
/// This is the Rust equivalent of go-algorand's `ReadFromSRV` function:
/// it queries for SRV records, strips trailing dots from targets, and
/// formats each record as `"host:port"`.
pub async fn resolve_addresses(
    resolver: &dyn SrvResolver,
    service: &str,
    protocol: &str,
    name: &str,
) -> Result<Vec<String>, SrvResolveError> {
    let records = resolver.lookup_srv(service, protocol, name).await?;
    let addrs = records
        .into_iter()
        .map(|r| format!("{}:{}", r.target, r.port))
        .collect();
    Ok(addrs)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The relays of an SRV answer. Validating (go `dnssec.Resolver.LookupSRV`):
/// only the queried name's records count ([`answers_for_query`]) and an answer
/// without any is a failed lookup. Not validating (`net.Resolver.LookupSRV`):
/// every SRV record of the answer counts, so a CNAME is followed.
fn srv_records(
    query: &Query,
    answers: &[Record],
    validated: bool,
) -> Result<Vec<SrvRecord>, SrvResolveError> {
    let srv = |record: &Record| match &record.data {
        // go `ReadFromSRV` drops one trailing dot; the root target `.` is kept
        RData::SRV(srv) => {
            let target = srv.target.to_string();
            Some(SrvRecord {
                target: target.strip_suffix('.').unwrap_or(&target).to_string(),
                port: srv.port,
                priority: srv.priority,
                weight: srv.weight,
            })
        }
        _ => None,
    };
    if !validated {
        return Ok(answers.iter().filter_map(srv).collect());
    }
    let own: Vec<_> = answers_for_query(query, answers).filter_map(srv).collect();
    if own.is_empty() {
        let name = query.name().to_lowercase().to_string();
        return Err(SrvResolveError::NoSignature(name));
    }
    Ok(own)
}

/// The answer records that a validated `query` may use: those owned by the queried name
/// and of its class. go v5.1.1 binds every DNSSEC answer to its query
/// (`selectRRSet`, #6783): a response may also carry RRsets of other names
/// (genuinely signed, e.g. replayed from another bootstrap domain), and
/// hickory returns the whole answer section unfiltered when the queried name is
/// present. A CNAME is not followed (go: "rejects a CNAME for a TXT query").
/// A bootstrap SRV/TXT name served through a CNAME therefore fails, as in
/// go. Keep in sync with the copy in `algo-p2p/src/dnsaddr.rs` (algo-p2p cannot depend on algo-network).
fn answers_for_query<'a>(
    query: &'a Query,
    answers: &'a [Record],
) -> impl Iterator<Item = &'a Record> {
    answers
        .iter()
        .filter(move |r| r.dns_class == query.query_class() && r.name == *query.name())
}

#[cfg(test)]
mod tests {

    /// go v5.1.1 `TestQueryAdvertisesReducedEDNSBuffer` /
    /// `TestQueryServerFallsBackToTCPOn{UDPError,Truncation}`: go's DNSSEC client
    /// advertises a 1232-byte EDNS UDP buffer (DNS Flag Day 2020), sets the DO
    /// bit and retries over TCP on a UDP error or a truncated answer. The
    /// delegated hickory resolvers get the same through their options.
    #[test]
    fn resolver_opts_match_gos_dnssec_client() {
        let mut opts = ResolverOpts::default();
        apply_resolver_opts(&mut opts, true);
        assert!(opts.validate, "DO bit and validation");
        assert!(opts.edns0);
        assert_eq!(opts.edns_payload_len, 1232);
        assert!(opts.try_tcp_on_error);
    }

    /// go v5.1.1 `TestSelectRRSet`: only the records of the queried name are
    /// used; a signed RRset of another name in the same answer is not.
    #[test]
    fn answers_for_query_keeps_only_the_queried_name() {
        use hickory_resolver::proto::rr::rdata::SRV;
        use hickory_resolver::proto::rr::Name;
        let srv = |owner: &str, target: &str| {
            Record::from_rdata(
                Name::from_ascii(owner).unwrap(),
                60,
                RData::SRV(SRV::new(1, 1, 4160, Name::from_ascii(target).unwrap())),
            )
        };
        let wanted = srv("_algobootstrap._tcp.wanted.test.", "relay.wanted.test.");
        let foreign = srv("_algobootstrap._tcp.foreign.test.", "relay.foreign.test.");
        let answers = vec![foreign.clone(), wanted.clone()];
        // the query name's case does not matter
        for qname in [
            "_algobootstrap._tcp.wanted.test.",
            "_ALGOBOOTSTRAP._tcp.WANTED.Test.",
        ] {
            let query = Query::query(Name::from_ascii(qname).unwrap(), RecordType::SRV);
            let kept: Vec<&Record> = answers_for_query(&query, &answers).collect();
            assert_eq!(kept, vec![&wanted], "{qname}");
        }
        // an answer that only has another name's records yields nothing
        let query = Query::query(
            Name::from_ascii("_algobootstrap._tcp.wanted.test.").unwrap(),
            RecordType::SRV,
        );
        assert_eq!(answers_for_query(&query, &[foreign]).count(), 0);
    }

    /// go `dnssec.Resolver.LookupSRV` and `net.Resolver.LookupSRV` read the same
    /// answer differently.
    #[test]
    fn srv_records_are_read_as_the_resolver_in_use_reads_them() {
        use hickory_resolver::proto::rr::rdata::SRV;
        use hickory_resolver::proto::rr::Name;
        let name = |n: &str| Name::from_ascii(n).unwrap();
        let srv = |owner: &str, target: &str| {
            Record::from_rdata(
                name(owner),
                60,
                RData::SRV(SRV::new(1, 2, 4160, name(target))),
            )
        };
        let query = Query::query(name("_algobootstrap._tcp.Wanted.test."), RecordType::SRV);
        let own = srv("_algobootstrap._tcp.wanted.test.", "relay.wanted.test.");
        let root = srv("_algobootstrap._tcp.wanted.test.", ".");
        let foreign = srv("_algobootstrap._tcp.foreign.test.", "relay.foreign.test.");
        let answers = [foreign.clone(), own, root];
        let targets = |validated| -> Vec<String> {
            let records = srv_records(&query, &answers, validated).unwrap();
            records.into_iter().map(|r| r.target).collect()
        };
        assert_eq!(targets(true), ["relay.wanted.test", ""]);
        assert_eq!(
            targets(false),
            ["relay.foreign.test", "relay.wanted.test", ""]
        );
        // the next resolver is asked, instead of the domain having no relays
        assert_eq!(
            srv_records(&query, &[foreign], true)
                .unwrap_err()
                .to_string(),
            "no signature for _algobootstrap._tcp.wanted.test. type SRV in DNS response"
        );
    }
    use super::*;

    // -----------------------------------------------------------------------
    // Mock resolver for unit tests
    // -----------------------------------------------------------------------

    /// A mock [`SrvResolver`] that returns a pre-configured list of records.
    struct MockSrvResolver {
        records: Result<Vec<SrvRecord>, SrvResolveError>,
    }

    impl MockSrvResolver {
        fn with_records(records: Vec<SrvRecord>) -> Self {
            Self {
                records: Ok(records),
            }
        }

        fn with_error(err: SrvResolveError) -> Self {
            Self { records: Err(err) }
        }
    }

    impl SrvResolver for MockSrvResolver {
        fn lookup_srv(
            &self,
            _service: &str,
            _protocol: &str,
            _name: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SrvRecord>, SrvResolveError>> + Send + '_>>
        {
            Box::pin(async {
                match &self.records {
                    Ok(records) => Ok(records.clone()),
                    Err(_) => Err(SrvResolveError::EmptyName), // simplified for mock
                }
            })
        }
    }

    // -----------------------------------------------------------------------
    // A validating mock that checks service/protocol/name
    // -----------------------------------------------------------------------

    struct ValidatingMockResolver {
        expected_service: String,
        expected_protocol: String,
        expected_name: String,
        records: Vec<SrvRecord>,
    }

    impl SrvResolver for ValidatingMockResolver {
        fn lookup_srv(
            &self,
            service: &str,
            protocol: &str,
            name: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SrvRecord>, SrvResolveError>> + Send + '_>>
        {
            assert_eq!(service, self.expected_service);
            assert_eq!(protocol, self.expected_protocol);
            assert_eq!(name, self.expected_name);
            let records = self.records.clone();
            Box::pin(async move { Ok(records) })
        }
    }

    // -----------------------------------------------------------------------
    // SrvRecord tests
    // -----------------------------------------------------------------------

    #[test]
    fn srv_record_equality() {
        let a = SrvRecord {
            target: "relay1.algorand.network".to_string(),
            port: 4160,
            priority: 1,
            weight: 1,
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn srv_record_debug() {
        let r = SrvRecord {
            target: "r1.example.com".to_string(),
            port: 443,
            priority: 10,
            weight: 20,
        };
        let debug = format!("{r:?}");
        assert!(debug.contains("r1.example.com"));
        assert!(debug.contains("443"));
    }

    // -----------------------------------------------------------------------
    // resolve_addresses tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn resolve_addresses_formats_host_port() {
        let resolver = MockSrvResolver::with_records(vec![
            SrvRecord {
                target: "relay1.algorand.network".to_string(),
                port: 4160,
                priority: 1,
                weight: 1,
            },
            SrvRecord {
                target: "relay2.algorand.network".to_string(),
                port: 4161,
                priority: 2,
                weight: 1,
            },
        ]);

        let addrs = resolve_addresses(
            &resolver,
            "algobootstrap",
            "tcp",
            "mainnet.algorand.network",
        )
        .await
        .unwrap();

        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], "relay1.algorand.network:4160");
        assert_eq!(addrs[1], "relay2.algorand.network:4161");
    }

    #[tokio::test]
    async fn resolve_addresses_empty_records() {
        let resolver = MockSrvResolver::with_records(vec![]);
        let addrs = resolve_addresses(&resolver, "algobootstrap", "tcp", "example.com")
            .await
            .unwrap();
        assert!(addrs.is_empty());
    }

    #[tokio::test]
    async fn resolve_addresses_error_propagated() {
        let resolver = MockSrvResolver::with_error(SrvResolveError::EmptyName);
        let result = resolve_addresses(&resolver, "svc", "tcp", "example.com").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn resolve_addresses_passes_correct_args() {
        let resolver = ValidatingMockResolver {
            expected_service: "algobootstrap".to_string(),
            expected_protocol: "tcp".to_string(),
            expected_name: "mainnet.algorand.network".to_string(),
            records: vec![SrvRecord {
                target: "r1.example.com".to_string(),
                port: 4160,
                priority: 1,
                weight: 1,
            }],
        };

        let addrs = resolve_addresses(
            &resolver,
            "algobootstrap",
            "tcp",
            "mainnet.algorand.network",
        )
        .await
        .unwrap();

        assert_eq!(addrs, vec!["r1.example.com:4160"]);
    }

    // -----------------------------------------------------------------------
    // Input validation tests (via HickorySrvResolver)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn empty_name_returns_error() {
        let resolver = HickorySrvResolver::new(None);
        let result = resolver.lookup_srv("svc", "tcp", "").await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SrvResolveError::EmptyName),
            "expected EmptyName, got: {err}"
        );
    }

    #[tokio::test]
    async fn unsupported_protocol_returns_error() {
        let resolver = HickorySrvResolver::new(None);

        for proto in &["http", "https", "quic", ""] {
            let result = resolver.lookup_srv("svc", proto, "example.com").await;
            assert!(result.is_err(), "expected error for protocol '{proto}'");
            let err = result.unwrap_err();
            assert!(
                matches!(err, SrvResolveError::UnsupportedProtocol(_)),
                "expected UnsupportedProtocol for '{proto}', got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn valid_protocols_accepted() {
        // These should pass validation (may fail at DNS level, but not
        // at the protocol-check level).
        let resolver = HickorySrvResolver::new(None);
        for proto in &["tcp", "udp", "tls"] {
            let result = resolver
                .lookup_srv("svc", proto, "nonexistent.invalid.")
                .await;
            // Should fail with a DNS error, not UnsupportedProtocol.
            if let Err(e) = result {
                assert!(
                    !matches!(e, SrvResolveError::UnsupportedProtocol(_)),
                    "protocol '{proto}' should be accepted, got: {e}"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Error display tests
    // -----------------------------------------------------------------------

    #[test]
    fn error_display_empty_name() {
        let err = SrvResolveError::EmptyName;
        assert_eq!(err.to_string(), "no DNS lookup due to empty name");
    }

    #[test]
    fn error_display_unsupported_protocol() {
        let err = SrvResolveError::UnsupportedProtocol("http".to_string());
        assert_eq!(err.to_string(), "unsupported protocol 'http' specified");
    }

    #[test]
    fn error_display_all_resolvers_failed() {
        let err = SrvResolveError::AllResolversFailed {
            system: "timeout".to_string(),
            fallback: "not configured".to_string(),
            default: "NXDOMAIN".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("timeout"));
        assert!(msg.contains("not configured"));
        assert!(msg.contains("NXDOMAIN"));
    }

    // -----------------------------------------------------------------------
    // HickorySrvResolver construction tests
    // -----------------------------------------------------------------------

    #[test]
    fn resolver_without_fallback() {
        let resolver = HickorySrvResolver::new(None);
        assert!(resolver.fallback_dns.is_none());
    }

    #[test]
    fn resolver_with_fallback() {
        let resolver = HickorySrvResolver::new(Some("8.8.8.8".to_string()));
        assert_eq!(resolver.fallback_dns.as_deref(), Some("8.8.8.8"));
    }

    // --- DNSSEC-validation flag threading (issue #1314) ---------------------

    /// `new` (the default constructor, used by `observe`/`sync`, which have
    /// no loaded config to consult) enables DNSSEC validation — go's own
    /// default (`DNSSecurityFlags`'s SRV bit set).
    #[test]
    fn new_enables_dnssec_validation_by_default() {
        let resolver = HickorySrvResolver::new(None);
        assert!(resolver.validate_dnssec);
    }

    /// `new_with_dnssec_validation` threads an explicit `true` through.
    #[test]
    fn new_with_dnssec_validation_true() {
        let resolver = HickorySrvResolver::new_with_dnssec_validation(None, true);
        assert!(resolver.validate_dnssec);
    }

    /// `new_with_dnssec_validation` threads an explicit `false` through —
    /// the core parity fix: an operator clearing `DNSSecurityFlags`'s SRV
    /// bit must actually disable validation, not just round-trip the
    /// setting unused.
    #[test]
    fn new_with_dnssec_validation_false() {
        let resolver =
            HickorySrvResolver::new_with_dnssec_validation(Some("8.8.8.8".to_string()), false);
        assert!(!resolver.validate_dnssec);
        assert_eq!(resolver.fallback_dns.as_deref(), Some("8.8.8.8"));
    }

    // -----------------------------------------------------------------------
    // Resolver-selection tests
    //
    // go-algorand's `tools/network.ResolveController` exposes
    // `SystemResolver()`/`FallbackResolver()`/`DefaultResolver()` as three
    // separately-constructible, separately-typed resolvers so its own tests
    // (`resolveController_test.go`) can assert on each one's concrete type
    // and `EffectiveResolverDNS()` in isolation. `HickorySrvResolver`
    // collapses all three into private helpers used internally by the
    // `system -> fallback -> default` chain in `lookup_srv` (there's no
    // separate "DNSSEC resolver type" in hickory — a single `TokioResolver`
    // either validates or doesn't, per `opts.validate`), so the closest
    // equivalent tests exercise those same helpers directly and assert on
    // the resulting `ResolverConfig`'s name-server list — the Rust
    // equivalent of `EffectiveResolverDNS()`.
    // -----------------------------------------------------------------------

    /// Mirrors `TestFallbackResolver`: a valid fallback address is used
    /// verbatim as the resolver's only name server, on port 53.
    #[test]
    fn fallback_resolver_config_uses_given_address() {
        let config = HickorySrvResolver::fallback_resolver_config("127.0.0.1")
            .expect("valid IP must produce a config");
        let servers = config.name_servers();
        // `from_ips_clear` registers both a UDP and a TCP entry for the
        // address; every entry must point at exactly this address and port.
        assert!(!servers.is_empty());
        for ns in servers {
            assert_eq!(ns.ip.to_string(), "127.0.0.1");
            // `udp_and_tcp` entries carry the default DNS port (53).
            assert!(!ns.connections.is_empty());
            for conn in &ns.connections {
                assert_eq!(conn.port, 53);
            }
        }
    }

    /// Mirrors `TestFallbackResolverInvalidAddress`: an unresolvable
    /// fallback address (consecutive dots form an empty, syntactically
    /// invalid label, so this fails locally without a network lookup) must
    /// produce no config — the caller (`lookup_srv`) then falls through to
    /// the default resolver rather than building a resolver around a
    /// nonsense address or panicking.
    #[test]
    fn fallback_resolver_config_returns_none_for_invalid_address() {
        assert!(
            HickorySrvResolver::fallback_resolver_config("invalid..fallback..address").is_none()
        );
    }

    /// A hostname (not a bare IP) is also not a valid fallback address in
    /// go's `net.ParseIP`-based check, nor in Rust's `IpAddr::parse`.
    #[test]
    fn fallback_resolver_config_returns_none_for_hostname() {
        assert!(HickorySrvResolver::fallback_resolver_config("example.com").is_none());
    }

    /// Mirrors `TestDefaultResolver`: the default resolver's name-server
    /// list is go's well-known public DNS set (Cloudflare + Google), not
    /// empty and not the OS-configured system resolver.
    #[test]
    fn default_resolver_config_uses_cloudflare_and_google_nameservers() {
        let config = HickorySrvResolver::default_resolver_config();
        let ips: Vec<String> = config
            .name_servers()
            .iter()
            .map(|ns| ns.ip.to_string())
            .collect();
        assert!(!ips.is_empty());
        // Cloudflare's well-known resolver address.
        assert!(
            ips.iter().any(|ip| ip == "1.1.1.1"),
            "expected Cloudflare 1.1.1.1 among default name servers, got {ips:?}"
        );
        // Google's well-known resolver address.
        assert!(
            ips.iter().any(|ip| ip == "8.8.8.8"),
            "expected Google 8.8.8.8 among default name servers, got {ips:?}"
        );
    }

    /// Mirrors `TestSystemResolver`: building the system resolver succeeds
    /// (returns a usable resolver rather than erroring or panicking)
    /// regardless of whether DNSSEC validation is requested — go's test
    /// asserts a `*dnssec.Resolver` is produced when `secure`, a plain
    /// `*net.Resolver` when not; hickory has one resolver type either way,
    /// so the parity assertion is "both `validate` settings build cleanly".
    #[test]
    fn system_resolver_builds_for_both_dnssec_settings() {
        assert!(
            HickorySrvResolver::system_resolver(false).is_ok(),
            "system resolver must build with DNSSEC validation off"
        );
        assert!(
            HickorySrvResolver::system_resolver(true).is_ok(),
            "system resolver must build with DNSSEC validation on"
        );
    }

    // -----------------------------------------------------------------------
    // EDNS0 configuration tests (issue #1600)
    //
    // Root cause: none of this module's resolver builders set
    // `ResolverOpts::edns0`, so it stayed at hickory-resolver's own default
    // of `false`. Every DNSSEC-validating query (the top-level SRV lookup
    // *and* every DNSKEY/DS sub-query hickory-proto issues while walking the
    // chain of trust) then went out with only a 512-byte EDNS payload
    // (`Edns::default().max_payload`) instead of the recommended 1232
    // bytes, chronically truncating responses for zones with large record
    // sets (mainnet.algorand.network's real SRV response carries ~70
    // relays) and driving hickory-proto's internal retry/depth accounting
    // past its `max_request_depth = 26` backstop — "exceeded max validation
    // depth" — even though the real delegation chain is only a few levels
    // deep. See `apply_resolver_opts`'s doc comment for the full mechanism.
    // -----------------------------------------------------------------------

    /// `apply_resolver_opts` must always enable EDNS0, regardless of the
    /// `validate` setting — this is what lets hickory attach a
    /// properly-sized (1232-byte) EDNS payload to every query, which
    /// `DnssecDnsHandle::send`'s own EDNS insertion (512-byte default)
    /// would otherwise leave undersized for large, DNSSEC-signed zones.
    #[test]
    fn apply_resolver_opts_enables_edns0_with_dnssec_validation() {
        let mut opts = ResolverOpts::default();
        apply_resolver_opts(&mut opts, true);
        assert!(opts.validate, "validate must be threaded through as given");
        assert!(
            opts.edns0,
            "edns0 must be enabled so DNSSEC queries get a properly-sized \
             EDNS payload instead of the 512-byte non-EDNS default \
             (issue #1600: undersized payload -> truncation -> retries -> \
             'exceeded max validation depth')"
        );
        assert!(opts.try_tcp_on_error, "TCP fallback must stay enabled");
        assert_eq!(
            opts.num_concurrent_reqs, 1,
            "parallel name-server racing must stay off (hickory 0.26 truncation race, #1828)"
        );
    }

    /// The same EDNS0 fix must apply even when DNSSEC validation itself is
    /// off (an operator's explicit `DNSSecurityFlags` override, issue
    /// #1314) — EDNS0 is a general prerequisite for reliable large-response
    /// resolution, not something that should regress when validation is
    /// disabled.
    #[test]
    fn apply_resolver_opts_enables_edns0_without_dnssec_validation() {
        let mut opts = ResolverOpts::default();
        apply_resolver_opts(&mut opts, false);
        assert!(!opts.validate);
        assert!(opts.edns0, "edns0 must stay enabled regardless of validate");
    }

    /// Every resolver stage this module builds (`system`, `fallback`,
    /// `default`) must route through `apply_resolver_opts`, so a fallback
    /// resolver built for a concrete address also gets EDNS0. This can only
    /// be asserted indirectly here (the built `TokioResolver` doesn't expose
    /// its `ResolverOpts` back out), so it exercises `build_resolver`'s
    /// config-construction path via `fallback_resolver` and just confirms
    /// it still builds successfully with the fix in place.
    #[test]
    fn fallback_resolver_builds_with_edns0_fix_in_place() {
        assert!(
            HickorySrvResolver::fallback_resolver("8.8.8.8", true).is_some(),
            "fallback resolver must still build after routing through apply_resolver_opts"
        );
    }

    // -----------------------------------------------------------------------
    // Per-stage timeout tests (issue #1614)
    //
    // A hung/slow DNSSEC chain-of-trust walk (hickory-proto validating the
    // additional section of a large SRV response, per `DNSSEC_STAGE_TIMEOUT`'s
    // doc comment) must not be able to consume a resolver stage's entire
    // available time unboundedly. These tests exercise the timeout-conversion
    // logic deterministically via `std::future::pending`, which never
    // resolves, instead of a real (slow, network-dependent, and thus flaky in
    // CI) DNS lookup.
    // -----------------------------------------------------------------------

    /// `HickorySrvResolver::bound` must convert an elapsed deadline into
    /// `SrvResolveError::Timeout` carrying the budget that was used, rather
    /// than hanging forever or panicking.
    #[tokio::test]
    async fn bound_converts_elapsed_deadline_to_timeout_error() {
        let budget = Duration::from_millis(5);
        let result = HickorySrvResolver::bound(
            std::future::pending::<Result<Vec<SrvRecord>, SrvResolveError>>(),
            budget,
        )
        .await;
        match result {
            Err(SrvResolveError::Timeout(d)) => assert_eq!(d, budget),
            other => panic!("expected SrvResolveError::Timeout({budget:?}), got: {other:?}"),
        }
    }

    /// A future that resolves before the deadline must pass its result
    /// through unaffected -- `bound` must not alter a successful (or
    /// erroring) inner result when there was no timeout.
    #[tokio::test]
    async fn bound_passes_through_fast_result() {
        let record = SrvRecord {
            target: "relay.example.com".to_string(),
            port: 4160,
            priority: 1,
            weight: 1,
        };
        let expected = record.clone();
        let result = HickorySrvResolver::bound(
            async move { Ok::<_, SrvResolveError>(vec![record]) },
            Duration::from_secs(5),
        )
        .await
        .expect("fast future must resolve Ok, not time out");
        assert_eq!(result, vec![expected]);
    }

    /// `SrvResolveError::Timeout`'s `Display` must name the elapsed budget,
    /// so operators reading node logs can tell a hung DNSSEC stage from a
    /// hard DNS failure.
    #[test]
    fn error_display_timeout() {
        let err = SrvResolveError::Timeout(Duration::from_secs(15));
        let msg = err.to_string();
        assert!(msg.contains("timed out"), "message was: {msg}");
        assert!(msg.contains("15s"), "message was: {msg}");
    }

    /// `DNSSEC_STAGE_TIMEOUT` must leave enough headroom for all four
    /// `lookup_srv` stages (system, fallback, default, and the DNSSEC-disabled
    /// last resort) to run sequentially within a typical multi-minute
    /// node-startup budget, and must be short enough that a single hung stage
    /// can't by itself consume that whole budget (issue #1614's own
    /// reproduction: ~70 errors clustered at the very end of a 2-minute
    /// `participate` startup window).
    #[test]
    fn dnssec_stage_timeout_leaves_startup_headroom() {
        let t = StageTimeouts::PRODUCTION;
        // The probe (attempts + pause) fits inside the stage budget, leaving
        // room for a real validating lookup to finish after it.
        assert!(
            t.probe_total() + DNSSEC_PROBE_RETRY_DELAY < t.stage,
            "probe {:?} must fit inside the stage budget {:?}",
            t.probe_total(),
            t.stage
        );
        // Worst-case chain: three stages whose probe fails, then the
        // (probe-less) last resort bounded by one stage budget.
        let worst_chain = t.failed_probe_stage_worst_case() * 3 + t.stage;
        assert!(
            worst_chain < Duration::from_secs(90),
            "worst-case chain {worst_chain:?} should fit comfortably inside a 2-minute \
             startup window"
        );
        assert!(
            t.stage >= Duration::from_secs(5),
            "the budget must still allow a real (non-hung) DNSSEC validation to complete"
        );
    }

    // -----------------------------------------------------------------------
    // Trailing-dot and empty-target filtering tests
    // -----------------------------------------------------------------------

    /// Verifies that resolve_addresses correctly formats targets that
    /// have already been cleaned (no trailing dot, non-empty).
    #[tokio::test]
    async fn trailing_dot_stripped_in_output() {
        // The HickorySrvResolver strips trailing dots internally.
        // Here we verify that resolve_addresses faithfully formats
        // whatever the resolver returns.
        let resolver = MockSrvResolver::with_records(vec![SrvRecord {
            target: "relay.algorand.network".to_string(),
            port: 4160,
            priority: 1,
            weight: 1,
        }]);

        let addrs = resolve_addresses(&resolver, "algobootstrap", "tcp", "test.algorand.network")
            .await
            .unwrap();

        assert_eq!(addrs, vec!["relay.algorand.network:4160"]);
    }

    /// Verify that single-record results work correctly.
    #[tokio::test]
    async fn single_record_resolve() {
        let resolver = MockSrvResolver::with_records(vec![SrvRecord {
            target: "node.example.com".to_string(),
            port: 8080,
            priority: 0,
            weight: 0,
        }]);

        let addrs = resolve_addresses(&resolver, "svc", "tcp", "example.com")
            .await
            .unwrap();

        assert_eq!(addrs, vec!["node.example.com:8080"]);
    }

    /// Verify that records with priority and weight are preserved.
    #[tokio::test]
    async fn priority_and_weight_preserved() {
        let resolver = MockSrvResolver::with_records(vec![
            SrvRecord {
                target: "a.example.com".to_string(),
                port: 443,
                priority: 10,
                weight: 60,
            },
            SrvRecord {
                target: "b.example.com".to_string(),
                port: 443,
                priority: 10,
                weight: 40,
            },
            SrvRecord {
                target: "c.example.com".to_string(),
                port: 443,
                priority: 20,
                weight: 100,
            },
        ]);

        let result = resolver
            .lookup_srv("svc", "tcp", "example.com")
            .await
            .unwrap();

        assert_eq!(result[0].priority, 10);
        assert_eq!(result[0].weight, 60);
        assert_eq!(result[1].priority, 10);
        assert_eq!(result[1].weight, 40);
        assert_eq!(result[2].priority, 20);
        assert_eq!(result[2].weight, 100);
    }

    // -----------------------------------------------------------------------
    // sort_and_randomize_srv_records tests (RFC 2782 priority/weight order)
    // -----------------------------------------------------------------------

    /// Direct port of go-algorand's `tools/network/dnssec.TestSrvSort`
    /// (`sort_test.go`): after sorting, records must be grouped by
    /// ascending priority, and within the lowest-priority tier the
    /// maximum-weight (0xFFFF) record must land first at least once in a
    /// few attempts (weighted randomization means it isn't guaranteed on
    /// every single run, same non-determinism go's own test tolerates).
    #[test]
    fn srv_sort_orders_by_priority_and_weight() {
        fn rec(priority: u16, weight: u16) -> SrvRecord {
            SrvRecord {
                target: "t".to_string(),
                port: 0,
                priority,
                weight,
            }
        }

        let base = vec![
            rec(4, 1),
            rec(3, 1),
            rec(1, 0xFFFF), // max possible weight, to increase ordering probability
            rec(1, 1),
            rec(1, 1),
            rec(1, 1),
            rec(1, 1),
        ];

        let mut saw_max_weight_first = false;
        for _ in 0..8 {
            let mut arr = base.clone();
            sort_and_randomize_srv_records(&mut arr);

            // Priority groups must always be in ascending order, and the
            // last two entries (the singleton priority-3 and priority-4
            // tiers) are always fixed regardless of randomization.
            assert_eq!(arr[5], rec(3, 1));
            assert_eq!(arr[6], rec(4, 1));
            // The five priority-1 records occupy positions 0..5, in some
            // weighted-random order.
            let mut tier1 = arr[0..5].to_vec();
            tier1.sort_by_key(|r| r.weight);
            assert_eq!(
                tier1,
                vec![rec(1, 1), rec(1, 1), rec(1, 1), rec(1, 1), rec(1, 0xFFFF)]
            );

            if arr[0] == rec(1, 0xFFFF) {
                saw_max_weight_first = true;
            }
        }
        assert!(
            saw_max_weight_first,
            "the highest-weight record should sort first at least once across several attempts"
        );
    }

    /// `sort_and_randomize_srv_records` must be a stable no-op reorder when
    /// there is nothing to randomize (a single record, or all-zero weights
    /// within a tier still get shuffled per RFC 2782, but a single-element
    /// slice can't move).
    #[test]
    fn srv_sort_single_record_is_unchanged() {
        let mut arr = vec![SrvRecord {
            target: "solo.example.com".to_string(),
            port: 4160,
            priority: 1,
            weight: 1,
        }];
        sort_and_randomize_srv_records(&mut arr);
        assert_eq!(arr[0].target, "solo.example.com");
    }

    /// Zero-weight records within a priority tier must not panic (the
    /// weighted-random loop's `sum > 0` guard should short-circuit
    /// immediately, matching go's `randomize` behavior for an all-zero-weight
    /// tier).
    #[test]
    fn srv_sort_zero_weight_tier_does_not_panic() {
        let mut arr = vec![
            SrvRecord {
                target: "a".to_string(),
                port: 1,
                priority: 5,
                weight: 0,
            },
            SrvRecord {
                target: "b".to_string(),
                port: 2,
                priority: 5,
                weight: 0,
            },
        ];
        sort_and_randomize_srv_records(&mut arr);
        assert_eq!(arr.len(), 2);
    }

    // -----------------------------------------------------------------------
    // lookup_srv_via_stage tests
    // -----------------------------------------------------------------------

    /// Requesting [`ResolverStage::Fallback`] with no fallback address
    /// configured must fail fast with [`SrvResolveError::FallbackNotConfigured`],
    /// not silently fall through to another stage (that would defeat the
    /// point of per-stage selection).
    #[tokio::test]
    async fn lookup_srv_via_stage_fallback_not_configured() {
        let resolver = HickorySrvResolver::new(None);
        let err = resolver
            .lookup_srv_via_stage("svc", "tcp", "example.com", ResolverStage::Fallback)
            .await
            .expect_err("fallback stage with no fallback configured must error");
        assert!(
            matches!(err, SrvResolveError::FallbackNotConfigured),
            "expected FallbackNotConfigured, got: {err}"
        );
    }

    /// Requesting [`ResolverStage::Fallback`] with an unparseable fallback
    /// address must also fail with [`SrvResolveError::FallbackNotConfigured`]
    /// rather than falling through.
    #[tokio::test]
    async fn lookup_srv_via_stage_fallback_invalid_address() {
        let resolver = HickorySrvResolver::new(Some("not-an-ip".to_string()));
        let err = resolver
            .lookup_srv_via_stage("svc", "tcp", "example.com", ResolverStage::Fallback)
            .await
            .expect_err("fallback stage with an invalid address must error");
        assert!(
            matches!(err, SrvResolveError::FallbackNotConfigured),
            "expected FallbackNotConfigured, got: {err}"
        );
    }

    /// `lookup_srv_via_stage` validates its `name`/`protocol` arguments the
    /// same way `lookup_srv` does, regardless of stage.
    #[tokio::test]
    async fn lookup_srv_via_stage_validates_inputs() {
        let resolver = HickorySrvResolver::new(None);

        let empty_name_err = resolver
            .lookup_srv_via_stage("svc", "tcp", "", ResolverStage::Default)
            .await
            .expect_err("empty name must error");
        assert!(matches!(empty_name_err, SrvResolveError::EmptyName));

        let bad_protocol_err = resolver
            .lookup_srv_via_stage("svc", "quic", "example.com", ResolverStage::System)
            .await
            .expect_err("unsupported protocol must error");
        assert!(matches!(
            bad_protocol_err,
            SrvResolveError::UnsupportedProtocol(_)
        ));
    }

    /// Verify the archival service SRV query pattern.
    #[tokio::test]
    async fn archival_srv_query() {
        let resolver = ValidatingMockResolver {
            expected_service: "archive".to_string(),
            expected_protocol: "tcp".to_string(),
            expected_name: "mainnet.algorand.network".to_string(),
            records: vec![SrvRecord {
                target: "archival1.algorand.network".to_string(),
                port: 4160,
                priority: 1,
                weight: 1,
            }],
        };

        let addrs = resolve_addresses(&resolver, "archive", "tcp", "mainnet.algorand.network")
            .await
            .unwrap();

        assert_eq!(addrs, vec!["archival1.algorand.network:4160"]);
    }

    // Issue #1702: in-process stub DNS servers (no DNSSEC data, like a
    // systemd-resolved stub; an attacker that drops DNSKEY; a resolver that
    // serves a signed root DNSKEY). Helpers here use hickory-internal APIs
    // (trust anchors, RRSIG construction): may need updating on hickory
    // upgrade.
    mod fake_dns {
        use hickory_resolver::proto::dnssec::crypto::EcdsaSigningKey;
        use hickory_resolver::proto::dnssec::rdata::SigInput;
        use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, DNSKEY, RRSIG};
        use hickory_resolver::proto::dnssec::{
            Algorithm, DnssecSigner, SigningKey, TrustAnchors, TBS,
        };
        use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
        use hickory_resolver::proto::rr::rdata::{A, SRV};
        use hickory_resolver::proto::rr::{DNSClass, SerialNumber};
        use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
        use std::net::{Ipv4Addr, SocketAddr};
        use std::str::FromStr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        pub struct Fake {
            pub addr: SocketAddr,
            pub queries: Arc<AtomicUsize>,
            /// Number of root DNSKEY queries seen (dropped ones included).
            pub dnskey_queries: Arc<AtomicUsize>,
        }

        /// How a stub treats DNSKEY queries for the root.
        #[derive(Clone)]
        pub enum Dnskey {
            /// NOERROR with an empty answer (a resolver without DNSSEC data).
            Empty,
            /// No reply at all (dropped packet / on-path attacker).
            Drop,
            /// A root DNSKEY RRset signed by a test key.
            Signed(Arc<SignedRoot>),
            /// SERVFAIL for the first root DNSKEY query, then signed answers.
            ServFailOnce(Arc<SignedRoot>),
        }

        pub struct SignedRoot {
            pub anchor: TrustAnchors,
            dnskey: Record,
            rrsig: Record,
            signer: DnssecSigner,
            key_tag: u16,
            alg: Algorithm,
        }

        impl SignedRoot {
            /// RRSIG (signer: the root, i.e. directly under the trust anchor)
            /// over the RRset `records` (all of one owner name and type).
            /// hickory 0.26 rejects unsigned data as bogus unless an NSEC
            /// proof of an insecure delegation exists, which a stub cannot
            /// fabricate, so the stub signs everything it serves.
            fn sign_rrset(&self, name: &Name, rtype: RecordType, records: &[Record]) -> Record {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as u32;
                let input = SigInput {
                    type_covered: rtype,
                    algorithm: self.alg,
                    num_labels: name.num_labels(),
                    original_ttl: 300,
                    sig_expiration: SerialNumber::new(now + 3600),
                    sig_inception: SerialNumber::new(now - 3600),
                    key_tag: self.key_tag,
                    signer_name: Name::root(),
                };
                let tbs = TBS::from_input(name, DNSClass::IN, &input, records.iter()).unwrap();
                let sig = self.signer.sign(&tbs).unwrap();
                Record::from_rdata(
                    name.clone(),
                    300,
                    RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
                )
            }
        }

        /// A signed root DNSKEY RRset (DNSKEY + RRSIG) plus the trust anchor
        /// that authenticates it.
        pub fn signed_root() -> SignedRoot {
            let alg = Algorithm::ECDSAP256SHA256;
            let pkcs8 = EcdsaSigningKey::generate_pkcs8(alg).unwrap();
            let key = EcdsaSigningKey::from_pkcs8(&pkcs8, alg).unwrap();
            let public = key.to_public_key().unwrap();
            let dnskey_rdata = DNSKEY::from_key(&public);
            let mut anchor = TrustAnchors::empty();
            anchor.insert(&public);

            let signer = DnssecSigner::new(
                dnskey_rdata.clone(),
                Box::new(key),
                Name::root(),
                Duration::from_secs(3600),
            );
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32;
            let dnskey = Record::from_rdata(
                Name::root(),
                3600,
                RData::DNSSEC(DNSSECRData::DNSKEY(dnskey_rdata)),
            );
            // One RRSIG parameter set: built empty to derive the TBS, then
            // rebuilt with the signature.
            let key_tag = signer.calculate_key_tag().unwrap();
            let input = SigInput {
                type_covered: RecordType::DNSKEY,
                algorithm: alg,
                num_labels: 0,
                original_ttl: 3600,
                sig_expiration: SerialNumber::new(now + 3600),
                sig_inception: SerialNumber::new(now - 3600),
                key_tag,
                signer_name: Name::root(),
            };
            let tbs = TBS::from_input(
                &Name::root(),
                DNSClass::IN,
                &input,
                std::iter::once(&dnskey),
            )
            .unwrap();
            let sig = signer.sign(&tbs).unwrap();
            let rrsig = Record::from_rdata(
                Name::root(),
                3600,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
            );
            SignedRoot {
                anchor,
                dnskey,
                rrsig,
                signer,
                key_tag,
                alg,
            }
        }

        pub async fn spawn(n_targets: usize, dnskey: Dnskey) -> Fake {
            spawn_with_delay(n_targets, Duration::ZERO, dnskey).await
        }

        /// Every reply is delayed by `delay` (simulated RTT; replies are
        /// sent from per-request tasks so concurrent delays overlap).
        pub async fn spawn_with_delay(n_targets: usize, delay: Duration, dnskey: Dnskey) -> Fake {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let q2 = queries.clone();
            let dnskey_queries = Arc::new(AtomicUsize::new(0));
            let dk2 = dnskey_queries.clone();
            let sock = Arc::new(sock);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut servfail_sent = false;
                loop {
                    let (n, peer) = match sock.recv_from(&mut buf).await {
                        Ok(x) => x,
                        Err(_) => return,
                    };
                    let Ok(req) = Message::from_vec(&buf[..n]) else {
                        continue;
                    };
                    q2.fetch_add(1, Ordering::SeqCst);
                    let mut resp =
                        Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
                    resp.metadata.recursion_desired = true;
                    resp.metadata.recursion_available = true;
                    resp.metadata.response_code = ResponseCode::NoError;
                    if let Some(q) = req.queries.first() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::DNSKEY && q.name().is_root() {
                            dk2.fetch_add(1, Ordering::SeqCst);
                            match &dnskey {
                                Dnskey::Drop => continue,
                                Dnskey::Signed(root) => {
                                    resp.add_answer(root.dnskey.clone());
                                    resp.add_answer(root.rrsig.clone());
                                }
                                Dnskey::ServFailOnce(root) => {
                                    if servfail_sent {
                                        resp.add_answer(root.dnskey.clone());
                                        resp.add_answer(root.rrsig.clone());
                                    } else {
                                        servfail_sent = true;
                                        resp.metadata.response_code = ResponseCode::ServFail;
                                    }
                                }
                                Dnskey::Empty => {}
                            }
                        }
                        if q.query_type() == RecordType::SRV {
                            let signing = match &dnskey {
                                Dnskey::Signed(root) | Dnskey::ServFailOnce(root) => {
                                    Some(root.clone())
                                }
                                _ => None,
                            };
                            let mut srv_set = Vec::new();
                            for i in 0..n_targets {
                                let t = Name::from_str(&format!("r{i}.example.test.")).unwrap();
                                let srv = Record::from_rdata(
                                    q.name().clone(),
                                    300,
                                    RData::SRV(SRV::new(1, 1, 4160, t.clone())),
                                );
                                srv_set.push(srv.clone());
                                resp.add_answer(srv);
                                let glue = Record::from_rdata(
                                    t.clone(),
                                    300,
                                    RData::A(A(Ipv4Addr::new(10, 0, 0, 1))),
                                );
                                resp.add_additional(glue.clone());
                                if let Some(root) = &signing {
                                    resp.add_additional(root.sign_rrset(
                                        &t,
                                        RecordType::A,
                                        std::slice::from_ref(&glue),
                                    ));
                                }
                            }
                            if let Some(root) = &signing {
                                resp.add_answer(root.sign_rrset(
                                    q.name(),
                                    RecordType::SRV,
                                    &srv_set,
                                ));
                            }
                        }
                    }
                    if let Some(edns) = req.edns.clone() {
                        resp.set_edns(edns);
                    }
                    let bytes = resp.to_vec().unwrap();
                    let sock = sock.clone();
                    tokio::spawn(async move {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let _ = sock.send_to(&bytes, peer).await;
                    });
                }
            });
            Fake {
                addr,
                queries,
                dnskey_queries,
            }
        }

        /// Resolver pointed at `fake`; validating with `anchor` when given,
        /// hickory's default (real root) trust anchor otherwise.
        pub fn resolver(
            fake: &Fake,
            validate: bool,
            anchor: Option<&TrustAnchors>,
        ) -> super::TokioResolver {
            use super::{apply_resolver_opts, TokioRuntimeProvider};
            use hickory_resolver::config::{NameServerConfig, ResolverConfig};
            let mut ns = NameServerConfig::udp_and_tcp(fake.addr.ip());
            for conn in &mut ns.connections {
                conn.port = fake.addr.port();
            }
            let cfg = ResolverConfig::from_name_servers(vec![ns]);
            let mut b =
                super::TokioResolver::builder_with_config(cfg, TokioRuntimeProvider::default());
            apply_resolver_opts(b.options_mut(), validate);
            if let Some(a) = anchor {
                b = b.with_trust_anchor(Arc::new(a.clone()));
            }
            b.build().expect("test resolver")
        }
    }

    use fake_dns::Dnskey;

    const SRV_NAME: &str = "_algobootstrap._tcp.example.test";

    /// Shrunk budgets so stub-server tests run in real time, fast.
    const TEST_TIMEOUTS: StageTimeouts = StageTimeouts {
        stage: Duration::from_secs(15),
        probe_attempt: Duration::from_millis(300),
    };

    /// Diagnostic (hickory 0.26, issue #1828): a validating lookup of a
    /// fully signed response succeeds and costs more queries than a
    /// non-validating one (DNSKEY chain), while the same records served
    /// unsigned are rejected as bogus rather than accepted as insecure (0.25
    /// accepted them; 0.26 requires a proven insecure delegation). May need
    /// updating on hickory upgrade.
    #[tokio::test]
    async fn validated_lookup_requires_signed_data_and_costs_extra_queries() {
        use std::sync::atomic::Ordering;
        let targets = 5;

        let plain = fake_dns::spawn(targets, Dnskey::Empty).await;
        let r = fake_dns::resolver(&plain, false, None);
        let res = HickorySrvResolver::bound(
            HickorySrvResolver::do_lookup(&r, SRV_NAME),
            Duration::from_secs(20),
        )
        .await
        .expect("non-validating stub lookup");
        assert_eq!(res.len(), targets);
        assert_eq!(plain.queries.load(Ordering::SeqCst), 1);

        let root = std::sync::Arc::new(fake_dns::signed_root());
        let signed = fake_dns::spawn(targets, Dnskey::Signed(root.clone())).await;
        let r = fake_dns::resolver(&signed, true, Some(&root.anchor));
        let res = HickorySrvResolver::bound(
            HickorySrvResolver::do_lookup(&r, SRV_NAME),
            Duration::from_secs(20),
        )
        .await
        .expect("validating lookup of signed data");
        assert_eq!(res.len(), targets);
        assert!(signed.queries.load(Ordering::SeqCst) > 1);

        let unsigned = fake_dns::spawn(targets, Dnskey::Empty).await;
        let r = fake_dns::resolver(&unsigned, true, None);
        let res = HickorySrvResolver::bound(
            HickorySrvResolver::do_lookup(&r, SRV_NAME),
            Duration::from_secs(20),
        )
        .await;
        assert!(res.is_err(), "unsigned data must not validate: {res:?}");
    }

    /// Root trust-anchor parity (issue #1863, go-algorand v5.0.4-stable
    /// `tools/network/dnssec/anchor.go`, PR #6764). go ships the IANA anchor
    /// set KSK-2017 (key tag 20326) and KSK-2024 (key tag 38696) --
    /// `TestParseRootTrustAnchor` / `TestQueryWrapper` assert exactly these
    /// two live entries (algorithm 8, digest type 2, the digests below; the
    /// 2010 key 19036 is `validUntil` 2019 and is not trusted). algod-rust
    /// delegates DNSSEC validation to hickory, so this derives the DS digest
    /// and key tag (RFC 4034 section 5.1.4 / appendix B) of every anchor
    /// hickory's validator trusts by default and requires the same set, so a
    /// hickory change that drops KSK-2024 (breaking validation after the
    /// root key rollover) fails here instead of in production.
    #[test]
    fn default_root_trust_anchors_match_go_v5_0_3_anchor_set() {
        use hickory_resolver::proto::dnssec::{Algorithm, PublicKey, TrustAnchors};
        use sha2::{Digest, Sha256};

        let anchors = TrustAnchors::default();
        let mut got: Vec<(u16, String)> = Vec::new();
        for i in 0..anchors.len() {
            let key = anchors.get(i).expect("index in range");
            assert_eq!(key.algorithm(), Algorithm::RSASHA256, "anchor {i}");
            // DNSKEY RDATA for a root KSK: flags 257 (zone + SEP), protocol 3,
            // algorithm 8, public key.
            let mut rdata = vec![0x01, 0x01, 3, 8];
            rdata.extend_from_slice(key.public_bytes());
            // Key tag: RFC 4034 appendix B (algorithm != 1).
            let mut acc: u32 = 0;
            for (n, b) in rdata.iter().enumerate() {
                acc += if n % 2 == 0 {
                    u32::from(*b) << 8
                } else {
                    u32::from(*b)
                };
            }
            acc += (acc >> 16) & 0xFFFF;
            let key_tag = (acc & 0xFFFF) as u16;
            // DS digest type 2 (SHA-256) over owner name "." (a single zero
            // octet) followed by the DNSKEY RDATA.
            let mut input = vec![0u8];
            input.extend_from_slice(&rdata);
            let digest: String = Sha256::digest(&input)
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            got.push((key_tag, digest));
        }
        got.sort();
        assert_eq!(
            got,
            vec![
                (
                    20326,
                    "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D".to_string()
                ),
                (
                    38696,
                    "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16".to_string()
                ),
            ],
            "root trust anchors differ from go-algorand v5.0.4-stable's anchor set"
        );
    }

    /// Live check (needs internet): a validating default resolver resolves
    /// the real, DNSSEC-signed mainnet bootstrap SRV set quickly. Guards
    /// hickory upgrades: 0.26.3 failed this intermittently (DnssecBogus /
    /// truncated-DNSKEY probe failure, issue #1828) where 0.25 passes.
    /// Run with `cargo test -p algo-network --lib live_ -- --ignored`.
    #[tokio::test]
    #[ignore = "needs internet access"]
    async fn live_mainnet_srv_validates_with_default_resolver() {
        let r = HickorySrvResolver::default_resolver(true);
        let started = std::time::Instant::now();
        let res = HickorySrvResolver::lookup_stage(
            &r,
            "_algobootstrap._tcp.mainnet.algorand.network",
            StageTimeouts::PRODUCTION,
        )
        .await
        .expect("validated mainnet SRV lookup");
        assert!(!res.is_empty());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// Builders for `run_chain` over pre-built stub resolvers; `built` counts
    /// how many resolvers the chain actually asked to build.
    fn chain(
        sys: TokioResolver,
        fb: Option<TokioResolver>,
        def: TokioResolver,
        last: Option<TokioResolver>,
        built: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> ChainBuilders {
        use std::sync::atomic::Ordering;
        let b = built.clone();
        let system: Box<dyn FnOnce() -> Result<TokioResolver, ResolveError> + Send> =
            Box::new(move || {
                b.fetch_add(1, Ordering::SeqCst);
                Ok(sys)
            });
        let fallback = fb.map(|r| {
            let b = built.clone();
            let build: Box<dyn FnOnce() -> Option<TokioResolver> + Send> = Box::new(move || {
                b.fetch_add(1, Ordering::SeqCst);
                Some(r)
            });
            ("fallback".to_string(), build)
        });
        let b = built.clone();
        let default: Box<dyn FnOnce() -> TokioResolver + Send> = Box::new(move || {
            b.fetch_add(1, Ordering::SeqCst);
            def
        });
        let last_resort = last.map(|r| {
            let b = built.clone();
            let build: Box<dyn FnOnce() -> TokioResolver + Send> = Box::new(move || {
                b.fetch_add(1, Ordering::SeqCst);
                r
            });
            build
        });
        ChainBuilders {
            system,
            fallback,
            default,
            last_resort,
        }
    }

    fn counter() -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0))
    }

    /// (a) A stage whose resolver serves no DNSSEC data FAILS (no unvalidated
    /// records) well inside the stage budget.
    #[tokio::test]
    async fn stage_without_dnssec_data_fails_within_probe_budget() {
        let fake = fake_dns::spawn_with_delay(20, Duration::from_millis(5), Dnskey::Empty).await;
        let r = fake_dns::resolver(&fake, true, None);
        let started = std::time::Instant::now();
        let res = HickorySrvResolver::lookup_stage(&r, SRV_NAME, TEST_TIMEOUTS).await;
        let elapsed = started.elapsed();
        assert!(res.is_err(), "must not return unvalidated records: {res:?}");
        assert!(
            elapsed <= TEST_TIMEOUTS.probe_total() * 10 && elapsed < TEST_TIMEOUTS.stage,
            "stage took {elapsed:?}"
        );
    }

    /// (c) A resolver that drops the DNSKEY query hits the real probe-timeout
    /// branch: the stage fails with a timeout after the probe attempts.
    #[tokio::test]
    async fn stage_with_dropped_dnskey_times_out_within_probe_budget() {
        let fake = fake_dns::spawn(20, Dnskey::Drop).await;
        let r = fake_dns::resolver(&fake, true, None);
        let started = std::time::Instant::now();
        let res = HickorySrvResolver::lookup_stage(&r, SRV_NAME, TEST_TIMEOUTS).await;
        let elapsed = started.elapsed();
        assert!(
            matches!(res, Err(SrvResolveError::DnssecProbeFailed(_))),
            "expected a probe failure, got {res:?}"
        );
        assert!(
            elapsed >= TEST_TIMEOUTS.probe_attempt
                && elapsed <= TEST_TIMEOUTS.probe_total() * 10
                && elapsed < TEST_TIMEOUTS.stage,
            "stage took {elapsed:?}"
        );
    }

    /// (b) A resolver serving a signed root DNSKEY passes the probe and the
    /// stage validates and returns the records.
    #[tokio::test]
    async fn dnssec_capable_stage_still_validates() {
        let root = std::sync::Arc::new(fake_dns::signed_root());
        let fake = fake_dns::spawn(5, Dnskey::Signed(root.clone())).await;
        let r = fake_dns::resolver(&fake, true, Some(&root.anchor));
        let res = HickorySrvResolver::lookup_stage(&r, SRV_NAME, TEST_TIMEOUTS)
            .await
            .expect("DNSSEC-capable stage must succeed");
        assert_eq!(res.len(), 5);
    }

    /// A transient SERVFAIL on the probe must not fail the stage: resolution
    /// eventually succeeds and the stub saw at least 2 DNSKEY queries (the
    /// assertion is deliberately agnostic of whether our retry or hickory's
    /// own retry issued the second one).
    #[tokio::test]
    async fn probe_servfail_once_is_retried() {
        let root = std::sync::Arc::new(fake_dns::signed_root());
        let fake = fake_dns::spawn(4, Dnskey::ServFailOnce(root.clone())).await;
        let r = fake_dns::resolver(&fake, true, Some(&root.anchor));
        let res = HickorySrvResolver::lookup_stage(&r, SRV_NAME, TEST_TIMEOUTS)
            .await
            .expect("one SERVFAIL must not fail the stage");
        assert_eq!(res.len(), 4);
        assert!(
            fake.dnskey_queries
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        );
    }

    /// Definitive negative answers are final; SERVFAIL-like and transport
    /// errors (including hickory's message error for an unauthenticated
    /// negative response) get the one retry.
    #[test]
    fn probe_error_classification() {
        use hickory_resolver::net::NoRecords;
        fn no_records(code: ResponseCode) -> ResolveError {
            ResolveError::from(NoRecords::new(Query::new(), code))
        }
        let transient = HickorySrvResolver::probe_error_is_transient;
        assert!(transient(&no_records(ResponseCode::ServFail)));
        assert!(transient(&ResolveError::Timeout));
        assert!(transient(&ResolveError::from(
            "could not validate negative response missing SOA"
        )));
        assert!(!transient(&no_records(ResponseCode::NoError)));
        assert!(!transient(&no_records(ResponseCode::NXDomain)));
    }

    /// The probe failure is distinguishable from an SRV failure and survives
    /// into the stringified per-resolver errors of `AllResolversFailed`.
    #[tokio::test]
    async fn probe_failure_is_distinguishable_in_chain_error() {
        let sys = fake_dns::spawn(2, Dnskey::Empty).await;
        let built = counter();
        let res = HickorySrvResolver::run_chain(
            SRV_NAME,
            chain(
                fake_dns::resolver(&sys, true, None),
                None,
                fake_dns::resolver(&sys, true, None),
                None,
                &built,
            ),
            TEST_TIMEOUTS,
        )
        .await;
        match res {
            Err(SrvResolveError::AllResolversFailed {
                system, default, ..
            }) => {
                assert!(system.contains("cannot serve DNSSEC"), "{system}");
                assert!(default.contains("cannot serve DNSSEC"), "{default}");
            }
            other => panic!("expected AllResolversFailed, got {other:?}"),
        }
    }

    /// (d) An attacker-style first stage answers the SRV query with records
    /// but drops DNSKEY: its records must NOT be accepted; the later
    /// DNSSEC-capable stage wins, and the unvalidated last resort is never
    /// even built.
    #[tokio::test]
    async fn attacker_stage_is_rejected_and_capable_stage_wins() {
        let attacker = fake_dns::spawn(7, Dnskey::Drop).await;
        let root = std::sync::Arc::new(fake_dns::signed_root());
        let good = fake_dns::spawn(3, Dnskey::Signed(root.clone())).await;
        let last = fake_dns::spawn(9, Dnskey::Empty).await;
        let built = counter();

        let started = std::time::Instant::now();
        let res = HickorySrvResolver::run_chain(
            SRV_NAME,
            chain(
                fake_dns::resolver(&attacker, true, Some(&root.anchor)),
                Some(fake_dns::resolver(&good, true, Some(&root.anchor))),
                fake_dns::resolver(&good, true, Some(&root.anchor)),
                Some(fake_dns::resolver(&last, false, None)),
                &built,
            ),
            TEST_TIMEOUTS,
        )
        .await
        .expect("chain must succeed via the DNSSEC-capable stage");
        assert_eq!(res.len(), 3, "records must come from the validating stage");
        assert!(started.elapsed() < TEST_TIMEOUTS.probe_total() * 10 + Duration::from_secs(5));
        // system + fallback only: neither default nor last resort was built.
        assert_eq!(built.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// With ALL validating stages non-DNSSEC the chain reaches the unvalidated
    /// last resort exactly once and returns its records; total time is
    /// bounded by stages x probe budget plus the last resort.
    #[tokio::test]
    async fn all_stages_non_dnssec_reach_last_resort_once() {
        let sys = fake_dns::spawn(4, Dnskey::Empty).await;
        let fb = fake_dns::spawn(5, Dnskey::Drop).await;
        let def = fake_dns::spawn(6, Dnskey::Empty).await;
        let last = fake_dns::spawn(8, Dnskey::Empty).await;
        let built = counter();

        let started = std::time::Instant::now();
        let res = HickorySrvResolver::run_chain(
            SRV_NAME,
            chain(
                fake_dns::resolver(&sys, true, None),
                Some(fake_dns::resolver(&fb, true, None)),
                fake_dns::resolver(&def, true, None),
                Some(fake_dns::resolver(&last, false, None)),
                &built,
            ),
            TEST_TIMEOUTS,
        )
        .await
        .expect("last resort returns the unvalidated records");
        assert_eq!(res.len(), 8, "records come from the last resort");
        assert!(
            started.elapsed() < TEST_TIMEOUTS.stage,
            "chain took {:?}",
            started.elapsed()
        );
        assert_eq!(built.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    /// A successful first stage builds exactly one resolver (no eager
    /// construction of the fallback/default/last-resort resolvers).
    #[tokio::test]
    async fn successful_first_stage_builds_one_resolver() {
        let root = std::sync::Arc::new(fake_dns::signed_root());
        let good = fake_dns::spawn(2, Dnskey::Signed(root.clone())).await;
        let built = counter();
        let res = HickorySrvResolver::run_chain(
            SRV_NAME,
            chain(
                fake_dns::resolver(&good, true, Some(&root.anchor)),
                Some(fake_dns::resolver(&good, true, Some(&root.anchor))),
                fake_dns::resolver(&good, true, Some(&root.anchor)),
                Some(fake_dns::resolver(&good, false, None)),
                &built,
            ),
            TEST_TIMEOUTS,
        )
        .await
        .expect("first stage succeeds");
        assert_eq!(res.len(), 2);
        assert_eq!(built.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
