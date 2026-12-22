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

//! `dnsaddr` multiaddr-via-DNS resolution for libp2p bootstrap entries.
//!
//! Mirrors go-algorand's `network/p2p/dnsaddr/resolve.go`
//! (`MultiaddrsFromResolver` / `Iterate`): a `/dnsaddr/<domain>` multiaddr
//! is resolved by querying the `_dnsaddr.<domain>` TXT record set; each TXT
//! value has the form `dnsaddr=<multiaddr>`. A resolved multiaddr whose
//! first protocol is itself `/dnsaddr/<domain>` is followed recursively
//! (bounded by [`MAX_HOPS`], matching go's `maxHops = 25`) so a nested
//! dnsaddr tree is fully expanded into concrete multiaddrs. Pinned to go by
//! `tests/dnsaddr_oracle.rs` (`tools/address-oracle`).
//!
//! This is distinct from the existing WS-gossip SRV/phonebook bootstrap in
//! `algo-network` (`_algobootstrap._tcp.<domain>` SRV records resolved by
//! [`HickorySrvResolver`](https://docs.rs/algo-network) into `host:port`
//! pairs): Algorand's libp2p bootstrap DNS records resolve to full libp2p
//! multiaddrs (`/ip4/.../tcp/.../p2p/<peer-id>`) via TXT, not SRV.

use std::collections::VecDeque;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use algo_types::go_multiaddr::{self, Component};
use hickory_resolver::config::{ResolverConfig, ServerGroup, CLOUDFLARE, GOOGLE};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::NetError as ResolveError;
use hickory_resolver::proto::op::Query;
use hickory_resolver::proto::rr::{RData, Record};
use hickory_resolver::TokioResolver;
use libp2p::Multiaddr;
use tracing::debug;

/// Matches go's `Iterate`'s `maxHops = 25` — an upper bound on recursive
/// `dnsaddr` chasing, to guard against a circular DNS configuration.
const MAX_HOPS: usize = 25;

const DNSADDR_TXT_PREFIX: &str = "dnsaddr=";

/// The code of the `dnsaddr` protocol.
const P_DNSADDR: u64 = 56;

/// go-multiaddr-dns `maxResolvedAddrs`: the most addresses one lookup gives.
const MAX_RESOLVED_ADDRS: usize = 100;

/// One DNS resolver: a TXT lookup that answers, or fails with a message.
pub trait TxtResolver: Send + Sync {
    /// The TXT records of `name`.
    fn lookup<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
}

/// The resolvers to ask, in order of preference (go `ResolveController`).
pub trait DnsaddrResolver: Send + Sync {
    /// go's `Resolver` and `NextResolver`: every call starts a new pass.
    fn resolvers(&self) -> Vec<&dyn TxtResolver>;
}

/// Production [`DnsaddrResolver`] backed by hickory-resolver, following the
/// same system -> fallback -> default resolver chain as
/// `algo-network`'s [`HickorySrvResolver`](https://docs.rs/algo-network)
/// (mirroring go's `MultiaddrDNSResolveController`).
pub struct HickoryDnsaddrResolver {
    system: HickoryStage,
    /// Only with a configured fallback address (go: `fallbackDNSResolverAddress != ""`).
    fallback: Option<HickoryStage>,
    default: HickoryStage,
}

impl HickoryDnsaddrResolver {
    /// Create a new resolver. `fallback_dns` is an optional IP address used
    /// as a fallback when the system resolver fails.
    pub fn new(fallback_dns: Option<String>) -> Self {
        Self::new_with_dnssec_validation(fallback_dns, true)
    }

    /// [`Self::new`], checking DNSSEC signatures only if `validate` (go's
    /// `NewMultiaddrDNSResolveController(secure, ..)`).
    pub fn new_with_dnssec_validation(fallback_dns: Option<String>, validate: bool) -> Self {
        Self {
            system: HickoryStage::new(move || {
                Self::system_resolver(validate).map_err(|e| e.to_string())
            }),
            fallback: fallback_dns.map(|addr| {
                HickoryStage::new(move || {
                    Self::fallback_resolver(&addr, validate)
                        .ok_or_else(|| "fallback address could not be parsed".to_string())
                })
            }),
            default: HickoryStage::new(move || Ok(Self::default_resolver(validate))),
        }
    }

    fn build_resolver(config: ResolverConfig, validate: bool) -> TokioResolver {
        let provider = TokioRuntimeProvider::default();
        let mut builder = TokioResolver::builder_with_config(config, provider);
        let opts = builder.options_mut();
        opts.validate = validate;
        opts.try_tcp_on_error = true;
        builder
            .build()
            .expect("resolver build only fails on invalid TLS/QUIC config; ours is plain UDP/TCP")
    }

    fn system_resolver(validate: bool) -> Result<TokioResolver, ResolveError> {
        let mut builder = TokioResolver::builder_tokio()?;
        let opts = builder.options_mut();
        opts.validate = validate;
        opts.try_tcp_on_error = true;
        builder.build()
    }

    fn fallback_resolver(addr: &str, validate: bool) -> Option<TokioResolver> {
        let ip: IpAddr = addr.parse().ok()?;
        let ips = [ip];
        let group = ServerGroup {
            ips: &ips,
            server_name: "",
            path: "",
        };
        let config = ResolverConfig::udp_and_tcp(&group);
        Some(Self::build_resolver(config, validate))
    }

    fn default_resolver(validate: bool) -> TokioResolver {
        let mut name_servers: Vec<_> = CLOUDFLARE.udp_and_tcp().collect();
        name_servers.extend(GOOGLE.udp_and_tcp());
        let config = ResolverConfig::from_name_servers(name_servers);
        Self::build_resolver(config, validate)
    }

    async fn do_lookup(resolver: &TokioResolver, name: &str) -> Result<Vec<String>, String> {
        let lookup = resolver.txt_lookup(name).await.map_err(|e| e.to_string())?;
        txt_values(
            lookup.query(),
            lookup.answers(),
            resolver.options().validate,
        )
    }
}

/// The text of a TXT answer, as go's two resolvers give it.
///
/// Validating (`dnssec.Resolver.LookupTXT`): only the queried name's records
/// count ([`answers_for_query`]), an answer without any is a failed lookup, and
/// every character-string is a value of its own, with the escapes that
/// `miekg/dns` reads it with. Not validating (`net.Resolver.LookupTXT`): every
/// TXT record of the answer counts, so a CNAME is followed, and the
/// character-strings of a record are joined.
fn txt_values(query: &Query, answers: &[Record], validated: bool) -> Result<Vec<String>, String> {
    let txt = |record: &Record| match &record.data {
        RData::TXT(txt) => Some(txt.txt_data.clone()),
        _ => None,
    };
    if !validated {
        let joined = answers.iter().filter_map(txt).map(|strings| {
            let bytes: Vec<u8> = strings.iter().flat_map(|s| s.iter().copied()).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        });
        return Ok(joined.collect());
    }
    let own: Vec<_> = answers_for_query(query, answers).filter_map(txt).collect();
    if own.is_empty() {
        let name = query.name().to_lowercase();
        return Err(format!("no signature for {name} type TXT in DNS response"));
    }
    Ok(own.iter().flatten().map(|s| escape_txt(s)).collect())
}

/// `miekg/dns` `unpackString`.
fn escape_txt(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'"' | b'\\' => text.extend(['\\', char::from(b)]),
            b' '..=b'~' => text.push(char::from(b)),
            _ => text.push_str(&format!("\\{b:03}")),
        }
    }
    text
}

/// A hickory resolver that is built on first use and then kept, so its cache
/// (including the DNSSEC trust chain) survives across lookups, as go v5.1.1's
/// controller keeps the resolvers it has created.
struct HickoryStage {
    build: Box<dyn Fn() -> Result<TokioResolver, String> + Send + Sync>,
    resolver: std::sync::Mutex<Option<std::sync::Arc<TokioResolver>>>,
}

impl HickoryStage {
    fn new(build: impl Fn() -> Result<TokioResolver, String> + Send + Sync + 'static) -> Self {
        Self {
            build: Box::new(build),
            resolver: std::sync::Mutex::new(None),
        }
    }

    fn get(&self) -> Result<std::sync::Arc<TokioResolver>, String> {
        let mut guard = self.resolver.lock().expect("resolver mutex poisoned");
        if let Some(r) = guard.as_ref() {
            return Ok(std::sync::Arc::clone(r));
        }
        let r = std::sync::Arc::new((self.build)()?);
        *guard = Some(std::sync::Arc::clone(&r));
        Ok(r)
    }
}

impl TxtResolver for HickoryStage {
    fn lookup<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        Box::pin(async move {
            let resolver = self.get()?;
            HickoryDnsaddrResolver::do_lookup(&resolver, name).await
        })
    }
}

impl DnsaddrResolver for HickoryDnsaddrResolver {
    fn resolvers(&self) -> Vec<&dyn TxtResolver> {
        let mut all: Vec<&dyn TxtResolver> = vec![&self.system];
        if let Some(fallback) = &self.fallback {
            all.push(fallback);
        }
        all.push(&self.default);
        all
    }
}

/// go `isDnsaddr`.
fn is_dnsaddr(addr: &[Component]) -> bool {
    addr.first().is_some_and(|c| c.code == P_DNSADDR)
}

/// go-multiaddr-dns `Resolver.Resolve` of an address that starts with
/// `/dnsaddr/<domain>`: the addresses in the domain's records. What follows the
/// domain (`/p2p/<peer-id>`) selects the records that end with it.
async fn resolve(
    resolver: &dyn TxtResolver,
    dnsaddr: &[Component],
) -> Result<Vec<Vec<Component>>, String> {
    let (domain, suffix) = (&dnsaddr[0].value, &dnsaddr[1..]);
    let name = format!("_dnsaddr.{}", String::from_utf8_lossy(domain));
    let records = resolver.lookup(&name).await?;
    Ok(records
        .iter()
        .filter_map(|txt| {
            let text = txt.strip_prefix(DNSADDR_TXT_PREFIX)?;
            go_multiaddr::components(text)
                .inspect_err(|e| debug!(value = text, error = %e, "ignoring dnsaddr record"))
                .ok()
        })
        .filter(|addr| addr.len() > suffix.len() && addr.ends_with(suffix))
        .take(MAX_RESOLVED_ADDRS)
        .collect())
}

/// go `MultiaddrsFromResolver` with `Iterate`: the addresses found by following
/// `/dnsaddr/<domain>`, and why the search ended early, if it did.
///
/// A resolver that fails is not asked again; when the last one has failed, the
/// domains still to look up are given up.
pub async fn resolve_multiaddrs(
    domain: &str,
    controller: &dyn DnsaddrResolver,
) -> (Vec<Multiaddr>, Result<(), String>) {
    let initial = format!("/dnsaddr/{domain}");
    let mut found = Vec::new();
    let mut to_resolve = match go_multiaddr::components(&initial) {
        Ok(addr) => VecDeque::from([addr]),
        Err(e) => {
            let why = format!("unable to construct multiaddr for {domain} : {e}");
            return (found, Err(why));
        }
    };
    let mut resolvers = controller.resolvers().into_iter();
    let Some(mut resolver) = resolvers.next() else {
        let why = "passed controller has no resolvers Iterate";
        return (found, Err(why.into()));
    };
    let mut hops = 0;
    while let Some(current) = to_resolve.front() {
        hops += 1;
        if hops > MAX_HOPS {
            let why = format!("max hops reached while resolving dnsaddr {initial}");
            return (found, Err(why));
        }
        let addrs = match resolve(resolver, current).await {
            Ok(addrs) => addrs,
            Err(e) => match resolvers.next() {
                Some(next) => {
                    resolver = next;
                    continue;
                }
                None => return (found, Err(e)),
            },
        };
        to_resolve.pop_front();
        for addr in addrs {
            if is_dnsaddr(&addr) {
                to_resolve.push_back(addr);
                continue;
            }
            // one that this libp2p has no type for could not be dialled
            let bytes = addr.into_iter().flat_map(|c| c.bytes).collect::<Vec<_>>();
            match Multiaddr::try_from(bytes) {
                Ok(addr) => found.push(addr),
                Err(e) => debug!(error = %e, "ignoring dnsaddr record"),
            }
        }
    }
    (found, Ok(()))
}

/// The answer records that a validated `query` may use: those owned by the queried name
/// and of its class. go v5.1.1 binds every DNSSEC answer to its query
/// (`selectRRSet`, #6783): a response may also carry RRsets of other names
/// (genuinely signed, e.g. replayed from another bootstrap domain), and
/// hickory returns the whole answer section unfiltered when the queried name is
/// present. A CNAME is not followed (go: "rejects a CNAME for a TXT query").
/// A bootstrap SRV/TXT name served through a CNAME therefore fails, as in
/// go. Keep in sync with the copy in `algo-network/src/srv_resolver.rs` (algo-p2p cannot depend on algo-network).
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

    /// go's dnsaddr resolvers use the same DNSSEC client as the SRV ones: a
    /// 1232-byte EDNS buffer, DO bit, TCP retry (`TestQueryAdvertisesReducedEDNSBuffer`).
    #[test]
    fn dnsaddr_resolvers_validate_with_a_1232_byte_edns_buffer_and_tcp_retry() {
        let resolver = HickoryDnsaddrResolver::default_resolver(true);
        let opts = resolver.options();
        assert!(opts.validate && opts.edns0 && opts.try_tcp_on_error);
        assert_eq!(opts.edns_payload_len, 1232);
        assert!(
            !HickoryDnsaddrResolver::default_resolver(false)
                .options()
                .validate
        );
    }

    /// go v5.1.1 `TestSelectRRSet` / `TestLookupRejectsSignedRRSetFromAnotherName`:
    /// a signed TXT RRset of another name carried in the answer is not a dnsaddr
    /// of the queried domain.
    #[test]
    fn answers_for_query_keeps_only_the_queried_name() {
        use hickory_resolver::proto::rr::rdata::TXT;
        use hickory_resolver::proto::rr::{Name, RecordType};
        #[allow(deprecated)]
        let txt = |owner: &str, text: &str| {
            Record::from_rdata(
                Name::from_ascii(owner).unwrap(),
                60,
                RData::TXT(TXT::new(vec![text.to_string()])),
            )
        };
        let wanted = txt("_dnsaddr.wanted.test.", "dnsaddr=/ip4/1.2.3.4/tcp/1");
        let foreign = txt("_dnsaddr.foreign.test.", "dnsaddr=/ip4/6.6.6.6/tcp/1");
        let answers = vec![foreign.clone(), wanted.clone()];
        for qname in ["_dnsaddr.wanted.test.", "_DNSADDR.Wanted.TEST."] {
            let query = Query::query(Name::from_ascii(qname).unwrap(), RecordType::TXT);
            let kept: Vec<&Record> = answers_for_query(&query, &answers).collect();
            assert_eq!(kept, vec![&wanted], "{qname}");
        }
        let query = Query::query(
            Name::from_ascii("_dnsaddr.wanted.test.").unwrap(),
            RecordType::TXT,
        );
        assert_eq!(answers_for_query(&query, &[foreign]).count(), 0);
    }

    /// go `dnssec.Resolver.LookupTXT` and `net.Resolver.LookupTXT` read the same
    /// answer differently.
    #[test]
    fn txt_values_are_read_as_the_resolver_in_use_reads_them() {
        use hickory_resolver::proto::rr::rdata::TXT;
        use hickory_resolver::proto::rr::{Name, RecordType};
        let name = |n: &str| Name::from_ascii(n).unwrap();
        let txt = |owner: &str, strings: Vec<&[u8]>| {
            Record::from_rdata(
                name(owner),
                60,
                RData::TXT(TXT::try_new(strings.into_iter()).unwrap()),
            )
        };
        let query = Query::query(name("_dnsaddr.Wanted.test."), RecordType::TXT);
        let own = txt(
            "_dnsaddr.wanted.test.",
            vec![b"dnsaddr=/ip4/1.2.3.4", b"/tcp/1", b"a\"\\~ \x1f\x7f\xff"],
        );
        let foreign = txt("_dnsaddr.foreign.test.", vec![b"x"]);
        let answers = [foreign.clone(), own];
        assert_eq!(
            txt_values(&query, &answers, true).unwrap(),
            ["dnsaddr=/ip4/1.2.3.4", "/tcp/1", r#"a\"\\~ \031\127\255"#]
        );
        assert_eq!(
            txt_values(&query, &answers, false).unwrap(),
            ["x", "dnsaddr=/ip4/1.2.3.4/tcp/1a\"\\~ \u{1f}\u{7f}\u{fffd}"]
        );
        // the next resolver is asked, instead of the domain having no records
        assert_eq!(
            txt_values(&query, &[foreign], true).unwrap_err(),
            "no signature for _dnsaddr.wanted.test. type TXT in DNS response"
        );
    }
    use super::*;

    // Go: `TestIsDnsaddr` (`network/p2p/dnsaddr/resolve_test.go`) — direct
    // port of the same table (`is_dnsaddr` is a private fn in this module,
    // so the test module can call it directly rather than only exercising it
    // indirectly through `resolve_multiaddrs`).
    #[test]
    fn is_dnsaddr_table() {
        let cases: &[(&str, bool)] = &[
            ("/dnsaddr/foobar.com", true),
            (
                "/dnsaddr/foobar.com/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
                true,
            ),
            (
                "/dnsaddr/foobar.com/ip4/127.0.0.1/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
                true,
            ),
            ("/dns4/foobar.com", false),
            ("/dns6/foobar.com", false),
            (
                "/dns4/foobar.com/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
                false,
            ),
        ];
        for (addr, expected) in cases {
            let maddr = go_multiaddr::components(addr).expect("valid multiaddr");
            assert_eq!(
                is_dnsaddr(&maddr),
                *expected,
                "is_dnsaddr({addr}) expected {expected}"
            );
        }
    }

    // -------------------------------------------------------------------
    // go v5.1.1 `network/p2p/dnsaddr/resolveController_test.go`:
    // `TestControllerRecoversAfterOutage`, `TestControllerTriesEachResolverPerLookup`,
    // `TestControllerBackupAfterPrimaryFailure`.
    // -------------------------------------------------------------------

    const TEST_DNSADDR: &str =
        "dnsaddr=/ip4/1.2.3.4/tcp/4190/p2p/12D3KooWSH9L2dT6GYUg2HKXDzNiY3tjH75ibU4yJsWVWGaQRZ2x";

    /// go's `fakeDNS`: answers dnsaddr TXT lookups and counts them; fails while
    /// `down` is set and always for names starting with `_dnsaddr.down.`.
    #[derive(Default)]
    struct FakeStage {
        down: std::sync::atomic::AtomicBool,
        lookups: std::sync::atomic::AtomicUsize,
    }

    impl FakeStage {
        fn set_down(&self, down: bool) {
            self.down.store(down, std::sync::atomic::Ordering::SeqCst);
        }
        fn lookups(&self) -> usize {
            self.lookups.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl TxtResolver for FakeStage {
        fn lookup<'a>(
            &'a self,
            name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            Box::pin(async move {
                self.lookups
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.down.load(std::sync::atomic::Ordering::SeqCst)
                    || name.starts_with("_dnsaddr.down.")
                {
                    return Err("i/o timeout".to_string());
                }
                Ok(vec![TEST_DNSADDR.to_string()])
            })
        }
    }

    struct Fakes([FakeStage; 2]);

    impl DnsaddrResolver for Fakes {
        fn resolvers(&self) -> Vec<&dyn TxtResolver> {
            self.0.iter().map(|s| s as &dyn TxtResolver).collect()
        }
    }

    impl Fakes {
        async fn resolve(&self, domain: &str) -> Result<usize, String> {
            let (addrs, ended) = resolve_multiaddrs(domain, self).await;
            ended.map(|()| addrs.len())
        }
        fn lookups(&self) -> [usize; 2] {
            [self.0[0].lookups(), self.0[1].lookups()]
        }
    }

    /// A lookup after an outage tries the resolvers again instead of failing
    /// because the outage used them all up, and every lookup starts with the
    /// preferred resolver (`TestControllerRecoversAfterOutage` /
    /// `TestControllerTriesEachResolverPerLookup`).
    #[tokio::test]
    async fn every_lookup_starts_a_new_pass_through_the_resolvers() {
        let dns = Fakes(Default::default());
        let [a, b] = &dns.0;
        assert_eq!(dns.resolve("example.com").await, Ok(1));
        assert_eq!(dns.lookups(), [1, 0]);

        a.set_down(true);
        b.set_down(true);
        let down = Err("i/o timeout".to_string());
        assert_eq!(dns.resolve("example.com").await, down);
        assert_eq!(dns.lookups(), [2, 1]);

        // the outage is over for b only: a is tried first and fails, b answers
        b.set_down(false);
        assert_eq!(dns.resolve("example.com").await, Ok(1));
        assert_eq!(dns.lookups(), [3, 2]);

        // both recovered: the next lookup starts again with a
        a.set_down(false);
        assert_eq!(dns.resolve("example.com").await, Ok(1));
        assert_eq!(dns.lookups(), [4, 2]);
    }

    /// A failed lookup of the primary bootstrap domain does not prevent the
    /// lookup of the backup domain on the same resolver
    /// (`TestControllerBackupAfterPrimaryFailure`).
    #[tokio::test]
    async fn backup_domain_is_resolved_after_the_primary_failed() {
        let dns = Fakes(Default::default());
        assert!(dns.resolve("down.example.com").await.is_err());
        assert_eq!(dns.resolve("example.com").await, Ok(1));
    }

    #[tokio::test]
    async fn a_controller_without_resolvers_is_an_error() {
        struct None;
        impl DnsaddrResolver for None {
            fn resolvers(&self) -> Vec<&dyn TxtResolver> {
                Vec::new()
            }
        }
        let (found, ended) = resolve_multiaddrs("a.b", &None).await;
        assert!(found.is_empty());
        let why = "passed controller has no resolvers Iterate";
        assert_eq!(ended.unwrap_err(), why);
    }

    /// go: "each resolver is created on first use and then reused" (a DNSSEC
    /// resolver keeps its trust chain cache across lookups).
    #[test]
    fn resolvers_are_created_on_first_use_and_then_reused() {
        let created = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&created);
        let stage = HickoryStage::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(HickoryDnsaddrResolver::default_resolver(true))
        });
        assert_eq!(created.load(std::sync::atomic::Ordering::SeqCst), 0);
        let first = stage.get().unwrap();
        let second = stage.get().unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        assert_eq!(created.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// go: "It should not include fallback if none was specified"
    /// (`TestDnsAddrResolveController`).
    #[test]
    fn fallback_stage_exists_only_when_configured() {
        let count = |fallback| HickoryDnsaddrResolver::new(fallback).resolvers().len();
        assert_eq!(count(None), 2);
        assert_eq!(count(Some("1.2.3.4".into())), 3);
    }
}
