# Phase 27 Proposal — go-algorand v5.1.2-stable parity

Phase 27 moves algod-rust's parity target from go-algorand `v5.1.1-stable`
to `v5.1.2-stable`, per the `algod-version-upgrade` skill, and keeps the
Phase 17 test-parity map complete at the new pin.

_Status: **complete**, see [`PHASE27_VALIDATION.md`](PHASE27_VALIDATION.md)._

Tracking epic: [#2798](https://github.com/xarmian/algod-rust/issues/2798) (`docs/epics/Epic-35-Go-Algorand-v5.1.2-Parity.md`).

## Motivation

Upstream describes `v5.1.2-stable` as hardening "against heavy and adversarial
load across networking, transaction handling and consensus processing", a
libp2p upgrade, a participation-registry deadlock fix and groundwork for ML-DSA
post-quantum accounts (not yet enabled). It contains **no protocol upgrade**.
Most of the work arrived in one unitemised squash commit (`bb6ad30bb`, 79
files), so the inventory comes from the diff, not the release notes.

## Scope

`OLD` = `v5.1.1-stable` (`0cb826e3fb62ccb5666cbb1552d840585ac3cfe5`)
`NEW` = `v5.1.2-stable` (`395260b9073211c64c0d45d33f4dc9e0c92c2a27`)

`TAGS_IN_RANGE` = `{v5.1.2-beta, v5.1.2-stable}`. The beta tag (`2d71a3c0a`)
is not an ancestor of the stable tag — each is a merge of `bb6ad30bb` on its
own release branch — but the two trees are byte-identical, so the beta is in
scope and is the origin tag of every change (`algod:v5.1.2-beta` +
`algod:v5.1.2-stable` on every sub-issue).

### Classified inventory

| Area | Classification | Sub-issue |
|---|---|---|
| ML-DSA native accounts `m4`/`m6`/`m8` (`EnableSigSchemeMLDSA44/65/87`, vFuture) | consensus-critical | #2800 |
| State-proof `s` / merkle-sig `vkey` required msgp fields | consensus-critical (decode) | #2801 |
| State-proof verifier check order, signature cache, Falcon `signature too short` | behavioral-other | #2802 |
| Proposal payset inner-txn nesting cap (`CheckPaysetGroup`, 9 levels) | consensus-critical | #2803 |
| Deferred payload decode-once, canonical-encoding check | consensus-critical (agreement) | #2804 |
| Restart re-requests restored payloads; failed crash-state write | consensus-critical (agreement liveness) | #2805 |
| Crypto verifier quit / shutdown | behavioral-other | #2806 |
| Inner-error attributes, `approval-program-hash` | api | #2807 |
| Pool recompute deferral/budget, app-call reserve, skip re-verify | behavioral-other | #2808 |
| txHandler P2P threshold, hybrid P2P→WS bridge limiter | network | #2809 |
| WS incoming limits (pending, 503), 412 body, 30 s ReadTimeout | network | #2810 |
| Per-origin open-connection limit at accept | behavioral-other | #2811 |
| rpcs write deadlines, per-host block memory, fair block queue | behavioral-other | #2812 |
| wsPeer MOI filter, Respond full/closed, netprio | behavioral-other | #2813 |
| ElasticRateLimiter reservation, `IsEmpty` | behavioral-other | #2814 |
| DHT address filter / provider cap / unknown-key reset | network | #2815 |
| P2P stream setup per connection, crossed-stream reset | network | #2816 |
| P2P protection lifecycle, removePeer | behavioral-other | #2817 |
| algokey ed-from-seed, ML-DSA keys | behavioral-other | #2818 |
| kmd `swagger.json` `x-go-package` | api | #2819 |
| Version-pin sweep + `repin` | infrastructure | #2799 |
| Residual test-parity re-verification (one issue per area file) | testing | #2820–#2826 |

### Non-goals (`not-applicable`)

The multisig type move apart from the kmd swagger bytes; Go slice-aliasing
copies in `box.go` / `eval.go`; the `GOFIPS140` init guard; FairQueue caching;
Go allocation/LRU/lock-ordering fixes in the ledger and participation registry;
libp2p library bumps (wire-neutral: protocol IDs, provider keys and gossipsub
params unchanged); log levels and metrics; algod-rust has no logfilter;
dependabot, CI, version bumps. Each is justified in the epic doc and
re-checked in the close-out completeness pass.

`docs/DIVERGENCES.md` was consulted. DIV-001 (pure-Rust Falcon) is the only
registered area touched (the `falconWrapper.go` error text, #2802); its
evidence is re-verified there, not re-ported. No new `DIV-` entries (project
rule).

### Test parity (Pass C)

`docs/phase27/test_parity_delta.md`: 3,397 → 3,463 Go tests; **66 added, 0
removed, 14 moved, 93 body-changed**. Every added and body-changed test is owned
by exactly one sub-issue. The 14 moved tests appear as `_no row_` in the
body-changed table only because the report looks them up at their new path
before `repin`; they are re-verified in #2800 and #2820.

## Success criteria

- [x] No `phase:27` issue open.
- [x] `python3 scripts/phase17_parity_delta.py check --tag v5.1.2-stable --go-algorand ../go-algorand` exits 0 (map pinned to v5.1.2-stable, complete, not-implemented = missing-test = unclassified = 0, partial = 0 except the 3 accepted named rows `TestUnstakedNetworkLinearGrowth`, `TestStakedNetworkQuadricGrowth`, `TestAgreementSynchronousFuture5_DynamicFilterRounds`).
- [x] Live dual-node REST conformance and mixed-cluster soak green against go `v5.1.2-stable` (`algorand/algod:5.1.2-stable` image exists).
- [x] `docs/PHASE27_VALIDATION.md` evidence map written; CLAUDE.md pin and Phase 17 sentence refreshed.
