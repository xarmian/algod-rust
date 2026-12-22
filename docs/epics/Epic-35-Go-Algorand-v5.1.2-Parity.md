# Epic: go-algorand v5.1.2-stable parity

Tracks moving algod-rust's parity target from go-algorand `v5.1.1-stable` to
`v5.1.2-stable`, per the `algod-version-upgrade` skill. GitHub epic issue:
[#2798](https://github.com/xarmian/algod-rust/issues/2798). Proposal:
`docs/PHASE27_PROPOSAL.md`.

## Stage 1 — Tags in range

- `OLD` = `v5.1.1-stable` (`0cb826e3fb62ccb5666cbb1552d840585ac3cfe5`)
- `NEW` = `v5.1.2-stable` (`395260b9073211c64c0d45d33f4dc9e0c92c2a27`)
- `TAGS_IN_RANGE` = `{v5.1.2-beta, v5.1.2-stable}`. `v5.1.2-beta`
  (`2d71a3c0a`) is **not an ancestor** of `v5.1.2-stable` (both are merges of
  `bb6ad30bb` on separate release branches) but its tree is byte-identical, so
  it is in scope and is every sub-issue's origin tag (`algod:v5.1.2-beta` +
  `algod:v5.1.2-stable`).
- 24 commits; one of them (`bb6ad30bb`, "Bug Fixes: update, refactor, and
  enhance code", 79 files) is an unitemised hardening squash, analysed from the
  diff. **No protocol upgrade**: the only new consensus params
  (`EnableSigSchemeMLDSA44/65/87`) are `vFuture`-only.

## Stage 2 — Classified inventory

| Change | Upstream | Classification | Sub-issue |
|---|---|---|---|
| ML-DSA native accounts `m4`/`m6`/`m8` (params, registry, verifier, fees) | #6822, bb6ad30bb | consensus-critical (vFuture) | #2800 |
| State-proof `s` / merkle-sig `vkey` become `required` msgp fields | bb6ad30bb | consensus-critical (decode) | #2801 |
| State-proof verifier: participants before signatures, sig cache; Falcon `signature too short` text (DIV-001 area, re-verify its evidence) | bb6ad30bb, #6821 | behavioral-other | #2802 |
| Proposal payset inner-txn nesting cap (9) in `CheckPaysetGroup` | bb6ad30bb | consensus-critical (proposal screen) | #2803 |
| Deferred payload decode-once + canonical-encoding check | bb6ad30bb | consensus-critical (agreement) | #2804 |
| Restart re-requests restored payloads; crash-state write failure | #6828, bb6ad30bb | consensus-critical (agreement liveness) | #2805 |
| Crypto verifier quit cancels; shutdown with undelivered results | bb6ad30bb | behavioral-other | #2806 |
| Inner-error attrs + `approval-program-hash` for failed inner creates | #6845 | api | #2807 |
| Pool: recompute deferral/budget, app-call reserve, skip re-verify | #6837, bb6ad30bb | behavioral-other | #2808 |
| txHandler P2P threshold, hybrid bridge limiter, listed-relay set | bb6ad30bb | network | #2809 |
| WS incoming limits count pending (503), 412 body, 30 s ReadTimeout | #6840, bb6ad30bb | network | #2810 |
| Per-origin open-connection limit at accept | bb6ad30bb | behavioral-other | #2811 |
| rpcs write deadlines, per-host block memory, fair block queue | bb6ad30bb, #6857 | behavioral-other | #2812 |
| wsPeer MOI filter, Respond full/closed, netprio first response | bb6ad30bb | behavioral-other | #2813 |
| ElasticRateLimiter fail-fast reservation; `IsEmpty` walk errors | bb6ad30bb, #6843 | behavioral-other | #2814 |
| DHT address filter, provider cap, unknown-key reset | bb6ad30bb, #6859 | network | #2815 |
| P2P streams: one setup per peer, open on its conn, crossed reset | #6844, #6842 | network | #2816 |
| P2P protection lifecycle; removePeer keeps open peer | #6842, #6847 | behavioral-other | #2817 |
| algokey ed-from-seed signing, ML-DSA keys/hedged signing | #6834, #6822 | behavioral-other | #2818 |
| kmd `swagger.json` `x-go-package` (multisig move) | #6821, #6848 | api | #2819 |

### Not applicable (reviewed decisions)

- Multisig type move `crypto` → `data/transactions` (#6821, #6848) apart from
  the kmd swagger bytes (#2819): error texts, codec tags and size bounds are
  unchanged (`TestMaxSizesCorrect` same value).
- `box_resize`/`box_put` copies and `slices.Clip`→`slices.Clone` of inner
  approval/clear programs (bb6ad30bb): Go slice aliasing/memory retention; bytes
  and results identical, Rust owns its buffers.
- `crypto/mldsa.go` init panic under `GOFIPS140=v1.0.0` (moved from
  `logic/crypto.go`): Go-toolchain guard (`TestMLDSAFIPS140v1`, classified in
  #2800).
- FairQueue victim-length caching (#6857): same result, perf only; Rust's
  `fair_queue.rs` already does it.
- `ledger/eval` applyData-mismatch error no longer prints the ApplyData, compact
  delta allocation sizing, `acctonline` cache-write race (bb6ad30bb): internal
  error text / Go allocation / Go LRU race (rows in #2825).
- Participation-registry write-queue deadlock (#6827): Go thread/lock ordering;
  Rust's store is synchronous (rows in #2824).
- `verify` `groupCtx.evalParams=nil`, `detachLogicSigError`: memory retention.
- libp2p / kad-dht / pubsub / yamux / quic bumps (#6859): protocol IDs, provider
  keys and gossipsub params unchanged (wire-neutral); kad-dht receive-side
  bounds are library limits. Address filter is #2815.
- Log-level changes (`errSendQFull`, block-service Respond Warn→Debug), new
  metrics, async `P2PNetwork.Disconnect`, `requestLogger.Unwrap` plumbing.
- logfilter non-zero exit (#6855): algod-rust has no logfilter (row in #2826).
- dependabot (#6854), Windows procps-ng (#6830), AGENTS.md, version/buildnumber
  bumps, release merges.

### Release-notes completeness checklist

Every bullet of the `v5.1.2-beta` and `v5.1.2-stable` notes (identical) is
mapped: #6845→#2807, #6854/#6859/#6857→n/a (+#2815 for the DHT side),
#6837→#2808, #6828→#2805, #6843→#2814, #6855→#2826, #6840→#2810,
#6842→#2816/#2817, #6844→#2816, #6827→#2824, #6834→#2818, #6821→#2819,
#6822→#2800/#2818. Commits absent from the notes: #6847→#2817, #6848→#2819,
#6830→n/a, `bb6ad30bb`→split across the table above.

## Test parity (Pass C)

`docs/phase27/test_parity_delta.md`: 3,397 → 3,463 Go tests; **66 added, 0
removed, 14 moved, 93 body-changed**. Every added and body-changed test is owned
by exactly one sub-issue (its *Owned Go tests* section). Residual per-area
re-verification: #2820 (crypto), #2821 (txn_core), #2822 (daemon_node), #2823
(e2e), #2824 (data_misc), #2825 (ledger_core), #2826 (tools_cmd).

## Stage 6 — Sub-issues (dependency order)

- [x] #2799 — pin sweep + `repin`
- [x] #2800 — ML-DSA native accounts (consensus params first)
- [x] #2801 — state-proof required fields
- [x] #2802 — state-proof verifier order / cache
- [x] #2803 — payset inner-txn nesting cap
- [x] #2804 — deferred payload decode-once / canonical check
- [x] #2805 — agreement restart / crash-state
- [x] #2806 — crypto verifier quit
- [x] #2807 — inner-error attrs / approval-program-hash
- [x] #2808 — txpool
- [x] #2809 — txHandler / bridge limiter
- [x] #2810 — WS incoming limits / 412 / ReadTimeout
- [x] #2811 — per-origin accept limit
- [x] #2812 — rpcs deadlines / block memory
- [x] #2813 — wsPeer / Respond / netprio
- [x] #2814 — rate limiter / IsEmpty
- [x] #2815 — DHT address filter
- [x] #2816 — P2P stream setup
- [x] #2817 — P2P protection
- [x] #2818 — algokey
- [x] #2819 — kmd swagger
- [x] #2834 — effects of earlier group members when executing a group (found in #2803)
- [x] #2838 — stake-priority handshake (found in #2813)
- [x] #2839 — close tx-backlog reservations with the connection (found in #2814)
- [x] #2820–#2826 — residual test-parity re-verification

## Epic-level acceptance criteria

- [x] No `phase:27` issue open.
- [x] `python3 scripts/phase17_parity_delta.py check --tag v5.1.2-stable --go-algorand ../go-algorand` exits 0 (map pinned to v5.1.2-stable, complete, not-implemented = missing-test = unclassified = 0, partial = 0 except the 3 accepted named rows).
- [x] Live dual-node REST conformance and mixed-cluster soak green against go `v5.1.2-stable`.
- [x] `docs/PHASE27_VALIDATION.md` written; CLAUDE.md pin + Phase 17 sentence refreshed.
- [x] Close-out completeness re-check of the upstream releases page (re-derive `TAGS_IN_RANGE`).
- [x] No new `DIV-` register entries (DIV-001 Falcon evidence untouched by this range).
