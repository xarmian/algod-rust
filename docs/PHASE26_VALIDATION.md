# Phase 26 Validation — go-algorand v5.1.1-stable Parity

_Status: **complete** (2026-12-06)._

Phase 26 moves algod-rust's parity target from go-algorand `v5.0.5-stable`
to `v5.1.1-stable` (tags in range: `v5.1.0-beta`, `v5.1.1-beta`,
`v5.1.1-stable`; no protocol upgrade, every new consensus behaviour is
gated on `vFuture`). Evidence map for
[`docs/PHASE26_PROPOSAL.md`](PHASE26_PROPOSAL.md) and
[`docs/epics/Epic-34-Go-Algorand-v5.1.1-Parity.md`](epics/Epic-34-Go-Algorand-v5.1.1-Parity.md).
Tracking epic: [#2559](https://github.com/xarmian/algod-rust/issues/2559)
(closed).

## Close-out (2026-12-06)

- No `phase:26` issue is open.
  - [#2698](https://github.com/xarmian/algod-rust/issues/2698) (the live checks
    a stock go v5.1.1 + algod-rust cluster cannot show) is closed: all eight
    items are proven live (see
    [Live mixed-cluster evidence (#2698)](#live-mixed-cluster-evidence-2698)).
    The divergences those checks found are fixed (#2703, #2704, #2705, #2707,
    #2708, #2739, #2748, #2749, #2750; also #2741, #2745, #2710, #2740), and so
    are the divergences found while closing it:
    - [#2742](https://github.com/xarmian/algod-rust/issues/2742): mesh-pass
      dials, PR #2758.
    - [#2759](https://github.com/xarmian/algod-rust/issues/2759): the post-sync
      invariant check now counts pending rewards like go's `AccountTotals`,
      which removes the false online-totals warning after a catchpoint import.
      PR #2760.
    - [#2761](https://github.com/xarmian/algod-rust/issues/2761):
      DHT-discovered relays and archival nodes are now listed in the
      phonebook. PR #2763.
    - [#2762](https://github.com/xarmian/algod-rust/issues/2762): the P2P
      relay no longer drops a burst of inbound streams. The fix is a vendored
      libp2p-stream with an unbounded inbound channel. PR #2764.
  - [#2694](https://github.com/xarmian/algod-rust/issues/2694) and
    [#2602](https://github.com/xarmian/algod-rust/issues/2602) are closed, see
    [Live mixed-cluster evidence (#2694)](#live-mixed-cluster-evidence-2694) and
    [Live mixed-cluster evidence (#2602)](#live-mixed-cluster-evidence-2602).
- `python3 scripts/phase17_parity_delta.py check --tag v5.1.1-stable --go-algorand ../go-algorand`
  exits 0 on 2026-12-06. It shows the 3 accepted `partial` rows and
  `OK - parity map is pinned, complete, and gap-free`.
- Release-notes completeness re-check: `gh release view` was run for every tag
  in `TAGS_IN_RANGE` (`v5.1.0-beta`, `v5.1.1-beta`, `v5.1.1-stable`).
  - `v5.1.1-stable` lists 45 upstream PRs. `v5.1.0-beta` lists the same ones
    plus #6805 (bmath handrolled).
  - `v5.1.1-beta` lists only "Bug Fixes: update, refactor, and enhance code".
    It was analysed from its diff (see `PHASE26_PROPOSAL.md`).
  - Every listed PR maps to a sub-issue or a non-goal:
    - #6818, #6809, #6708 → #2555.
    - #6808 (json/v2) → non-goal, output proven by REST conformance.
    - #6743, #6748, #6709, #6732 → #2556.
    - #6781, #6724 → #2552.
    - #6798 (hex printing, incl. the lease error text) → #2553/#2564.
    - #6785, #6750, #6807, #6783, #6751, #6770, #6762, #6744, #6729 → #2554.
    - #6754, #6711, #6716, #6725 → #2551.
    - #6728 → #2544.
    - #6772, #6758, #6703, #6738 → #2546.
    - #6741 → #2547.
    - #6737 → #2548.
    - #6788, #6805, #6806 → #2549.
    - #6690 → #2550.
    - #6715 (a hash reader stuck on a stopped trie writer) → not applicable.
      algod-rust builds the trie on one thread
      (`catchpoint/verify.rs` `build_and_persist_trie_chunked`), with no
      reader/writer queue.
    - Non-goals: #6814, #6794, #6804, #6740, #6694, #6811, #6774, #6796,
      #6745, #6803.
  - Nothing new was found.
- [#2697](https://github.com/xarmian/algod-rust/issues/2697) (1-2 relayed
  proposal votes per mainnet soak run fail OTS verification) is not part of
  Phase 26 (no `phase:26` label). It stays open until a nightly run after its
  fix is green.

## Criteria and evidence

| Criterion | Evidence |
|---|---|
| Pin swept (#2558) | PR #2561 (workflows incl. `GO_ALGORAND_REV`, ops/mixed-cluster, compose images, `tools/cert-authenticate`, User-Agent prefixes, CLAUDE.md, README) and its `repin`; the PR for #2557/#2558 close-out moves the remaining live-pin statements in `docs/DEV_WORKFLOW.md`, the mixed-cluster/conformance/soak methodology docs and the algokey README. Remaining `v5.0.5` strings are deliberate history (Phase 22–25 validation docs, measured benchmark/soak/TEAL-corpus runs, captured conformance run directories, fixture-capture provenance). `grep -r "blob/v5.0.5-stable" docs/phase17` is empty. |
| Consensus params / fnet5 / vFuture (#2543) | PR #2630: go-generated whole-table `ConsensusParams` oracle, refreshed vFuture override fixture. |
| Grouped heartbeats, group duplicates (#2544) | PRs #2590, #2604, #2583, #2588. |
| Ledger eval changes (#2545, #2606) | PRs #2571, #2605, #2636 (generate-only cross-type lookup check, go `noteMiss`). |
| SigScheme registry, Falcon-512, `ed`, `ls` (#2546, #2547, #2585, #2633) | PRs #2583, #2586, #2588, #2598, #2631, #2632, #2634, #2635, #2654 (Rust-vs-C differential tests, DIV-001 evidence extended, no new `DIV-` entry). |
| `RequireLogicSigArgAccess` (#2548) | PR #2570. |
| AVM v14 (#2549, #2572-#2576) | PRs #2577 (`falcon_verify` immediate), #2578 (full byte math, length costs, `bmodexp`), #2579 (`mldsa_verify`), #2580 (varint branches, v14 rows). |
| TEAL corpus parity re-run (#2550) | PR #2581 (v14 carve-out dropped from the synthetic stages). |
| Agreement (#2552) | PRs #2591, #2593, #2600, #2601, #2603. Live verification #2602: PR #2692 and the runs in [Live mixed-cluster evidence (#2602)](#live-mixed-cluster-evidence-2602). |
| State-proof path lengths, hex printing (#2553, #2564) | PR #2582. |
| Network: DNSSEC, P2P, deadlines (#2554, #2612, #2618, #2651) | PRs #2613, #2614, #2615, #2616, #2617, #2649, #2650, #2652. |
| Verified-txn cache, pool, tx handler (#2551, #2621, #2624, #2626) | PRs #2619, #2620, #2622, #2623, #2625, #2627, #2628, #2629. |
| REST API / simulate decoding (#2555, #2608, #2609) | PRs #2607, #2610, #2611, #2637, #2638. |
| Tools: algokey, goal, kmd, registry, WAL, config (#2556, #2642) | PRs #2639, #2640, #2641, #2643, #2644, #2645, #2647, #2653. |
| Overspend error text (#2587) | PR #2594. |
| Proposal / epic / pin docs | PRs #2560, #2561. |
| Removed Go tests (91) | Their rows are gone (rows = inventory = 3397). `docs/phase26/test_parity_delta.md` lists them (mostly the `PQ*` tests, e.g. `cmd/algokey/pq_test.go`, replaced by the SigScheme tests). The Rust types are `SaltedKeySig` (the wire key stays `pqsig`, as in go `logicsig.go`); replacement coverage is in the PRs of #2546/#2547/#2556 above. The remaining `PQSig`-named Rust identifiers/test files were spot-checked (they sit over `SaltedKeySig`), not audited one by one. |
| Test parity gate (#2557) | `python3 scripts/phase17_parity_delta.py check --tag v5.1.1-stable --go-algorand ../go-algorand` (go checkout at `v5.1.1-stable`): pin v5.1.1-stable; rows 3397 = inventory 3397; matched-1:1 1326, matched-1:many 1003, matched-many:1 299, partial 3, out-of-scope 766; `not-implemented` = `missing-test` = `unclassified` = 0; prints the 3 accepted rows and `OK - parity map is pinned, complete, and gap-free (except the accepted partial rows above)`. |
| No new `DIV-` entries | `scripts/check_divergences.py` unchanged; DIV-001 only gained Falcon-512 evidence (#2634). |
| Live dual-node REST conformance / mixed-cluster soak vs go v5.1.1 | Mixed-cluster soak: green, see [Live mixed-cluster evidence (#2602)](#live-mixed-cluster-evidence-2602). Dual-node REST conformance (`validate-api.yml`, go `v5.1.1-stable` vs algod-rust from the same genesis): green on `main`, [run 46996507111](https://github.com/xarmian/algod-rust/actions/runs/46996507111). The #2694 items: see [Live mixed-cluster evidence (#2694)](#live-mixed-cluster-evidence-2694); the hostile-peer / special-config remainder (all eight items proven, #2698 closed): see [Live mixed-cluster evidence (#2698)](#live-mixed-cluster-evidence-2698). |

## Live mixed-cluster evidence (#2602)

Harness: PR #2692 (`ops/mixed-cluster/scripts/payload_deferral.py`, wired
into `consensus-conformance.sh`; the Rust node runs with
`algo_agreement=debug`; algod-rust now logs go's tracer lines `pipelined
block for`, `block assembled for`, `block committable for`, `rejected block
for`). The nightly `consensus-cluster.yml` had been red since 2026-11-24 on
`malformed-proposal/go-rejected-payload`: go v5.1.1 drops a corrupted
payload undecoded in `decodePayloadIfWanted` (its encoding digest matches no
proposal-value), so it can no longer log `rejected block for <digest>`; PR
#2692 accepts go's deferral texts, `not-adopted` stays the gate.

Cluster: `ops/mixed-cluster`, 3 go-algorand `v5.1.1-stable` relays (30 %
stake each, proposing) + 1 algod-rust participation node (10 %), WS gossip,
fresh genesis (netroot purged, `block_ts_catch_up.detected=false`), a forced
period change (go-node-3 paused 25 s before the soak), then restart/rejoin
and the negative-injection suite.

| Run | Build | What it proved |
|---|---|---|
| [47074138801](https://github.com/xarmian/algod-rust/actions/runs/47074138801) (branch of PR #2692) | PR #2692 head | 78 checks, 0 failed (1 `warn`: `go_no_deferral_failures`, go DEBUG off). 300 rounds (2-301), 2.62 s/round; algod-rust proposed 27 committed blocks (z = -0.58). Every Go node logged `block assembled for` all 27 Rust-proposed rounds. algod-rust assembled 347 Go payloads; 337 Go payloads pipelined by algod-rust for the **next round**, 9 by Go nodes. Rounds reached period 2 (round 1) on both sides. 0 `dropping proposal that failed to decode`, 0 Rust deferral failures among 7,977 ignored messages (1,120 `... wants a payload` honest duplicates, on average about 3.7 per round, about one per relaying peer). |
| [47080401993](https://github.com/xarmian/algod-rust/actions/runs/47080401993) (`main` 60214a0f, rich workload, seed 1674) | main | 81 checks, 0 failed (the same 1 `warn`). 300 rounds with transactions (144 non-empty blocks, 152 txns; 14 Rust-proposed non-empty blocks), byte-for-byte block comparison of all four nodes clean, fork-free, certs authenticate under both verifiers. Go nodes assembled all 29 Rust-proposed rounds; algod-rust assembled 331 Go payloads and pipelined 339 for the next round; period-1 round 2 on both sides; 0 decode drops, 0 deferral failures among 7,951 ignored messages. |
| [47074197422](https://github.com/xarmian/algod-rust/actions/runs/47074197422) (`mixed-cluster-gossip-topology.yml`, branch of PR #2692) | PR #2692 head | **algod-rust as relay**: in `rust-relay`, go-node-3 (30 %) has algod-rust as its only peer. go-node-1/2 assembled go-node-3's payloads (7 each) and go-node-3 assembled the others' payloads, all of them relayed by algod-rust after its deferred decode; go-node-3 pipelined algod-rust's own payload for the next round 9 times. 0 decode drops. |

Criteria of #2602:

1. Fresh-genesis cluster of go v5.1.1 and algod-rust proposers/relays
   committing N rounds with next-round pipelined payloads and a forced period
   change: **met** (both cluster runs, plus the relay run).
2. No `dropping proposal that failed to decode` / deferral-failure ignores on
   the algod-rust side; go peers do not drop algod-rust proposals: **met**.
   The go side is proven by go's own INFO lines: go v5.1.1 decodes a payload
   only after its encoding digest matched a waiting proposal-value, and every
   Go node logged `block assembled for` every Rust-proposed committed block.
   Go's own deferral ignore texts are DEBUG and were not enabled on the soak
   (`go_no_deferral_failures` is `warn`, no evidence either way).
3. Recorded here: **met**.

Further checks on the downloaded artifacts of both cluster runs (not gates
of the harness):

- Every `ignoring filtered message` reason of the Rust log, digits and
  addresses normalised: vote/bundle filters (`had already sent a vote`,
  `filtered vote from bad round`, `proposalSeeker.accept: credential ... is
  not less than`, premature/stale vote, a `next` bottom bundle that `failed to
  cause a significant state change`) and benign payload ignores
  (`... wants a payload`, `no accepting blockAssembler found on
  payloadVerified`, `proposal verification cancelled`, both also in go's
  logs). No codec/decode error and no deferral failure.
- Every Go-proposed committed round (273 and 271) has an algod-rust `block
  assembled for` that round with that proposer.
- algod-rust committed every Go-proposed round `with pre-validated block`
  (274 / 272 lines, rounds 1-301 incl. round 1) and its own rounds `with
  block` (27 / 29, = its committed proposals); no block-fetch fallback. The
  `WS block fetch failed ... requested block is not available` warnings
  (168 / 84) are all in the first minute, for rounds not yet produced, before
  the node's first round started.

Held payloads (a payload only a not-yet-started period wants,
`ProposalStore::resume_held`): **the logs cannot show it either way**. The
payload trace lines do not carry the `held` flag (go's do not either) and a
held payload's `period` is unset. In run 47080401993 one payload was
pipelined at player period 0 with `object_period=0` and assembled at period
1, and two period > 0 blocks were assembled with no pipelined line; both fit
the held path but are not proof. That path stays covered by
`tools/payload-store-oracle` and the real-Service multi-node tests of #2552.

## Live mixed-cluster evidence (#2694)

Harness: PR #2696. `workload.py`'s rich workload ends its first pass with a
`phase26` scenario (`ops/mixed-cluster/scripts/phase26_probes.py` builds the
groups `goal` cannot); every refusal is posted to go-node-1 and to the
algod-rust node and needs the same status and normalised message from both,
plus a go-side check that the probe reached its rule, else a
`workload_divergence` fails `rich_workload`. `negative-conformance.sh` gained
`array-form-TX/-AV/-PP/-VB` (`algo-agreement-fuzz --case array-form`): the same
bytes to go-node-1 and to the algod-rust listener, same answer required, then
liveness of both and the same block hash at a later round.
`consensus-cluster.yml` gained `consensus_override` (`vfuture` installs
`docker/config/vfuture-consensus.json`, go's `future` params with
`MaxTxnBytesPerBlock` 4096, on all four nodes).

**Harness bug found and fixed (PR #2696).** `ops/mixed-cluster/scripts/start.sh`
ran `goal network create` with `algorand/algod:5.0.1-stable`. That command
writes a `consensus.json` with every protocol into each node directory, so the
Go v5.1.1 relays ran go v5.0.1's `future` params (no `AllowGroupedHeartbeats`,
no Falcon-512 / ed25519 / ls schemes, ...) while algod-rust ran v5.1.1's. The
probes caught it on the first branch run
([47094974724](https://github.com/xarmian/algod-rust/actions/runs/47094974724):
go answered `heartbeat transaction may not be grouped ...` and `signature
scheme not enabled`, algod-rust answered as v5.1.1 `future` requires). Every
remaining `algorand/algod:5.0.1-stable` image (mixed-cluster, 3rust, docker/
compose files, stress bootstrap, the gossip-topology workflow) now is
`5.1.1-stable`. Consequence for older evidence: the WS mixed-cluster runs
before PR #2696 (including the #2602 runs above) had both node types on
`future` but with different param tables; the payload-deferral evidence is
agreement-level (no consensus parameter involved) and stands. The P2P harness
already used 5.1.1.

Runs (cluster: 3 go v5.1.1 relays 30 % each + algod-rust 10 %, WS gossip,
fresh genesis, genesis protocol `future` (block header `proto: future`),
300-round rich soak seed 1674, restart and negative stages):

| Run | Build | Result |
|---|---|---|
| [47099530398](https://github.com/xarmian/algod-rust/actions/runs/47099530398) | PR #2696 head (tree = main 2d9c6900), `consensus_override=none` | 101 checks, 0 failed (1 known `warn`, go DEBUG off). 300 rounds, algod-rust proposed 28 committed blocks (z = -0.38); 167 workload steps, 0 divergences, byte-for-byte block comparison clean. |
| [47105821795](https://github.com/xarmian/algod-rust/actions/runs/47105821795) | main 2d9c6900, `consensus_override=vfuture` (`installing consensus override ... on all 4 nodes`) | 101 checks, 0 failed (same `warn`). 300 rounds, 31 Rust-proposed committed blocks (z = 0.19), fork-free; 168 workload steps, 146 non-empty rounds compared byte for byte, 0 divergences; all 21 phase26 steps ok. |
| [47105840518](https://github.com/xarmian/algod-rust/actions/runs/47105840518) | main 2d9c6900, `mixed-cluster-gossip-topology.yml` | go-relay and rust-relay topologies, 3 runs each, `all 9 pairs ok` (TX both directions). In rust-relay (go-node-3's only peer is algod-rust) go-node-3 assembled 44 / 47 / 43 blocks and pipelined 48 / 44 / 45 payloads that algod-rust relayed; algod-rust logged 0 decode drops and 0 non-canonical TX drops. |
| mainnet-node-soak [46147618992](https://github.com/xarmian/algod-rust/actions/runs/46147618992), [46267453051](https://github.com/xarmian/algod-rust/actions/runs/46267453051), [46451245840](https://github.com/xarmian/algod-rust/actions/runs/46451245840), [46762338055](https://github.com/xarmian/algod-rust/actions/runs/46762338055), [47030904557](https://github.com/xarmian/algod-rust/actions/runs/47030904557) | nightly `main` after PR #2622 (merged 2026-11-28 05:11 UTC) | WS follow on mainnet, about 2.3 h each: 0 `TX message did not re-encode to its own canonical form`, 0 `handler requested disconnect`; the 36-43 peer drops per run are the performance monitor (33-39), clique resolution during catchup (4) and one relay dropped after a vote that failed OTS verification (#2697). 46267453051 failed on a catchpoint REST 404 before follow, not on gossip. Lag p99 1 round. |

Per item (numbering of #2694):

| # | Item | Verdict |
|---|---|---|
| 1 | #2544 / PR #2604 grouped heartbeats, `CheckTxnGroup` | **Proven** (both runs): `[appl, hb]` gets past CheckTxnGroup on both node types and is refused only by the batch verifier (`At least one signature didn't pass verification`, the fake proof), i.e. both apply `AllowGroupedHeartbeats`; `[appl, hb without seed]` gets the same `... tx.HbSeed is empty` from both; a duplicate transaction in a group gets `transactionGroup: duplicate transaction: [1] repeats [0]` from both. A *valid* grouped heartbeat committed needs an OTS heartbeat signer: #2698. |
| 2 | #2545 / PR #2605 generate-only cross-type lookup, pool retry undo | **Proven** for the guard: an app call looking up the app id its sender holds as local state as an asset is refused at admission by both with the same `TransactionPool.Remember: transaction <id>: cannot look up <addr>'s app <id> as an asset`; the same call from an account holding nothing there is admitted and committed (control). "Never affects validation" needs a proposer that includes such a transaction (not possible with honest nodes; covered by the PR's tests). Pool failed-retry undo needs a full pool: #2698. |
| 3 | #2554 / #2616 / #2617 network | **Partly proven**: algod-rust as relay forwards PPs and TX that go accepts (rust-relay topology, 0 decode drops; `ppzstd` negotiated, so raw and zstd PPs both reach go; which one was sent and the `MsgDigestSkip` filter messages are not logged); restart scenarios (graceful, SIGKILL, restart as proposer) rejoin go peers over WS and P2P (nightly p2p-consensus-soak [47025841485](https://github.com/xarmian/algod-rust/actions/runs/47025841485)). Not shown by a stock cluster: the WS identity exchange is off in the cluster (`identity exchange skipped (no signing key configured)`), go never opens > 2 gossip / > 32 HTTP streams or stalls a handshake, every container has its own IP, and no P2P catchpoint download from a bootstrap relay runs: #2698. |
| 4 | #2551 / PR #2622 WS non-canonical TX disconnect | **Proven**: five mainnet follow soaks since the merge (table above), stable WS peer set, no canonical-form disconnect. Optional go v5.0.x relay check: not run. |
| 5 | #2551 / PR #2623 pool skips `generate_block` without a key | **Proven** for the steady state: in run 47099530398 algod-rust assembled a proposal in 262 of the 300 soak rounds; the 38 rounds without one match sortition at 10 % stake (expected e^-2 x 300 = 40.6); go assembled every committed Rust proposal (#2602 evidence) and blocks compare byte for byte. Own absent/expired entries: no account is `IncentiveEligible` and no key expires in the cluster, so go and algod-rust list nobody (vacuous). Key installed mid-run: #2698. |
| 6 | #2543 future cluster with `vfuture-consensus.json` | **Proven**: run 47105821795 (override on all four nodes) and run 47099530398 (go's built-in v5.1.1 `future`, now that the network is created with 5.1.1) agree on every block, rich workload included. |
| 7 | #2546 SigScheme registry | **Proven** (both runs): falcon-512 and ed25519 salted accounts, LogicSigs delegated by falcon-1024 / falcon-512 / ed25519 accounts (`algokey salted sign-program`) and an ls-scheme account (`goal clerk send --from-program --salted`) each paid once through go-node-1 and once through algod-rust, all 12 committed and compared byte for byte (falcon-1024 direct payments are the existing `pq` scenario). Rejections identical on both: an unpaid falcon-512 surcharge (`TransactionPool.Remember: txgroup with 1mA fees is less than 2mA (usage=2.000000 * base=1mA)`) and a rejecting ls program (`... rejected by logic`). |
| 8 | #2609 / #2426 array form of a struct | **Proven on the gossip entry points** (both runs): TX, AV and VB array forms make go-node-1 and algod-rust both disconnect the injector; the PP array form is dropped by both without a disconnect (both defer payload decoding); both keep committing the same blocks. Block-service / catchup and tx-sync *responses* need a server-side injector: #2698. |

## Live mixed-cluster evidence (#2698)

The #2694 remainder: checks a stock go v5.1.1 + algod-rust cluster cannot show
without a hostile peer, a server-side injector or a special configuration. Every
harness piece has unit tests (no cluster); every live check compares algod-rust
with a go v5.1.1 node of the same cluster. Six of the checks found algod-rust
diverging from go; each was fixed before its evidence was recorded.

| # | Item | Harness | Run | Verdict |
|---|---|---|---|---|
| 8 | #2545 / PR #2605 pool failed-retry undo | PR #2703: `phase26` `p26_pool_retry` (`consensus_override=vfuture`, 4096-byte blocks) | main [47325904895](https://github.com/xarmian/algod-rust/actions/runs/47325904895), [47395539223](https://github.com/xarmian/algod-rust/actions/runs/47395539223) | **Proven**. A 4-member group of 1000-byte-note payments posted 3 times to each node: both answer `TransactionPool.Remember: block does not have space for transaction`; fee-per-byte 0 on both after a measuring payment and again after the next block (a pool that kept the refused group's pending-block count would report 4, then 1). **Divergence found and fixed** (#2703): algod-rust answered `TransactionPool.Remember: TransactionPool.ingest: ledger error: block does not have space for transaction` (branch run [47311595938](https://github.com/xarmian/algod-rust/actions/runs/47311595938)); go's `addToPendingBlockEvaluator` returns `ErrNoSpace` unwrapped. A `TxPoolSize` flood cannot drive the retry: go's `checkPendingQueueSize` refuses a full pool before the evaluator. |
| 6 | #2544 / PR #2604 valid grouped heartbeat | PR #2706: `algo-hb-proof`, `phase26` `p26_valid_heartbeat` | main [47325904895](https://github.com/xarmian/algod-rust/actions/runs/47325904895), [47395539223](https://github.com/xarmian/algod-rust/actions/runs/47395539223) | **Proven**. `[app create, heartbeat]` with a proof signed by go-node-1's participation key (first-valid block seed, last-valid one-time identifier, go's accepting LogicSig sender) committed through go-node-1 (round 180) and through algod-rust (round 182); both report last-heartbeat 182; blocks compared byte for byte (300 rounds, 0 divergences). |
| 7 | #2551 / PR #2623 key registered mid-run | PR #2708 (+ #2709): `midrun_partkey.py`, input `midrun_partkey` | main [47395539223](https://github.com/xarmian/algod-rust/actions/runs/47395539223) (branch [47349942388](https://github.com/xarmian/algod-rust/actions/runs/47349942388)) | **Proven**. Main run: a new account (10 % of the supply) online and IncentiveEligible at round 279 with a key installed on the running algod-rust node only; activation 599; 18 committed blocks proposed by it at or after activation, no absent/expired entry, go-node-1 and algod-rust the same account state at round 752 (last-proposed 746, last-heartbeat 599) and the same final hash. Branch run: online at round 178 with a key installed on the running algod-rust node only (go-node-1 does not list it); activation 498; 13 committed blocks proposed by it at or after activation (540, 542, 547, ...), no `partupdabs`/`partupdrmv` entry for it or the node's boot account, go-node-1 and algod-rust report the same account state at round 651 (Online, IncentiveEligible, last-proposed 651, last-heartbeat 498, same keys) and the same final block hash. **Divergence found and fixed** (#2708): `participate` answered `POST /v2/participation` with `install_participation_key not implemented` (branch run [47317613385](https://github.com/xarmian/algod-rust/actions/runs/47317613385)); go's algod serves `/v2/participation*` on a participation node. |
| 5 | #2609 / #2426 array form on the response side | PR #2709: `array_form_proxy.py`, `array_form_server.py`, input `array_form_server` | main [47395539223](https://github.com/xarmian/algod-rust/actions/runs/47395539223) (branch [47360239650](https://github.com/xarmian/algod-rust/actions/runs/47360239650)) | **Proven** (main: go 25 HTTP + 10 websocket array fetches, algod-rust 15092, both at round 0; both past the switch tip 889; array tx-sync txn in neither pool, map one in both). Branch run: fresh go v5.1.1 and algod-rust clients whose only peer is the proxy: with array-form catchup blocks (HTTP `{block, cert}` and websocket `TS` `blockData`) both stay at round 0 (go fetched 30 HTTP + 27 websocket, algod-rust 42960 websocket); in pass mode both pass the switch-time tip 258 (296, 297); a valid payment sent to each in array form by tx sync reaches neither pool, another in map form reaches both. **Divergence filed**: #2710, algod-rust re-requests an undecodable block about 170 times a second where go backs off. |
| 3 | #2554 WS identity exchange, drop and redial | PR #2711 (+ #2704 fix): `PHASE6_PUBLIC_ADDRESS`, `identity_rejoin.py`, input `public_address` | main [47384244178](https://github.com/xarmian/algod-rust/actions/runs/47384244178) `identity_rejoin` pass (that run's other failures were the funder bug fixed in #2714), branch [47378033539](https://github.com/xarmian/algod-rust/actions/runs/47378033539) | **Proven**. With PublicAddress on the three Go relays and algod-rust, algod-rust completed the exchange with go-node-1, -2 and -3 on its first dials; after go-node-1 was restarted it redialed and completed it again; after its own restart again with all three; lockstep after each step; no duplicate-identity refusal on any node (go relays deduplicating each other, which both dial, are not counted); the graceful / SIGKILL / proposer restart scenarios that followed passed with identity on. The first run ([47369967308](https://github.com/xarmian/algod-rust/actions/runs/47369967308)) also found the identity set only after the network had started (redials only), fixed in #2711. **Divergence found and fixed** (#2704): a WS-only algod-rust node with `PublicAddress` never ran go's netidentity exchange. |
| 2 | #2554 proposal queue keyed by IP | PR #2711 (+ #2705 fix): `shared-ip` topology, `shared_ip_check.py`, input `topology` | main [47384779894](https://github.com/xarmian/algod-rust/actions/runs/47384779894) (branch [47369967308](https://github.com/xarmian/algod-rust/actions/runs/47369967308)) | **Proven** (main: go-node-2:4161 and :4162 under one source `ac120003`, go-node-1 `ac120002`). Branch run: go-node-3 in go-node-2's network namespace (one IP, 172.18.0.2): algod-rust queued the proposal payloads it received from go-node-2:4161 and go-node-2:4162 under one source, `ac120002`, and go-node-1's under `ac120003`, as go keys `proposalSource` by the connection IP (go-node-1 receives the same two relays and keys them alike by construction; go logs no source). **Divergence found and fixed** (#2705): algod-rust keyed a WS peer by the dialed `host:port`, so two peers behind one IP were two sources. |
| 1 | #2554 P2P hostile client | PR #2744: `algo-p2p-hostile`, `ops/mixed-cluster-p2p/scripts/hostile-p2p.sh` / `hostile_p2p.py`, input `hostile` of `p2p-consensus-soak.yml` | branch [47496213139](https://github.com/xarmian/algod-rust/actions/runs/47496213139) (with the #2739 fix: [47491273249](https://github.com/xarmian/algod-rust/actions/runs/47491273249)) | **Proven**. A go v5.1.1 and an algod-rust P2P node, both listening on the cluster network, give the same answers. 3 gossip streams at once: 1 refused (cap 2), 2 ended at the 10 s handshake deadline. 33 HTTP streams: 1 refused (cap 32), 32 ended at the 10 s request read timeout, none left open. A bootstrap peer that never opens the gossip stream (lower peer ID, so the node waits) is closed after the 30 s setup timeout with the `no gossip stream ... closing the connection` line (go at a mesh pass, 60-65 s after connecting; algod-rust after 35-40 s). One whose stream the node opens itself and fails (higher peer ID) is kept for the whole 200 s window by both. **Divergence found and fixed** (#2739, PR #2743): algod-rust kept every bootstrap peer protected, so it closed the second connection every ~35 s (run [47491250146](https://github.com/xarmian/algod-rust/actions/runs/47491250146)); go's `endPeerAttempt` unprotects it. **Divergences fixed later**: #2742 (PR #2758), algod-rust redialed a closed bootstrap peer at once and swept every 5 s, where go acts only in mesh passes. With the fix (run [47685732856](https://github.com/xarmian/algod-rust/actions/runs/47685732856), which also checks the redial) the low-ID peer is closed at 65.6 s by go and 65.7 s by algod-rust, and redialed at the next pass, 73.6 s and 73.7 s. When go redials a closed peer is not deterministic: it redialed after 43 ms in run 47701358205 and not within 136 s in run 47699176767, because a pass dials a random `GossipFanout` subset of the relays. Since PR #2764 the verdict therefore no longer checks the redial time; #2740, the P2P key file format (go PEM PKCS#8, algod-rust libp2p protobuf), since fixed in PR #2757. |
| 4 | #2554 P2P catchpoint catchup without gossip | PR #2751 (+ #2746, #2747): `ops/mixed-cluster-p2p/scripts/catchpoint-p2p.sh` / `catchpoint_p2p.py`, `algo-p2p-hostile peer-id --pem`, input `catchpoint` of `p2p-consensus-soak.yml` | main [47680204585](https://github.com/xarmian/algod-rust/actions/runs/47680204585) (c36faa5b), branch [47677195270](https://github.com/xarmian/algod-rust/actions/runs/47677195270) (earlier, failing: [47509418439](https://github.com/xarmian/algod-rust/actions/runs/47509418439), [47664661225](https://github.com/xarmian/algod-rust/actions/runs/47664661225), [47669319958](https://github.com/xarmian/algod-rust/actions/runs/47669319958), [47674099958](https://github.com/xarmian/algod-rust/actions/runs/47674099958)) | **Proven**. A go v5.1.1 relay and an algod-rust relay (P2P, `EnableGossipService` false, catchpoints every 16 rounds) sit below four fresh clients in peer-ID order. Each client catches up from one relay's round-336 catchpoint over `/http/1.1` and then follows the tip from its phonebook relay. Main run: every client verified the same label `336#6KQPZ2PRHEEX7RRJX46GDUSRGPNGWQSIQNJWKOQNQOSV2ZLILOCQ` and followed the tip: go-from-go reached round 432 (catchup 0.2 s), rust-from-go 433 (1.4 s), go-from-rust 432 (1.2 s), rust-from-rust 426 (1.9 s). No close fell inside a download. In that run (before the #2742 fix) algod-rust clients logged `closeWithoutStream` for their relay 5 times and go clients once. **Divergences found and fixed**: #2741 (PR #2746), catchpoint catchup of a P2P-only node; #2748 (PR #2752), the algod-rust relay's catchpoint label differed from go's (UpdateRound on every account in the delta, the rewards pool written every block); #2749 (PR #2754), the algod-rust relay failed `/http/1.1` requests from go-libp2p (which half-closes after writing the request) and served round 0 without go's empty cert; #2750 (PR #2756), algod-rust's catchup did not fetch from its phonebook relays over `/http/1.1` without a gossip stream, so rust-from-go stayed at round 336. Also fixed later: #2759 (PR #2760), the false online-totals invariant warning an algod-rust client logged after the catchpoint import (stored 10000080000000000, computed 10000000000000000). algod-rust's check summed raw balances, but go's totals include pending rewards. #2762 (PR #2764): the algod-rust relay dropped a burst of inbound `/http/1.1` streams from a go-libp2p client (libp2p-stream's `channel(0)`; run 47693765624 logged 587 drops), so block requests were reset. #2761 (PR #2763): DHT-discovered relays and archival nodes are now listed in the phonebook. Since then the verdict also fails on a lost relay request or an invariant warning: branch run [47703823680](https://github.com/xarmian/algod-rust/actions/runs/47703823680), main run [47707677108](https://github.com/xarmian/algod-rust/actions/runs/47707677108) (catchpoint and hostile stages green). |

## Test parity delta

`docs/phase26/test_parity_delta.md`: 3,194 → 3,397 Go tests; 294 added,
91 removed, 0 moved, 234 body-changed. Every added row is classified and
every body-changed row re-verified (the map has zero `unclassified` rows).

## Known limitations / sign-offs

- **3 accepted `partial` rows** (user decision, issue #2557,
  2026-11-29), named in `ACCEPTED_PARTIAL_ROWS` of
  `scripts/phase17_parity_delta.py` and printed by `check`:
  `TestUnstakedNetworkLinearGrowth`, `TestStakedNetworkQuadricGrowth`,
  `TestAgreementSynchronousFuture5_DynamicFilterRounds`
  (`docs/phase17/parity_agreement.md`). Closing them needs a real-`Service`
  Fuzzer+TopologyFilter harness and a deterministic single-threaded agreement
  driver, a multi-day investment (row notes; #2557 comment 7253283827). They
  are not reclassified `out-of-scope`. Any other or a fourth `partial` row
  fails the gate.
