# Phase 26 Validation — go-algorand v5.1.1-stable Parity

_Status: **in progress, NOT complete** (2026-11-29)._

Phase 26 moves algod-rust's parity target from go-algorand `v5.0.5-stable`
to `v5.1.1-stable` (tags in range: `v5.1.0-beta`, `v5.1.1-beta`,
`v5.1.1-stable`; no protocol upgrade, every new consensus behaviour is
gated on `vFuture`). Evidence map for
[`docs/PHASE26_PROPOSAL.md`](PHASE26_PROPOSAL.md) and
[`docs/epics/Epic-34-Go-Algorand-v5.1.1-Parity.md`](epics/Epic-34-Go-Algorand-v5.1.1-Parity.md).
Tracking epic: [#2559](https://github.com/xarmian/algod-rust/issues/2559)
(open).

## Why this phase is not declared complete

- Issue [#2602](https://github.com/xarmian/algod-rust/issues/2602) (live
  mixed-cluster verification of go v5.1.1 payload deferral and held payloads,
  split from #2552) is `phase:26` and **open**: it needs Docker, which was not
  available in the session that wrote this document. The epic's criteria
  "No `phase:26` issue is open" and "Live mixed-cluster soak and dual-node REST
  conformance green against go `v5.1.1-stable`" are therefore **not met** and
  no live evidence is claimed here. The mixed-cluster and dual-node rows in the
  table below are pending #2602 and the nightly workflows, not verified.
- The final `check` run and the epic close-out completeness re-check
  (releases page, `TAGS_IN_RANGE`) must be repeated when #2602 closes.
- #2557 and #2558 (this document's PR) close the test-parity residual and the
  pin sweep; #2559 and #2602 stay open.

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
| Agreement (#2552) | PRs #2591, #2593, #2600, #2601, #2603. Live verification is split to **#2602 (open)**. |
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
| Live dual-node REST conformance / mixed-cluster soak vs go v5.1.1 | **Pending (#2602, nightly workflows).** Not verified by this document. |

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
