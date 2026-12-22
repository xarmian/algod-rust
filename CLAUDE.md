# algod-rust

Full Rust reimplementation of go-algorand — a production-grade Algorand node. Phases 0–6 are complete (conformance harness, block sync, AVM execution, ledger apply, validation, REST API, consensus participation). Phases 9–14 (go-algorand version-upgrade parity sweeps — `v4.6.0-stable` → `v4.7.0-stable` plus a new libp2p P2P transport, then `v4.7.0-stable` → `v4.7.2-stable`, then `v4.7.2-stable` → `v4.7.3-stable`, then `v4.7.3-stable` → `v4.7.4-stable`, then `v4.7.4-stable` → `v5.0.0-stable`, then `v5.0.0-stable` → `v5.0.1-stable`), Phase 18 (`v5.0.0-stable` → `v5.0.1-stable`), Phase 19 (`v5.0.1-stable` → `v5.0.2-stable`), Phase 20 (`v5.0.2-stable` → `v5.0.3-stable`) are also complete — see epics #650, #678, #1537, #1547, and #1864 (closed) and `docs/PHASE19_VALIDATION.md` / `docs/PHASE20_VALIDATION.md`; Phase 22 (`v5.0.3-stable` → `v5.0.5-stable` — consensus v43 `CloseRequiresBaseMinBalance`, the generate-only close-out guard, zstd crash-snapshot decode) is also complete — see epic #2025 (closed) and `docs/PHASE22_VALIDATION.md`; Phase 24 (`v5.0.4-stable` → `v5.0.5-stable` — the generate-only decode-after-encode check for assembled transactions, no protocol upgrade) is also complete — see epic #2308 (closed) and `docs/PHASE24_VALIDATION.md`. Phase 25 (TEAL corpus parity — algod-rust's TEAL disassembler and assembler against go-algorand's on every program of the public ARC56Registry: offline Go/Rust drivers, the `disassemble`/`reassemble`/`source` stages, a live REST sample, `stats.json`/history/benchmark, and the nightly `teal-corpus-parity` workflow that is green only on exact parity; no new divergence) has met its calendar-bound exit criterion too, three consecutive green nightly runs (2026-11-18/19/20, #2416); epic #2364 is closed (2026-12-07, every sub-issue closed) — see epic #2364 and `docs/PHASE25_VALIDATION.md`. Phase 15 (licensing and legal-framework compliance — AGPL-3.0-or-later as a whole with MIT-eligible files, `Algod DAO` as the legal entity) is also complete — see epic #732 and `docs/PHASE15_VALIDATION.md`. Phase 16 (node configuration and consensus-parameter parity audit — a from-scratch field-by-field audit of `config.json`/`ConsensusParams` against go-algorand, independent of any version-delta sweep) is also complete — see epic #745 and `docs/PHASE16_VALIDATION.md`. Phase 17 (go-algorand ↔ algod-rust **test parity** audit — every go-algorand test mapped to its algod-rust equivalent or explained as a gap, independent of any version-delta sweep) is also complete — see epic #830 (closed) and `docs/PHASE17_TEST_PARITY.md`. Final state: `missing-test` and `not-implemented` are both zero; exactly 3 rows (0.1% of the 3,194-test map) remain `partial`, each individually investigated multiple times with precise, evidence-backed notes explaining why further closure needs a disproportionate new live multi-node `Fuzzer`+`Service`+`TopologyFilter` test-infrastructure investment (see the `partial` rows in `docs/phase17/parity_agreement.md`). The reference pin is `v5.1.2-stable` (Phase 27 sweep `v5.1.1-stable` → `v5.1.2-stable`, epic #2798, **complete** — no protocol upgrade: ML-DSA native accounts on `vFuture`, hostile-peer limits on the websocket network, rpcs and libp2p, agreement restart fixes, pool recompute deferral — see `docs/PHASE27_PROPOSAL.md` and the evidence map `docs/PHASE27_VALIDATION.md`; the previous pin was `v5.1.1-stable`, Phase 26 sweep `v5.0.5-stable` → `v5.1.1-stable`, epic #2559, **complete** (closed 2026-12-06): every `phase:26` issue is closed, including #2602 / #2694 (live checks; runs 47074138801/47080401993 and 47099530398/47105821795/47105840518) and #2698 (hostile-peer / special-config live checks, with the divergences they found fixed, the last being #2742/#2759/#2761/#2762). The Phase 17 map at the pin (3,463 Go tests) passes `check` with the 3 accepted `partial` rows, and the release-notes completeness re-check found nothing new. See `docs/PHASE26_PROPOSAL.md` and the evidence map `docs/PHASE26_VALIDATION.md`. #2697 (mainnet OTS, not `phase:26`) stays open until a green nightly. go-algorand now builds with Go 1.27.4). See `docs/PROJECT_SCOPE.md` for full scope, `docs/PHASE6_VALIDATION.md` for the Layer-9 consensus evidence map, `docs/PHASE10_VALIDATION.md` for the v4.7.0-stable version-upgrade/P2P-transport evidence map, `docs/PHASE11_VALIDATION.md` for the v4.7.2-stable sweep evidence map, `docs/PHASE12_VALIDATION.md` for the v4.7.3-stable sweep evidence map, `docs/PHASE13_VALIDATION.md` for the v4.7.4-stable sweep evidence map, `docs/PHASE14_VALIDATION.md` for the v5.0.0-stable sweep evidence map, `docs/PHASE15_VALIDATION.md` for the licensing-compliance evidence map, `docs/PHASE16_VALIDATION.md` for the configuration/consensus-parameter parity evidence map (which test/tool proves which criterion), `docs/PHASE17_TEST_PARITY.md` for the full go-algorand↔algod-rust test-parity map, `docs/PHASE18_VALIDATION.md` for the v5.0.1-stable sweep evidence map, `docs/PHASE19_VALIDATION.md` for the v5.0.2-stable sweep evidence map, and `docs/PHASE20_VALIDATION.md` for the v5.0.3-stable sweep evidence map, and `docs/PHASE22_VALIDATION.md` for the v5.0.5-stable sweep evidence map. Phase 23 (a reproducible go-algorand vs algod-rust benchmark — `make bench-compare` with micro, replay, rest, localnet and catchup tiers, each gated on Go/Rust equality, and a published baseline — then a measurement-driven, parity-gated optimization pass) is also complete — see epic #2101 (closed), `docs/PHASE23_PROPOSAL.md`, `docs/BENCHMARK_RESULTS.md`, `docs/PERF_PHASE23.md` (ranked hotspots, each with its measurement and parity guard) and `docs/PHASE23_VALIDATION.md` (evidence map). Stated plainly: the full post-optimization `make bench-compare` re-run was done on 2026-11-15 (go `v5.0.5-stable` vs algod-rust `d263d969`, micro/replay/rest/localnet plus `testnet-prefix50`, `RUNS=10`, all equality gates green, one WSL2 desktop, indicative) and `BENCHMARK_RESULTS.md` carries it; algod-rust is ahead on 49 of 117 paired rows and Go on 15, each Go-faster row with an owner (#2316 replay write volume, #2320 `app-state-box`, #2321 `txid`/`select_f128`, #2339 `testnet-prefix50` wall clock, #2340 `account_hot`/`simulate_app`) or a measured reason, see issue #2322 and epic #2101.

## Shell Environment

- `cargo` and `go` are both in PATH.

## Reference Implementation

- **go-algorand source** is at `../go-algorand`, pinned to `v5.1.2-stable` (detached HEAD)
- Use this as the authoritative reference for AVM opcodes, consensus params, field indices, and protocol semantics
- Key reference files:
  - `data/transactions/logic/opcodes.go` — opcode table, version gating
  - `data/transactions/logic/eval.go` — opcode implementations (opTxn, opGlobal, opAppLocalGet, etc.)
  - `data/transactions/logic/resources.go` — reference resolution, resource tracking
  - `config/consensus.go` — consensus params per version (LogicSigVersion, MinTxnFee, etc.)
  - `protocol/consensus.go` — consensus version constants (ConsensusCurrentVersion = V41)
  - `ledger/simulation/simulator.go` — simulation engine (Simulator, check, evaluate)
  - `daemon/algod/api/server/v2/handlers.go` — REST API handlers

## CI Workflows (.github/workflows)

- **Building go-algorand binaries in CI requires the vendored libsodium fork.**
  go-algorand's `crypto` package links `crypto/libs/<os>/<arch>/lib/libsodium.a`
  via cgo. A plain `go build ./cmd/<tool>` fails with
  `sodium.h: No such file or directory`. Always run `make libsodium` in the
  go-algorand checkout first (needs `autoconf automake libtool build-essential`
  on the runner) before building any go-algorand command.
- **Path-filtered workflows fire on any commit touching their paths**, including
  unrelated lint/fmt sweeps. A red check on a PR may come from a workflow the
  feature never touched — read the failing job's logs before assuming the
  feature implementation is at fault, and fix the workflow itself if that is
  the actual failure.
- When adding a CI step, prefer the reference repo's own build entry points
  (Makefile targets, scripts/) over ad-hoc `go build`/`go test` invocations —
  they encode required native-dependency setup.

## Two-team parallel development (team:a / team:b)

- Two computers work the backlog in parallel. Every open issue carries
  exactly one ownership label: `team:a` (consensus / ledger / sync core —
  `apply.rs`, agreement, perf) or `team:b` (tests, CI, infrastructure,
  mixed-cluster tooling, docs). A session works **only its own team's
  issues**, in this order: `in-progress` first (resume), then lowest
  effort/oldest.
- **One open PR per team** (this supersedes "one open PR in total" below,
  which still applies within a team). Check `gh pr list --state open` for
  your team's PRs only.
- **Claim before starting**: add `in-progress` to the issue; remove it when
  the PR merges or you abandon the work. Never touch an `in-progress` issue
  owned by the other team.
- **Team B's machine is offline at night.** When team A has no work left (or
  a team B issue has no `in-progress` label and team B is idle/offline),
  team A may take it: swap its `team:b` label to `team:a` first (comment
  "rebalanced from team B"), then claim it. Never take an `in-progress`
  issue; if a stale `in-progress` has no recent branch/PR activity for 12 h,
  comment on it, then reclaim.
- **Every PR carries its team label** (`team:a` / `team:b`, the team that
  owns the issue it fixes) in addition to the usual domain/kind labels —
  pass `--label team:x` to `gh pr create`.
- New issues filed by a team get that team's label (or the label of the
  area they belong to) at creation.
- **Conflict hygiene**: keep PRs small; rebase on `origin/main` right before
  merging; do not hand-edit the aggregate table in
  `docs/PHASE17_TEST_PARITY.md` in feature PRs when the other team has an
  open PR — update the per-area `docs/phase17/parity_*.md` rows in the PR and
  regenerate the aggregate with `scripts/update_phase17_summary.py` in a
  follow-up docs commit on `main`.
- Per-issue loop for both teams: file/refine issue with acceptance criteria →
  TDD failing test → fix with go-algorand parity → PR → code review → fix
  all findings → re-review until clean → CI green → merge to `main`.

## Issue-fix dispatch: one at a time, one open PR at a time

- When working through the open-issue backlog (Phase 17 or otherwise),
  fix and land issues **sequentially, not in parallel batches**. Dispatch
  a single agent/effort for one issue, get its PR merged (or its branch
  closed as a duplicate/abandoned), and sync `main` — only then start the
  next issue.
- **Do not open a new pull request while a previous one from this backlog
  work is still open.** Every issue-fix PR in this repo touches the same
  shared tracking files (`docs/PHASE17_TEST_PARITY.md`,
  `docs/epics/Epic-27-Test-Parity-Audit.md`, and the relevant
  `docs/phase17/parity_*.md`), so parallel PRs against them reliably
  produce merge conflicts on every single one — conflicts that are pure
  overhead, not a signal of any real problem with the work. Running
  agents in parallel has also produced duplicate PRs for the same issue
  (two agents independently dispatched after one's worktree was silently
  garbage-collected mid-task).
- Before opening a new PR, check `gh pr list --state open` — if anything
  is open, finish/merge/close it first rather than adding to the pile.

## Waiting on CI or a dispatched agent: never narrate every notification

- A dispatched agent's own background wait (CI polling, a long build, a
  multi-node test run) produces a stream of near-identical
  `task-notification`s like "still waiting on task X" as it re-polls. Do
  **not** reply to each one with a fresh coordinator-side message like
  "Continuing to wait." — that reproduces, one level up, the exact
  polling-noise problem this file's CI-wait guidance exists to eliminate.
  Silently let a routine "still in progress, no new artifact" notification
  pass without emitting a text turn, unless you are taking a concrete
  action in response (nudging a falsely-paused agent, checking its
  worktree directly because progress looks stalled, merging a PR it just
  produced). A text reply should mean something happened, not "the last
  known state is unchanged."
- If a run seems to be taking unusually long, check the worktree directly
  (`git status`/`git log` in `.claude/worktrees/agent-<id>`, or `df -h`)
  rather than repeating the notification back with a one-line
  acknowledgement — a real check either surfaces something actionable or
  confirms genuine progress, whereas a bare acknowledgement does neither.
- **Use `scripts/wait_for_issue_pr.sh` / `scripts/wait_for_pr_checks.sh`
  (see the `algod-agent-wait` skill) for every coordinator-side CI wait —
  and once one is launched with `run_in_background: true`, that single
  launch is the ENTIRE waiting action for that turn and every turn after
  it until its own notification arrives.** This has been violated
  repeatedly in past sessions in a specific, tempting way: launch the
  script correctly, then — while genuinely waiting for its notification —
  start manually re-checking anyway (`gh pr checks`, `gh pr view`, `git
  log` in the worktree, or any other "just a quick peek" / "something
  productive to do while waiting" call), sometimes dozens of times in a
  row, each wrapped in a one-line "waiting..." text turn. This is not
  meaningfully different from not having launched the script at all — it
  is the exact polling-noise anti-pattern the script exists to replace,
  just laundered through calling the script once first. **The concrete
  rule: after `run_in_background: true` on either wait script, make ZERO
  further tool calls — none, not `gh pr checks`, not a "let me check
  something useful while I wait" tangent, not another `echo`/`true`
  filler command — until that script's own `task-notification` arrives.**
  If you genuinely have other useful, unrelated work to do (filing a
  separate issue, reviewing a different PR, reading a doc), do it and
  stop there — do not loop back to peek at the thing you're waiting on.
  If nothing else is useful right now, end the turn on a single sentence
  and nothing else. A long-running check (the "Dual-Node REST
  Conformance"/live-parity workflows routinely take 10–15 minutes) is not
  a signal to check more often — it is exactly the case this script was
  built to sit through unattended.

## Mixed-cluster soaks must start from a fresh genesis (issue #1590)

- `goal network create` stamps the genesis with its creation time, and
  both go-algorand (`data/bookkeeping/block.go` `MakeBlock`) and
  algod-rust clamp each block's `ts` to `prev.ts + MaxTimestampIncrement`
  (25 s). A cluster resumed from an older `netroot/` (the Go nodes'
  ledgers live in the bind-mounted `netroot/NodeN`) therefore emits
  `+25 s` header timestamps from **every** proposer until it catches up,
  and any "block time" derived from header `ts` reads as 13+ s on a
  2.7 s/round cluster. That is a harness artefact, not a node finding.
- `consensus-soak.sh` / `consensus-conformance.sh` purge `netroot/`
  before `start.sh` (`REUSE_NETROOT=1` opts out), the nightly workflows'
  Tier 1 teardown passes `PURGE=1`, and `analyze.py`'s cadence gate
  judges wall-clock `commit_ts_utc` deltas, printing a
  `MaxTimestampIncrement` catch-up note when header deltas saturate.
  Keep all three when touching the harnesses; don't "fix" the
  timestamp clamp in either node.

## Golden Fixtures

- Fixture files under `crates/**/fixtures/` are compared byte-for-byte against
  go-algorand output. `.gitattributes` pins them to LF checkout; on Windows
  checkouts made before that file existed, golden tests (e.g.
  `block_json_test`) fail on CRLF only — re-checkout the fixtures rather than
  "fixing" the encoder. Never let editors or autocrlf rewrite fixture bytes.

## Simulation EvalDelta-on-Error Semantics

- go-algorand's simulate endpoint reports a **partial** EvalDelta for a
  transaction that rejects/errors only when that failure genuinely fails the
  outer transaction (approval program reject/error → `evalError != nil` at
  `AfterTxn` → the tracer's `saveEvalDelta`/`omitEvalDelta` substitutes the
  per-opcode-saved delta for the real, empty `ApplyData.EvalDelta`).
- **ClearState is the exception**: go-algorand swallows a ClearState
  program's `logic.EvalError` and never fails the outer transaction for it
  (`ledger/apply/application.go`) — clearing out is always allowed — so a
  rejected/erroring ClearState program's `ApplyData.EvalDelta` stays empty in
  the real ledger *and* in simulate, unlike approval programs. Don't
  "fix" `run_clear_state_program`'s empty-on-error result by analogy with
  `run_approval_program` — it's already correct.

## Licensing

- algod-rust as a whole is a modified work based on go-algorand, licensed
  **AGPL-3.0-or-later** (preserving go-algorand's section 7e Additional
  Terms), with individual MIT-eligible files additionally available under
  MIT. See `docs/LICENSING.md` for the rationale and `docs/LICENSING_AUDIT.md`
  for the file/directory-level classification.
- The legal entity for every copyright/attribution statement in this repo
  is **Algod DAO**.
- **Every new source file created in this repo must carry the correct
  license header at creation time.** Default to the AGPL header (mirroring
  the format already used across `crates/core/*`/`crates/node/*`/`bin/*`/
  `crates/tools/*`/`tools/*.go` — see `crates/core/algo-types/src/consensus.rs`
  for the canonical template to copy) whenever the new file ports,
  translates, or is structurally derived from go-algorand (or the AGPL
  `sortition`/`falcon` Go modules) — this is the default for essentially
  all consensus/protocol/API/wire-format work in this repo, per
  `docs/LICENSING_AUDIT.md`'s "when in doubt, AGPL" rule. Use the MIT
  header (see `docs/LICENSING_AUDIT.md`'s MIT template, e.g.
  `crates/tools/algo-bench`) only for genuinely original files with no
  AGPL derivation (repo tooling/CI/ops scripts not embedding ported
  logic). If a new file ports from a third-party source (e.g.
  gnark-crypto, go-sumhash), add the localized third-party attribution
  comment on top of the AGPL/MIT header, following the pattern in
  `crates/core/algo-avm/src/ops/crypto.rs` (poseidon2) and
  `crates/core/algo-consensus-crypto/src/sumhash.rs` (go-sumhash).
- Prose Markdown docs (README, `CLAUDE.md` itself, `docs/*.md`) are
  deliberately exempt from per-file headers — see `docs/LICENSING_AUDIT.md`'s
  explicit note on this.

## Commit and PR issue references

- **Every git commit message must reference the GitHub issue it is bound
  to** (e.g. `(#1796)` in the subject line, or `Refs #1796` / `Closes #1796`
  in the body). If the work is bound to several issues, list all of them.
- **Every pull request title must include the issue number(s) it addresses**
  as `#N` hash ids (e.g. `consensus: fix X (#1796)` or `(#1796, #1801)`).
- Work with no bound issue is the only exception — file one first via the
  `algod-issue-create` skill when the change is non-trivial.
- Mind the auto-close caveat: only use the literal `fixes`/`closes` keywords
  for issues the change fully resolves; use `Refs #N` otherwise.

## Bash Tool Constraints

- Do NOT chain test runs hoping for different results. If a test fails, diagnose the issue first.

## Intended divergences from go-algorand (docs/DIVERGENCES.md)

- `docs/DIVERGENCES.md` is the **single register of places where
  algod-rust deliberately differs from go-algorand** (a different
  implementation of the same algorithm, an algod-rust-only config field, a
  different build/dependency choice) while staying wire- and
  consensus-compatible. Each entry has a stable id (`DIV-001`, `DIV-002`,
  ...), a summary-table row and a `### DIV-NNN` section written so that a
  go-algorand maintainer can see exactly what changed and port it.
- **Consult it in every parity sweep, `algod-version-upgrade` pass, Phase 17
  test-parity audit, conformance investigation and code review.** A
  registered divergence is intended: never file it as a bug, never "fix"
  it back to the go-algorand shape, never classify its tests as parity
  gaps. If an upstream change touches a registered area, re-verify that
  entry's "How parity is proven" evidence instead.
- Every code site that embodies a divergence carries a marker comment
  `DIVERGENCE DIV-NNN: <one line>` (any comment style), so
  `grep -rn "DIVERGENCE DIV-"` finds the code from the doc and the doc from
  the code. `python3 scripts/check_divergences.py` (CI job
  `divergence-register` in `license-compliance.yml`, and `make lint`)
  asserts markers and register rows/sections match, ids are sequential, and
  every non-`reserved` entry has at least one marker.
- **Introducing a new deliberate difference** requires, in the same PR: a
  register row + section, the markers, and a green checker. Wire/consensus
  impact must be `none` and the section must say how that is proven.
  The first entry is `DIV-001`, the pure-Rust Falcon-1024 `det1024` port
  (Phase 21, epic #1926, `docs/PHASE21_PROPOSAL.md`,
  `docs/falcon/FALCON_RUST_PORT.md`): `crates/core/algo-falcon/src/rs/` is
  the default backend, the vendored C stays behind the default-on
  `c-backend` feature and `config.json` `FalconBackend: "c"`, and
  `cargo test -p algo-falcon --features c-internals-test` runs the
  per-module differential tests against the C. Any change to Falcon
  behaviour must keep `tests/fixtures/falcon/vectors.jsonl` (go-algorand
  generated, CI-diffed) passing on every backend.

## Phase 17 test-parity tracking (docs/PHASE17_TEST_PARITY.md)

- `docs/PHASE17_TEST_PARITY.md` (index/aggregate table) and the 15 per-area
  files under `docs/phase17/parity_*.md` (one row per go-algorand test,
  classified `matched-1:1` / `matched-1:many` / `matched-many:1` / `partial`
  / `missing-test` / `not-implemented` / `out-of-scope`) are the live,
  authoritative record of go-algorand↔algod-rust test parity — not a
  point-in-time snapshot. Whenever a Phase 17 issue (or any fix that adds a
  test proving parity with a go-algorand test named in these files) is
  merged, update the corresponding row(s) in the relevant
  `docs/phase17/parity_<area>.md` file to reflect the new status (typically
  `missing-test`/`not-implemented` → `matched-1:1`/`matched-1:many`/
  `partial`, with a working link to the new Rust test), then refresh
  `docs/PHASE17_TEST_PARITY.md`'s aggregate/per-area status-count table to
  match. This is part of finishing the fix, not a separate follow-up —
  include it in the same PR (or a same-day docs commit) so the tracking
  file never drifts from what main actually has test coverage for.
- `scripts/list_go_tests.sh` and `scripts/list_rust_tests.sh` regenerate the
  raw inputs (`docs/phase17/go_tests.tsv`, `docs/phase17/rust_tests.tsv`) if
  a fuller re-sweep is ever needed — re-run after a future go-algorand
  version bump, or whenever the counts look stale.
- **The map is an invariant, not a snapshot: at the current pin, every Go
  test has a row and `not-implemented` = `missing-test` = 0 and `partial` = 0
  except exactly 3 user-accepted named rows (`TestUnstakedNetworkLinearGrowth`,
  `TestStakedNetworkQuadricGrowth`,
  `TestAgreementSynchronousFuture5_DynamicFilterRounds`, in
  `docs/phase17/parity_agreement.md`; closing them needs a real-`Service`
  Fuzzer+TopologyFilter harness and a deterministic single-threaded agreement
  driver, a multi-day investment — see the row notes and issue #2557 comment
  7253283827; `ACCEPTED_PARTIAL_ROWS` in `scripts/phase17_parity_delta.py`).**
  `python3 scripts/phase17_parity_delta.py check` verifies this (pinned
  links, row↔inventory completeness, zero gap rows besides those 3 accepted `partial` rows; add
  `--go-algorand ../go-algorand` to also confirm the checkout tag and a fresh
  inventory match). Every go-algorand version upgrade must keep it true:
  the `algod-version-upgrade` skill's Pass C (`report`: tests added /
  removed / moved / body-changed between OLD and NEW), stage 5 (`repin`:
  re-links every row to NEW, regenerates the TSV/batches, inserts an
  `unclassified` placeholder row per added Go test) and stage 7 hard gate
  (`check` must exit 0 before the epic closes) are how. `unclassified` is a
  transient placeholder only — `update_phase17_summary.py` refuses to run
  while any remain, and an issue whose acceptance criteria name a Go test
  is not done while that test's row is `unclassified` / `missing-test` /
  `not-implemented` / `partial`.
- `docs/epics/Epic-27-Test-Parity-Audit.md` and epic issue #830 track
  which of the 22 Phase 17 sub-issues are open/closed — check that box too
  when a sub-issue's PR merges.

## Autonomous merge authorization (algod-issue-fix / algod-version-upgrade)

- The user has explicitly pre-authorized merging PRs opened by the
  `algod-issue-fix` and `algod-version-upgrade` skills **without** an
  `AskUserQuestion` confirmation per PR, so that a batch of issues can be
  driven end-to-end unattended. This is a durable, standing authorization —
  do not re-ask "should I merge?" for PRs meeting the bar below.
- The authorization is conditional, not blanket. Auto-merge a PR only when
  ALL of the following hold; if any is unmet, fall back to the skills'
  default behavior (ask via `AskUserQuestion` before merging):
  - Every CI check is green (no pending/failed checks).
  - The self-review step (step 5/6 of the skill) found nothing left
    unresolved.
  - The issue's acceptance-criteria audit (step 9) shows every item
    checked, struck-with-comment, or moved-with-comment — no silently
    unaddressed item.
  - The PR does not touch anything outside this repo (no cross-repo,
    infra/deploy, or credentials/secrets changes).
- This authorization covers merges performed *by these two skills' own
  workflow*. It does not extend to other destructive/shared-state actions
  (force-push, branch deletion outside a completed PR's own branch,
  `--no-verify`, etc.), and it does not extend to merges requested ad hoc
  outside these skills' flow — those still confirm as normal.

## Parity working rules (lessons of #2441 / #2537 / #2539)

- **No new `DIV-` entries.** Do not add to the register: where algod-rust
  differs from go, fix algod-rust (existing entries stay; DIV-004 is retired).
- **Match go even for pathological input** (truncated, hostile, absurdly deep).
  Never return a "nicer" result than go, never add a fallback. Prove it with a
  go-generated row, not by reading code. Bound only what the harness must (below).
- **Go oracles** are small programs in `tools/*-oracle/` (`go-codec-json-oracle`,
  `dt-nesting-oracle`, `strict-decode-oracle`, ...): copy `main.go` into a
  `../go-algorand/cmd/<name>/`, `make libsodium` first, build, run it on the
  fixture inputs; the header comment of each states the exact command. Keep the
  go output as a committed fixture and compare the Rust port to it in a test.
  goal-rust fixtures are regenerated with `MIXED_CLUSTER=1 REGEN_<NAME>_FIXTURE=1`
  (e.g. `REGEN_GOAL_ALGOD_READS_FIXTURE`, `REGEN_COBRA_CLI_FIXTURE`) on a Linux/WSL
  clone with go, never on a Windows checkout (CRLF).
- **MaxAbsolute\* in a `consensus.json`**: a key left out is `0` and is enforced
  as `0`, as go v5.0.5 does (checked with a go program). aramidmain's v4.7.3
  `consensus.json` is rejected by go v5.0.5 too, so aramidmain cannot be
  followed and gets no fallback (allocbound stays 4096).
- **go-codec never finishes a JSON array cut after a comma (`[1,`)**; goal-rust
  reproduces that (`go_codec_json::decode` loops). Tests use
  `decode_guarded(body, ty, max_loop_iterations)` -> `Error::Endless`; never call
  the unguarded `decode` on such a body in a test. Fixtures:
  `go_codec_json_endless.jsonl` (go-verified with `timeout -s KILL` and
  `ulimit -v`) next to `go_codec_json_decode.jsonl`. A test asserting the old
  `EOF` for such a body hangs CI (nextest 45 min timeout): grep for it.
- **Block/`dt` decode**: go's msgp depth cap (255) is spent by struct decoders;
  the `itx` array costs nothing (124 inner levels accepted, 125 rejected), so block
  entry points use `check_block_msgpack_depth`, other decoders
  `check_msgpack_depth`. A scan that is followed by a full decode of the same
  bytes must not nest (`go_eval_delta::SCANNING`): that made a non-canonical
  `dt` cost 2^depth. Look for the same shape (try-fast-path then redo) in any
  recursive decoder; test depth 20+ in debug.
- **Soak/nightly status**: #2493 / #2515 (mainnet / voimain halts) stay open
  until a nightly run after the fix is green; do not close on local evidence.
- **Harness pitfalls**: foreground builds with `timeout`; a background `cargo`
  next to another build deadlocks on the target lock (kill stray cargo/test
  processes); WSL `bash -c` breaks on a `$PATH` containing parentheses (use a
  script file); the workspace is rustfmt-clean and CI's `Lint` workflow
  (`lint.yml`, #2684) requires `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets -- -D warnings` on every PR; a
  generated `.rs` file gets `#[rustfmt::skip]` on its `mod` line (as
  `arg_gate_table`, `type_track_table`, `simulate_request_schema`), and a
  plain `rustfmt <file>` ignores that attribute, so format through
  `cargo fmt -p <crate>`; CRLF fixtures fail only
  golden tests; a new dependency needs its hand-edited `Cargo.lock` entry (MSRV
  `--locked` check); `cargo-deny` RUSTSEC failures are fixed by bumping the
  locked crate (e.g. `url` 2.5.9); the "strict unknown-field parity" 403 clone
  failure is a GitHub flake: `gh run rerun <id> --failed`.
- **Waiting on CI**: `scripts/wait_for_pr_checks.sh <pr>` in the foreground
  with `timeout`, then no polling (see the section above).

## Disk hygiene (builds, worktrees, images)

- Cargo never deletes old build output; five parallel worktrees filled 470 GB
  in a day. `scripts/cleanup_disk.ps1` (scheduled task `AlgodRust-DiskCleanup`,
  every 4 hours, `-Register` installs it) deletes builds idle for 24 h, caps
  them at 100 GB in total, and removes finished worktrees and old images.
- It only finds builds in `<worktree>/target`, or in `target` / `target-*` next
  to the clone: never point `CARGO_TARGET_DIR` anywhere else.
- When a worktree's PR is merged, remove the worktree and its target directory
  in the same session; the task is the safety net. Never use
  `git worktree remove --force`: it discards uncommitted work.
- Volumes and other projects' images are not ours to delete.

## Common Commands

```bash
cargo build --workspace
cargo test --workspace
cargo test --test digest_test
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

## Project Structure

See `docs/DEV_WORKFLOW.md` for fixture generation, localnet, and testing workflows.
See `docs/CRATE_ARCHITECTURE.md` for detailed crate design and dependency rationale.

Workspace crates:

### Core (consensus-critical)
- `crates/core/algo-error` — error types
- `crates/core/algo-types` — Block, BlockHeader, Transaction, SignedTransaction, AccountData, etc.
- `crates/core/algo-codec` — canonical msgpack encode/decode
- `crates/core/algo-avm` — AVM (TEAL) interpreter, opcodes, logic evaluation
- `crates/core/algo-ledger` — ledger state, block apply, simulation engine, catchpoint sync
- `crates/core/algo-validate` — transaction validation, signature verification, block validation
- `crates/core/algo-agreement` — agreement protocol types and verification
- `crates/core/algo-consensus-crypto` — VRF, one-time signatures, Falcon post-quantum sigs
- `crates/core/algo-falcon` — Falcon-512 signature scheme
- `crates/core/algo-pool` — transaction pool

### Node
- `crates/node/algo-rest-api` — REST API v2 server (axum), handlers, models, NodeInterface trait
- `crates/node/algo-rest-client` — REST API client, parallel block fetching
- `crates/node/algo-network` — P2P networking

### Tools
- `crates/tools/algo-fixtures` — fixture capture from go-algorand
- `crates/tools/algo-conformance` — conformance comparison (Rust vs Go)
- `crates/tools/algo-bench` — benchmarks

### Binary
- `bin/algod-rust` — CLI binary (sync, serve, etc.)

## Security Audits (`do new audit`)

- When the user says **"do new audit"** (or asks to run/perform a new security audit, optionally naming a scope), invoke the `algod-security-audit` skill and follow `audits/instructions.md` (v2.0) §10 end-to-end:
  1. Read `audits/instructions.md`, `audits/risks.md`, `audits/coverage.md` and the two most recent reports in `audits/reports/`; pick 2–4 audit areas (`A-NN`) by the §5 rule (never-audited → changed since last audit → oldest; Tier 1 first), always plus `A-00 Delta`.
  2. Apply at least four of methodologies `M1`–`M8` (M1 differential Go↔Rust and M2 panic/`unsafe`/soundness are mandatory for Tier 1); walk the §3.2 smart-contract rule catalogue for any AVM/ledger area; every finding and verified invariant cites `path:Lx-Ly` re-read in this run plus the go-algorand oracle. Critical needs a Confirmed PoC (in `audits/poc/<report-id>/`, never in `crates/`).
  3. Write `audits/reports/YYYY-MM-DD_HHMMSS_<auditor-tag>_<git-short-hash>.md` (UTC; the tag identifies the model/person, e.g. `claude-fable-5-1`) with all nine sections of §7.2.
  4. Update `audits/risks.md` (`RISK-INT-NNN`/`RISK-EXT-NNN` rows, `Linked Audit Findings`, Audit History row) and the rows you covered in `audits/coverage.md`.
  5. **Embargo:** the repo is public. A Critical/High finding with Confirmed confidence is written but **not committed, pushed or filed as an issue**; tell the user which ids are embargoed so the report can be delivered privately (§8). Everything else: one `security`-labelled issue per Medium+ finding via `algod-issue-create`.
