# Mixed-Cluster Consensus Harness

A 4-node docker-compose harness that runs 3 go-algorand v5.1.2-stable
nodes + 1 algod-rust node on a private network. **All four nodes hold
online stake and participate in consensus** (issue #469); the Rust node
runs `algod-rust participate`, votes, and serves the algod v2 REST API.
Foundation for (all shipped):

- TASK-87 — 200-round soak test with metrics collection (see "Running a
  soak" below and `docs/SOAK_METHODOLOGY.md`)
- TASK-88 / TASK-95 — fork detector + cert cross-verify (see "Verifying
  a soak")
- Epic 42 (#107) — the full Layer-9 conformance suite: positive (#470),
  restart/rejoin (#471), negative (#472), metrics (#473). Evidence map:
  `docs/PHASE6_VALIDATION.md`.

## Topology

```
┌────────────┐   gossip   ┌────────────┐
│ go-node-1  │◀──────────▶│ go-node-2  │
│ relay+prop │            │ relay+prop │
└─────┬──────┘            └──────┬─────┘
      │                          │
      │                          │
      │         ┌────────────┐   │
      └────────▶│ go-node-3  │◀──┘
                │ relay+prop │
                └──────┬─────┘
                       │
                       ▼
                ┌──────────────────┐
                │   rust-node-4    │
                │ participate+vote │
                └──────────────────┘
```

- **go-node-1/2/3**: algorand/algod:5.1.2-stable relays with **30%** of
  online stake each, all online, all proposing.
- **rust-node-4**: a built-from-source `algod-rust participate` node
  holding **10%** of online stake, dialing the 3 Go relays over gossip.
  It imports the `.partkey` that `goal network create` generated for
  Wallet4 straight out of `netroot/Node4Rust/<genesis-id>/` via
  `--partkey-dir` (issue #468's go-algorand key auto-discovery — no
  conversion step), seeds accountbase + accounttotals from the
  bind-mounted `netroot/genesis.json`, and serves the algod v2 REST API
  on host port **4004** so `status.sh` reads its round the same way it
  reads a Go node's.

### Stake split and sortition math

`template.json` allocates 30/30/30/10, all four wallets ONLINE.

- **Proposal** (ConsensusFuture, `NumProposers = 20`): the Rust node's
  expected proposer-committee size is `20 * 0.10 = 2`, so it holds at
  least one proposer credential in ~86% of rounds, and — because the
  round is won by the lowest credential among all selected proposers —
  it is expected to win **~10% of rounds**.
- **Certification** (`CertCommitteeSize = 1500`, threshold `1112` =
  74.1%): the three Go nodes hold 90% of stake, an expected 1350 of
  1500 cert votes and ~13 sigma clear of the threshold, so they certify
  rounds with or without the Rust node. A Rust bug therefore cannot
  halt the chain, and the Rust node's expected 150 votes are far below
  quorum on their own.

### Current status: votes and proposals both accepted

Go **accepts the Rust node's votes**: `go-node-1`'s agreement log shows
`VoteAccepted` entries whose `Sender` is the Rust node's account, with
`Weight` around 150 of 1500 — exactly its 10% share. Over a 30+ round
run the Go nodes log **zero** agreement-level rejections
(`malformed proposal|malformed vote|rejected block|bundle malformed`).

Go also **commits the Rust node's proposals**: the proposer histogram
over a 200-round soak puts the Rust account at roughly its 10% stake
share, alongside the three Go accounts at ~30% each.

Until issue #482 was fixed, that share was **0%**. The agreement main
loop executed a batch's `Pseudonode(Assemble N)` action *before* handing
the same batch — which begins with `Ensure(block N-1)` — to the demux
thread that performs it, so `TransactionPool::assemble_block` always ran
against a ledger two rounds behind and fell through to
`assemble_empty_block`, which failed with

```
cannot get prev header for N-1: ledger error: no block header data for round N-1
```

every round. The main loop now blocks on the demux thread's
acknowledgement that the batch has been executed before running that
batch's pseudonode actions, matching Go's in-order `Service.do(actions)`.
`PHASE6_RUST_LOG=info,algo_agreement=debug` still surfaces
`block assembly failed; not proposing this round`, but now only with
`error=requested round N for AssembleBlock is stale` during catchup,
which is normal operation.

## Prerequisites

- Docker + Docker Compose v2.
- Python 3 (used by `status.sh` and `participation-smoke.sh`).
- The repo root as the build context — the Rust node uses
  `docker/Dockerfile` from the repo root to compile `algod-rust` from
  source. First start takes several minutes; subsequent starts reuse
  the cached image.

## Usage

```bash
# bring up the cluster (generates netroot/ on first run)
ops/mixed-cluster/scripts/start.sh

# peek at each node's round
ops/mixed-cluster/scripts/status.sh

# tear down (keeps netroot/ so restarts reuse keys + genesis)
ops/mixed-cluster/scripts/stop.sh

# tear down and wipe keys (fresh network next start)
ops/mixed-cluster/scripts/stop.sh --purge

# same three, through the canonical make targets
make consensus-cluster-up
make consensus-cluster-status
make consensus-cluster-down          # append PURGE=1 to wipe netroot/
```

Everything that drives this harness lives under one `consensus-cluster-*`
prefix:

| Target | What it does |
|---|---|
| `consensus-cluster-up` | bring the 4 nodes up (bootstraps `netroot/` on first run) |
| `consensus-cluster-status` | per-node round snapshot; non-zero exit if any node lags |
| `consensus-cluster-down` | tear down (`PURGE=1` also wipes `netroot/`) |
| `consensus-cluster-smoke` | #469 participation smoke test (`SMOKE_ROUNDS`, default 30) |
| `consensus-cluster-test` | #470 positive suite (`ROUNDS`, `RESTART_SCENARIOS`, `NEGATIVE_CASES`) |
| `consensus-cluster-restart` | #471 restart/rejoin scenarios (`RESTART_MODE`) |
| `consensus-cluster-negative` | #472 negative suite (`CASES`, `SKIP_START`, `KEEP_CLUSTER`) |
| `consensus-cluster-analyzer` | unit-test the soak analyzer — no Docker needed |

Deprecated aliases, kept working but printing a notice:
`phase6-cluster-up` / `-status` / `-down` (the TASK-86 names),
`consensus-analyzer-test` → `consensus-cluster-analyzer`, and
`consensus-negative-test` → `consensus-cluster-negative`.

## Participation smoke test (issue #469)

`participation-smoke.sh` brings the cluster up, waits for it to advance
`SMOKE_ROUNDS` (default 30) rounds, and asserts that all four nodes stay
in lockstep, that the Rust node's own REST `/v2/status` progresses, and
that no Go node logged an agreement-level rejection. It also reports how
many Rust votes Go accepted and how many blocks the Rust node proposed
(expected ≈10% of the rounds observed — see "Current status" above;
over a 30-round window the sortition variance is wide, so the count is
reported rather than asserted).

```bash
make consensus-cluster-smoke                       # 30 rounds, tears down after
SMOKE_ROUNDS=100 KEEP_CLUSTER=1     bash ops/mixed-cluster/scripts/participation-smoke.sh

# ...or through cargo, gated so it stays out of `cargo test --workspace`
MIXED_CLUSTER=1 cargo test -p algo-network     --test mixed_cluster_participation -- --ignored --nocapture
```

After ~30s the 3 Go nodes should be at round ≥ 3. After 2 minutes
all 3 should be at round ≥ 10 (assuming the default 4.5s block time
under the `future` consensus protocol baked into the template).

## Running a soak (TASK-87)

The soak harness layers on top of the cluster. It assumes `start.sh`
has already brought everything up and tears nothing down.

```bash
# Long acceptance soak (~10-15 minutes at ~3s block time).
ops/mixed-cluster/scripts/soak.sh --rounds 200

# Analyze a specific soak output. Pass exactly one file; merging
# records across runs silently confuses the lag + block-time checks.
ops/mixed-cluster/scripts/analyze.py ops/mixed-cluster/soak-<unix>.jsonl
```

Output goes to `ops/mixed-cluster/soak-<unix>.jsonl` by default (gitignored).
`analyze.py` prints a human report and writes a `<file>.summary.json`
sidecar.

See `docs/SOAK_METHODOLOGY.md` for the full set of tuning knobs,
measured metrics, acceptance criteria, and known limitations.

The default soak submits nothing, so its blocks are empty. To exercise the
Execute-mode follow path and the minimum-balance checks, run it with the rich
workload (boxes, inner transactions, ASA and app lifecycles, groups, must-reject
transactions) and a byte-for-byte block comparison of all four nodes:

```bash
ops/mixed-cluster/scripts/soak.sh --workload rich --rounds 200
make consensus-cluster-test ROUNDS=200 WORKLOAD=rich
```

See `docs/MIXED_CLUSTER_RUNBOOK.md` (issue #1674) for running it locally and in
CI, reading the result, and adding workload ops.

The rich workload's first pass ends with the `phase26` scenario (issue #2694;
weight 0, so it never runs again in the random mix): go-algorand v5.1.1 rules
the `future` cluster shows through REST. It posts hand-built groups
(`scripts/phase26_probes.py`: a heartbeat grouped with an app call, a heartbeat
without a seed, a duplicate transaction in a group), an app call that looks up
an id its sender holds as an app as an asset (go's generate-only cross-type
check), a falcon-512 and an ml-dsa-87 payment below the scheme surcharge and a
rejecting ls-scheme program to a Go node and the Rust node, and requires the same status
and message from both (else a `workload_divergence` with `problems`). It also
pays once through each node type from falcon-512, ed25519 and ML-DSA-44/65/87
(go v5.1.2, issue #2800) salted accounts, from LogicSigs delegated by those and
falcon-1024 accounts and from an ls-scheme (salted program) account. `consensus-cluster.yml`'s
`consensus_override=vfuture` input installs `docker/config/vfuture-consensus.json`
(go's `future` params with `MaxTxnBytesPerBlock` 4096) on all four nodes through
`PHASE6_CONSENSUS_OVERRIDE`. With that override (and only then; otherwise a
`workload_skip` record) `phase26` also runs the pool-retry probe (issue #2698
item 8, go v5.1.1's failed-retry undo): a group larger than a 4096-byte block is
posted three times to both nodes (both must answer go's `block does not have
space for transaction`), then each node must admit a payment and report
fee-per-byte 0 (`/v2/transactions/params` `fee`), again after the next block;
a pool that keeps the pending whole-block count of a refused group reports 4,
then 1. Each try is a `workload_p26_pool_retry` record.
`phase26` also commits a *valid* heartbeat grouped with an app creation through
each node type (issue #2698 item 6, go v5.1.1 `AllowGroupedHeartbeats`):
`algo-hb-proof` (built with `cargo build -p algo-agreement-fuzz`; `HB_PROOF_BIN`
overrides the path) signs the first-valid block's seed with go-node-1's
participation key (`netroot/Wallet1.*.partkey`), the workload adds go's accepting
LogicSig sender and the group, and both nodes must then report the account's
`last-heartbeat` as the second heartbeat's round.

`MIDRUN_PARTKEY=1` (`consensus-cluster.yml` input `midrun_partkey`, issue #2698
item 7) adds a stage after the soak: `scripts/midrun_partkey.py` creates a new
account, installs a participation key for it on the running algod-rust node only
(`POST /v2/participation`; go-node-1 must not list it), takes it online and
IncentiveEligible (`goal account changeonlinestatus --partkeyfile ... --fee
2000000`) and follows it 150 rounds past the 320-round lookback. It passes when
blocks proposed by the account were committed after activation, no header lists
it or the node's boot account as absent or expired, go-node-1 and algod-rust
report the same account state at the same round, and both have the same final
block hash.

## Verifying a soak (TASK-88 + TASK-95)

After a soak, run the verifier to assert no forks occurred across the
Go REST nodes AND that the Go-produced certificates authenticate under
algod-rust's `Certificate::authenticate`:

```bash
# Build the tools once.
cargo build -p algo-fork-detector -p algo-cert-crossverify

# Fork detection + Go→Rust cert cross-verify.
ops/mixed-cluster/scripts/verify-soak.sh --from-round 1 --to-round 200
```

TASK-95 made cert cross-verify the default: the Rust relay now seeds
accountbase + accounttotals from genesis and applies each imported
block, so its `/app/ledger.sqlite` is a valid verifier input. The
wrapper `docker cp`s it out for the run and cleans up on exit.

Options:
- `--no-cert-crossverify` — skip cert verification (faster sanity
  check; fork detection still runs).
- `--cert-ledger PATH` — use an externally-prepared SQLite instead of
  the relay container's. Must be caught up past `--to-round`.
- `--stride N` — sample every N'th round for cert verification
  (fork detection always covers every round). Default 20.

The verifier writes `verify-fork-<ts>.jsonl` and `verify-cert-<ts>.jsonl`
next to the soak output (both gitignored). The underlying binaries
`algo-fork-detector` and `algo-cert-crossverify` are standalone and
scriptable outside the shell wrapper.

## Positive consensus conformance (issue #470, Epic 42c)

`scripts/consensus-conformance.sh` is the one-command acceptance gate
for the Rust node's *own* participation. It runs
cluster-up → (optional) forced period advancement → soak → verify →
cluster-down and writes a machine-readable `summary.json`:

```bash
# 200 rounds, full suite, teardown at the end.
make consensus-cluster-test                 # or ROUNDS=500 make …

# Just the analyzer's unit tests (no Docker).
make consensus-cluster-analyzer

# Through cargo, gated the same way as the #469 smoke test.
MIXED_CLUSTER=1 cargo test -p algo-network --test consensus_conformance \
    -- --ignored --nocapture
```

What it asserts:

| Check | Source |
| --- | --- |
| `proposer_share` | `analyze.py --rust-account` — the Rust account must appear as block proposer, never zero, within a two-sided binomial bound |
| `vote_step_coverage` | `analyze.py --rust-log` — the Rust node cast BOTH `soft` and `cert` votes |
| `period_advancement_recovery` | a Go relay is paused for `PAUSE_SECONDS`, forcing period advancement; the cluster must return to lockstep |
| `fork_free` | `algo-fork-detector` over every round |
| `tx_gossip` | `tx_gossip.py` (issue #2154) — payments submitted to `go-node-1` appear in the other three nodes' pools (the Rust participation node included) and payments submitted to `rust-node-4` in every Go node's pool, within about two rounds; per-pair pool sightings, latencies, the slowest REST answer of each target (`max_poll_s`) and the commit round count are in `tx-gossip.json`. Every target is watched by its own in-flight request from before the first submission (issue #2429: a Go node's REST answer can block for seconds behind its ledger's DB commit), and a txn seen only as committed (`confirmed_first`) fails its pair only when the pair has no pool sighting at all. `TX_GOSSIP_CHECK=0` skips it. |
| `certs_authenticate_rust` | `algo-cert-crossverify` — Go-produced certs under Rust's verifier |
| `certs_authenticate_go` | `tools/cert-authenticate` — the same certs under go-algorand's own `agreement.Certificate.Authenticate` |
| `go_accepts_rust_votes` | Go's `VoteAccepted` telemetry with the Rust account as `Sender`, broken down per step |
| `no_go_side_rejections` | zero WARN-level agreement rejections in the Go logs |
| `block_cadence`, `node_lockstep` | `analyze.py` block-time and lag bounds |

### The proposer-share bound

Proposer selection over N rounds is Binomial(N, p) with p the account's
share of ONLINE stake (0.10 here). The gate accepts
`|k - Np| <= sigma * sqrt(Np(1-p))` with `sigma = 3` by default, and
**always** fails on `k = 0`.

3 sigma rather than something tighter because the real 200-round run
recorded on issue #482 saw 13/200 (mu = 20, sd = 4.24, z = -1.65) — a
2-sigma gate would have been ~0.35 sigma from failing a healthy run. At
N = 200 the 3-sigma window is k ∈ [7, 32], still nowhere near the
regression it is meant to catch (k = 0, z = -4.71). Override with
`PROPOSER_SIGMA` / `RUST_STAKE_FRACTION`.

### Why Rust votes are not required *inside* certificates

`agreement.makeBundle` (go-algorand `agreement/bundle.go`) stops packing
votes as soon as the running weight reaches the step's quorum, so a
certificate carries only the votes that were needed. With the 30/30/30/10
split the three Go accounts hold ~90% of the cert committee against a
~74% threshold, so the three Go votes alone always suffice and the Rust
node's cert vote — one relay hop later — is dropped from the bundle.
Measured on a healthy participating run: **0 of 301 consecutive
certificates** (checked on all three Go nodes) contained it, while the Go
nodes' own `VoteAccepted` telemetry showed the Rust votes being counted
at the propose, soft and cert steps.

So `MIN_RUST_VOTE_ROUNDS` defaults to `0` (recorded, not gated), and
vote *acceptance* is asserted from the Go side instead. Raise it on a
topology where the Rust stake exceeds ~26% and is therefore required for
quorum.

### The go-algorand-side authenticator

`tools/cert-authenticate` is a small Go program that re-authenticates the
exported certificates with go-algorand v5.1.2-stable's own verifier.
`algo-cert-crossverify --export-go-input` writes it the raw `(block,
cert)` msgpack plus the `agreement.LedgerReader` facts (seed,
circulation, per-voter online account data) read out of the **Rust**
ledger, so a divergence in Rust's view of stake or seed shows up as a
Go-side authentication failure. Go recomputes the block digest itself
and reports a mismatch distinctly.

Building it needs go-algorand's vendored libsodium fork, so
`tools/cert-authenticate/run-in-docker.sh` clones the pinned checkout
inside a `golang:1.27-bookworm` container, runs `make libsodium` there,
and caches both in named Docker volumes (first run ~3-5 min, later runs
seconds). That is also the only supported path on Windows, where the
host checkout's line endings break autotools.

## Restart / rejoin conformance (issue #471, Epic 42d)

`scripts/restart-rejoin.sh` takes the Rust node down **while rounds are
being produced** and asserts it comes back correctly. It does not manage
cluster lifetime — bring the cluster up first, and a failing run leaves
it up for inspection.

```bash
make consensus-cluster-up
cargo build -p algo-fork-detector

# All three scenarios (graceful, SIGKILL, restart-as-proposer):
make consensus-cluster-restart

# One scenario:
RESTART_MODE=kill make consensus-cluster-restart
bash ops/mixed-cluster/scripts/restart-rejoin.sh --mode graceful

# As an opt-in stage of the #470 suite (it will start/stop the cluster):
make consensus-cluster-test RESTART_SCENARIOS=1

# Through cargo, gated like the other cluster tests:
MIXED_CLUSTER=1 cargo test -p algo-network --test consensus_conformance \
    restart -- --ignored --nocapture
```

### Scenarios

| mode | how the node goes down | what it exercises |
| --- | --- | --- |
| `graceful` | `docker restart` (SIGTERM) | clean shutdown + rejoin |
| `kill` | `docker kill -s KILL` | real crash recovery — the node comes back off whatever the async persistence loop had committed to `crash.sqlite` at the instant it died |
| `proposer` | SIGKILL timed into a round the node is proposing in | period advancement around a lost proposer |

The proposer window is driven off the node's own log: the agreement
service emits `assembled N proposal message(s) at (round, period)`
only when sortition handed it a proposer credential, so the script waits
for that line and kills `PROPOSER_KILL_DELAY` seconds later. At the
harness's 10% stake this lands within a handful of rounds without
needing the stake split changed.

### Assertions

Per scenario:

* **rejoin** — back to within `LAG_TOLERANCE` of the Go quorum inside
  `REJOIN_ROUND_BUDGET` Go rounds and `REJOIN_TIMEOUT` seconds.
* **resumed_voting** — at least one attest for a round at/after the
  restart, so a replayed pre-crash checkpoint cannot be mistaken for
  fresh participation.
* **no_stall** — the Go quorum never goes `MAX_STALL_SECONDS` without
  advancing, during or after the outage.
* **no_fork** — `algo-fork-detector` over **all four** nodes across the
  restart window.
* **no_equivocation_rust** — `scripts/equivocation.py` groups every
  `attested to ... at (round, period, step)` line in the container's
  whole log (which spans the restart, since `docker restart`/`docker
  kill` keep the same container) by coordinate and fails if any
  coordinate carries two *different* values. Replaying the same vote is
  fine and expected; a second, different value is a double vote.
* **no_equivocation_go** — go-algorand's own detector:
  `voteTracker: observed an equivocator` / `EquivocatedVote`
  (`agreement/voteTracker.go:134,178`) naming the Rust account.

`equivocation.py` is unit-tested by `equivocation_test.py`, which the
script runs as a **self-test before the scenarios** — a green
"no equivocation" verdict is only meaningful if the detector provably
catches a synthetic double vote, and `attests_scanned > 0` is separately
required so an empty scan can never pass.

## Negative conformance (issue #472, Epic 42e)

The suites above prove a Go quorum **accepts** algod-rust's valid
agreement messages. `scripts/negative-conformance.sh` proves the
converse: go-algorand **rejects** a Rust-constructed agreement message
carrying exactly one injected fault, stays up, and keeps making rounds.

Messages are built by `crates/tools/algo-agreement-fuzz` from the real
`Wallet4.partkey` and real ledger parameters, through the production
encoders in `algo_agreement::codec` and the production crypto in
`algo_consensus_crypto` — so the only thing wrong with an injected
message is the named fault. `algo-agreement-fuzz` then opens a normal
gossip connection to `go-node-1` (its `4161` is published to
`127.0.0.1` for exactly this reason) and sends **one** message.

```bash
# Full suite (brings the cluster up and tears it down).
make consensus-cluster-negative

# One case, against an already-running cluster, keeping it up.
cargo build -p algo-agreement-fuzz
CASES=bad-vrf-proof SKIP_START=1 KEEP_CLUSTER=1 \
    bash ops/mixed-cluster/scripts/negative-conformance.sh

# As an opt-in stage of the #470 suite.
make consensus-cluster-test NEGATIVE_CASES=1

# Through cargo, gated like the other cluster tests.
MIXED_CLUSTER=1 cargo test -p algo-network --test negative_conformance \
    -- --ignored --nocapture

# Build a message without a cluster (unit-tested path, no Docker):
cargo test -p algo-agreement-fuzz
algo-agreement-fuzz --case bad-vrf-proof --dry-run ...
```

### Cases and what go-algorand actually says

| case | injected fault | Go's rejection |
| --- | --- | --- |
| `bad-vrf-proof` | one bit flipped in the 80-byte VRF proof (**1 byte** differs from the honest message) | `malformed vote for (r, 0, 255): unauthenticatedVote.verify: got a vote, but sender was not selected: UnauthenticatedCredential.Verify: could not verify VRF Proof` + `Peer … disconnected: BadData` |
| `wrong-committee-weight` | nothing on the wire — an entirely honest vote for a `(round, 0, propose)` where the account wins **zero** seats (**0 bytes** differ) | `malformed proposal for (r, 0): … UnauthenticatedCredential.Verify: credential has weight 0` + `BadData` |
| `wrong-ots-domain` | the correct one-time key signs the correct body under the `"PL"` domain instead of `"VO"` | `malformed vote for (r, 0, 255): unauthenticatedVote.verify: could not verify FS signature on vote by …` + `BadData` |
| `malformed-proposal` | a genuine `PP` captured off the wire with one block field corrupted | `rejected block for (r, 0): proposalStore: no accepting blockAssembler found on payloadPresent`, and the corrupted block is never committed |
| `unknown-field-proposal` (opt-in, `CASES=unknown-field-proposal`; issue #2394) | a genuine `PP` captured off the wire, block untouched, with **one unknown key** added to its first transaction (top level when the payset is empty) | `dropping proposal that failed to decode: Unknown field: zzunk` (`agreement/demux.go`, `msgp.ErrNoField`; WARN level); the injector stays connected for the whole observe window (`no-disconnect`); algod-rust's own `decode_compound_message` must refuse the same bytes **for that key** (checked before injecting and recorded as the report's `rust_decode_error`, so a msgp allocbound (#2427) or repeated-key (#2424) failure does not count) |
| `unknown-field-proposal-rust` (opt-in, `CASES=unknown-field-proposal-rust`; issue #2398) | the same payload, captured off go-node-1 (`--capture-gossip 127.0.0.1:4161`) and injected **into the algod-rust node** through its inbound WS-gossip listener (container port 4162, published on `127.0.0.1:${PHASE6_RUST_GOSSIP_PORT:-4162}`; no go node is told that address, so the topology is unchanged) | algod-rust's `demux.rs`: `dropping proposal that failed to decode: … no matching struct field found when decoding stream map with key zzunk` (WARN, `rust-dropped-at-decode`); the injector is not disconnected (`no-disconnect`, go's behaviour since #2431); `rust-same-block`: algod-rust commits the same block hash as go-node-1 at the captured round; `rust-liveness`: algod-rust keeps advancing (it learns blocks only from its go peers, so it kept them) as well as the go quorum |

Both unknown-field checks live in `scripts/unknown_field_proposal.sh`
(shared with `ops/mixed-cluster-p2p/scripts/negative-conformance.sh`,
which runs `unknown-field-proposal` against go over `/algorand-ws/2.2.0`)
and are tested Docker-free by `scripts/unknown_field_proposal_shell_test.sh`
(`make consensus-cluster-analyzer`, the Harness Shell Tests workflow):

```bash
PHASE6_HOST_PORT_BASE=5000 CASES="unknown-field-proposal unknown-field-proposal-rust" \
    bash ops/mixed-cluster/scripts/negative-conformance.sh
```

Each vote case is answered with `disconnectAction`
(`agreement/player.go`, `voteMalformed`) → `disconnectBadData`
(`network/wsPeer.go:141`), so the injector's socket closes within a few
milliseconds. A closed socket alone is **not** attribution — an
undecodable payload would also close it — so the script additionally
requires the case-specific error text from `agreement/trace.go`.

### Two findings worth recording

**A claimed committee weight is not representable on the wire.** The
issue asked for "a credential claiming a stake weight inconsistent with
the account's online balance". No such message exists:
`committee.UnauthenticatedCredential` (`data/committee/credential.go`)
carries only the VRF proof (`codec:"pf"`); `Weight` lives on the
*verified* `committee.Credential`, which is never transmitted. The
verifier always recomputes the weight from `sortition.Select`. The
reachable weight rejection is therefore weight-zero, which is what
`wrong-committee-weight` produces — and note its wire bytes are
byte-identical to an honest vote, so the rejection comes purely from the
ledger.

**A single-field payload corruption cannot reach the block validator.**
`unauthenticatedProposal.value()` binds the payload to the proposal-vote
through `EncodingDigest = HashObj(payload)` over the *entire* payload,
so corrupting any one field breaks the binding and the payload is
dropped by `proposalStore` before `ledger` validation is attempted.
Reaching the block validator would additionally require forging the
proposal-vote for the corrupted value, i.e. the original proposer's
one-time key. `malformed-proposal` therefore asserts the property that
is actually observable and actually matters: the corrupted block is
never committed, and the node logs `rejected block for` carrying our
exact payload digest.

### Safety

The injected identity is Wallet4 — the algod-rust node's own account —
but every injected vote is **invalid**, so go-algorand discards it
inside `unauthenticatedVote.verify` before it can reach the vote
tracker, and it can never be recorded as an equivocating vote. The
harness never injects a valid vote. The two non-payload cases use step
`down` (255), which an honest node emits only in fast partition
recovery, so an injection cannot collide with a real vote from the same
account. Only `go-node-1`'s gossip port is reachable from the host.

The `malformed-proposal` case briefly raises `go-node-1`'s
`BaseLoggerDebugLevel` (payload rejections are logged at DEBUG,
`agreement/trace.go:327`) and restarts it, restoring the level
afterwards; the other two Go nodes carry the quorum meanwhile.

## Non-UTF-8 `upgradeprop` (issue #2400, opt-in)

go accepts a block whose `upgradeprop` is **any** byte string of at most
`MaxVersionStringLen` bytes (`data/bookkeeping/block.go`
`applyUpgradeVote` checks only the length and the wait-round range; msgp's
`ReadStringBytes` does not validate UTF-8), then carries it as `nextproto`
in every header until the vote deadline `nextbefore`, where the failed
proposal is cleared. algod-rust before #2397 (`2bc2701b`) refused such a
header at decode and forked off. This case proves, live, that every go and
Rust node accepts it with identical blocks through the proposal and the
deadline:

```bash
PHASE6_HOST_PORT_BASE=5000 bash ops/mixed-cluster/scripts/upgradeprop-nonutf8.sh
make consensus-cluster-upgradeprop            # same, from the Makefile
# TDD: an algod-rust image built before #2397 must FAIL (stalls at the proposal)
RUST_IMAGE=algod-rust-phase6:pre2397 bash ops/mixed-cluster/scripts/upgradeprop-nonutf8.sh
```

How the proposal is produced, without touching algod-rust:

- An unmodified go node only proposes keys of its own `ApprovedUpgrades`, and
  `consensus.json` cannot carry a non-UTF-8 key (`encoding/json` replaces
  invalid UTF-8 with U+FFFD). So **go-node-1 runs a test-only go-algorand
  v5.1.2-stable build** (`upgradeprop-inject/Dockerfile` +
  `upgradeprop-inject/inject.patch`): a hook in `ProcessUpgradeParams`
  (proposer side only) proposes the bytes of
  `ALGOD_TEST_INJECT_UPGRADEPROP_HEX` for rounds `[FROM, UNTIL)` when no
  upgrade is pending, with `UpgradeDelay = MinUpgradeWaitRounds`. With the
  variable unset the binary is the release. go-node-2/3 stay stock, so two of
  the three go validators are unmodified go-algorand.
- `upgradeprop-inject/consensus.json` (generated by
  `tools/vfuture-consensus-override -max-txn-bytes-per-block 0
  -upgrade-vote-rounds 20`) shortens the `future` protocol's
  `UpgradeVoteRounds` to 20 on **all four** nodes (start.sh's
  `PHASE6_CONSENSUS_OVERRIDE`), so the deadline comes about a minute after
  the proposal. Nothing approves the unknown version, so it is cleared there.
- `docker-compose.upgradeprop.yml` is layered through `COMPOSE_FILE`, the run
  always starts from a purged netroot (fresh genesis, issue #1590), and
  `RUST_IMAGE` swaps rust-node-4's image without a rebuild.

Default bytes: `7068617365362dfffe2dc328` (`"phase6-"`, `ff fe`, `"-"`,
`c3 28`: two invalid UTF-8 sequences). `upgradeprop_check.py` (unit tests:
`upgradeprop_check_test.py`) then fetches every round from the proposal − 2
to the deadline + `MARGIN` (10) from all four nodes and asserts:

| check | meaning |
|---|---|
| `proposal-found` | go-node-1 committed a block whose `upgradeprop` is the injected bytes |
| `all-nodes-all-rounds` | every node has every round of the window (no stall, no fork-off) |
| `identical-blocks` | `/v2/blocks/{r}/hash` and the raw `block` msgpack are equal on all four nodes |
| `upgrade-state-bytes` | `upgradeprop` byte-exact only at the proposal round; `nextproto` byte-exact and `nextbefore` = proposal + 20 on every header before the deadline; both cleared from the deadline on |
| `rust-proposed-in-window` (info) | window rounds the Rust node proposed (its blocks carry the bytes too and go accepted them) |

Artifacts (summary JSON with per-node per-round hashes and fields, node logs)
land in `ops/mixed-cluster/upgradeprop-run-<timestamp>/` (git-ignored).

## Phase B writer-side acceptance (TASK-127)

The `handoff-rust-to-go.sh` script is PLAN-36's end-to-end acceptance
gate: it proves that go-algorand can boot against a tracker DB + block
DB produced exclusively by `algod-rust` and continue reading the last
Rust-written round.

```bash
# Run the full handoff (default: 20 rounds).
bash ops/mixed-cluster/scripts/handoff-rust-to-go.sh

# Longer handoff:
HANDOFF_ROUNDS=50 bash ops/mixed-cluster/scripts/handoff-rust-to-go.sh

# Keep the temp dir on success (for inspection):
KEEP_HANDOFF=1 bash ops/mixed-cluster/scripts/handoff-rust-to-go.sh

# Don't re-bootstrap the Go cluster (assume it's already up):
SKIP_CLUSTER_START=1 bash ops/mixed-cluster/scripts/handoff-rust-to-go.sh
```

What it does, in order:

1. Bring up the 3 Go nodes via `start.sh` (idempotent — reuses `netroot/`).
2. Wait until the Go cluster has produced at least `HANDOFF_ROUNDS`
   blocks.
3. Build `algod-rust` and run `algod-rust sync` against go-node-1,
   writing `<HANDOFF_DIR>/node.tracker.sqlite` and
   `<HANDOFF_DIR>/node.block.sqlite`.
4. Verify no Rust-only tables leaked into the produced tracker DB
   (`state_deltas`, `merkle_trie`, `catchpoint_import_state`,
   `algod_rust_meta` must all be absent).
5. Stage those files into a Go-shaped data dir at
   `<HANDOFF_DIR>/godata/<genesisID>/ledger.{tracker,block}.sqlite`
   alongside a minimal `config.json` + `genesis.json` + `algod.token`.
6. Boot a one-shot `algorand/algod:5.1.2-stable` container against
   that data dir on host port 7833.
7. Assert `/v2/status` responds, `last-round >= HANDOFF_ROUNDS`, and
   Go's startup logs contain no ERROR/FATAL lines.
8. Fetch `/v2/blocks/N` from the resumed Go node and confirm it
   serves the block.

On PASS the temp dir is cleaned automatically (override with
`KEEP_HANDOFF=1`). On FAIL the temp dir is preserved so the produced
SQLite files + Go container logs can be inspected.

The Rust integration test
`crates/node/algo-network/tests/rust_writer_go_resume.rs` wraps this
script for `cargo test`:

```bash
MIXED_CLUSTER=1 cargo test -p algo-network --test rust_writer_go_resume \
    -- --ignored --nocapture
```

It's `#[ignore]`'d and gated on `MIXED_CLUSTER=1` so it stays out of
the default workspace test path — handoffs take 3-5 minutes and
require Docker.

### Known scope

Go runs in single-node mode against the imported DB, so it does NOT
propose block `N+1` on its own. The acceptance gate is that Go can
mount, read, and serve the Rust-written rounds without schema errors
— **not** that Go produces fresh blocks atop them. Bidirectional
handoff (Go advances atop Rust-written state, Rust verifies, etc.)
is Phase C / PLAN-37 territory.

## Isolated Go participation node (issue #2280)

The default topology is unchanged. `PHASE6_TOPOLOGY=rust-relay|go-relay` (read by
`scripts/start.sh`, peer graphs in `scripts/topology.py`) isolates **go-node-3**, a Go
participation node holding 30 % of the stake, behind ONE relay:

| topology | go-node-3's only peer | who else peers with whom |
| --- | --- | --- |
| `default` | (all three Go relays) | unchanged |
| `rust-relay` | `rust-node-4:4162` (Rust relay, `ForceRelayMessages`) | go-node-1 <-> go-node-2, rust-node-4 dials go-node-1/2; nobody dials go-node-3 |
| `go-relay` (control) | `go-node-1:4161` (Go relay) | the same graph with a Go relay where the Rust relay was |

In `rust-relay` the chain only reaches certification quorum if the Rust relay forwards go-node-3's
votes (go-node-1 + go-node-2 + rust-node-4 hold 70 % of the stake, below the 74.1 % threshold).

    PHASE6_TOPOLOGY=rust-relay OUT_DIR=./out scripts/tx-gossip-topology.sh   # exit 0 = every pair ok

`tx-gossip-topology.sh` starts the cluster, waits for every node to pass round 12, runs
`tx_gossip.py --topology ...` (sources go-node-3, go-node-1, rust-node-4; every other node is a
target) and then verifies from the Go nodes' own `ConnectedOut` / `ConnectedIn` log events that
go-node-3 dialed only its planned relay, accepted nothing and was dialed by nobody
(`topology.py verify`, written to `topology-check.log`). CI: the dispatch-only workflow
`Mixed-cluster TX gossip topology`. Unit tests: `topology_test.py`, `tx_gossip_test.py` (no Docker).

Local result (Docker Desktop, 7 runs per topology, 12 payments per source, 2.7 s rounds): all 14
runs pass, every pair got all 12 payments in its pool with `absent = 0`, the topology check passed
14 of 14, commit rounds 2 (3 in two rust-relay runs). Typical first-sighting latency 0.15 to 0.5 s
in both topologies; occasionally a whole payment set takes one round (2.4 to 3.8 s, still inside the
6 s budget): Rust-originated sets in 4 of 7 `go-relay` and 2 of 7 `rust-relay` runs, go-node-3's sets
through the Rust relay in 2 of 7 (none in the Go-relay control): issue #2301.

## Host ports

All bindings are on `127.0.0.1` — the harness never listens on a
routable interface, even though the committed API token is the trivial
`aaaa…` value.

The REST host ports are `PHASE6_HOST_PORT_BASE` + node number (default
base `4000`, i.e. the table below). Set the variable before `start.sh`
to move the whole cluster — e.g. `PHASE6_HOST_PORT_BASE=5000` publishes
go-node-1..3 on `5001..5003`, rust-node-4 on `5004` and the
catchpoint-interop go-node-5 on `5005` — when another service (an AlgoKit
localnet sits on 4001/4002 by default) owns the defaults (issue #1956).
`start.sh` refuses to start -- before any bootstrap work, naming the port
and the override -- when a required port is bound by anything other than
that node's own running container, and records the base it used in
`netroot/.phase6-env`, so every later script (`status.sh`, `verify-soak.sh`,
the Python checkers) finds the running cluster without the variable being
re-exported. That file is part of the netroot: a purge (`stop.sh --purge`,
which the soak entry points do first) resets the base to the default, and
only a base given in the environment is passed down to `start.sh`. `scripts/ports.sh` / `scripts/ports.py` are the single source
of the table; `docker-compose.yml` interpolates the per-node
`PHASE6_GO1_PORT`, `PHASE6_GO2_PORT`, `PHASE6_GO3_PORT`, `PHASE6_RUST_PORT`
and `PHASE6_GO5_PORT` variables `ports.sh` exports (the literal defaults
apply to a bare `docker compose up`). The gossip port `4161` is not moved.

| Service       | Host port | Container port | Purpose                                        |
|---------------|-----------|----------------|------------------------------------------------|
| go-node-1     | `4001`    | `8080`         | REST API (token auth)                          |
| go-node-1     | `4161`    | `4161`         | Gossip — published **only** for this node, so the #472 injector can reach exactly one Go peer |
| go-node-2     | `4002`    | `8080`         | REST API                                       |
| go-node-3     | `4003`    | `8080`         | REST API                                       |
| rust-node-4   | `4004`    | `8080`         | REST API — `/v2/status`, `/v2/participation/status`, `/metrics` |

go-node-2/3's gossip ports and the Rust node's outbound-only gossip are
deliberately not published.

Hit the Go nodes with:

```
curl -sf -H "X-Algo-API-Token: $(cat netroot/Node1/algod.token)" \
    http://localhost:4001/v2/status | jq .
```

and the Rust node the same way on `4004`:

```
curl -sf -H "X-Algo-API-Token: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
    http://localhost:4004/v2/participation/status | jq .
curl -sf http://localhost:4004/metrics          # Prometheus text, no auth
```

(`algod-rust relay` still has no REST listener; `participate`, which is
what this harness runs, does.)

## What's in `netroot/`

`scripts/start.sh` runs `goal network create` on first invocation,
producing:

```
netroot/
├── network.json
├── genesis.json
├── Node1/
│   ├── config.json           (rewritten by start.sh — see below)
│   ├── genesis.json
│   ├── algod.token
│   └── <wallet>.partkey
├── Node2/
├── Node3/
└── Node4Rust/
```

`start.sh` then calls `algocfg` inside the Go image to overlay each
node's `config.json` with:

- `NetAddress = 0.0.0.0:4161`
- `EndpointAddress = 0.0.0.0:8080`
- `DNSBootstrapID = ""` (so private-net nodes don't reach public DNS)

The `netroot/` tree is `.gitignore`d — it contains private participation
keys and should never be committed.

## Platform notes

Validated on Linux with native Docker. macOS and Windows should work in
principle but some gotchas you may hit:

- **macOS (Docker Desktop, VirtioFS / gRPC-FUSE):** bind mounts like
  `./netroot/Node1:/algod/data` go through a filesystem shim. The
  uid-1001 ownership that `goal network create` writes survives the
  round trip, so `stop.sh --purge`'s in-container `rm` is still the
  correct path. The host-side fallback in `stop.sh` silently handles
  the less-common case where `rm -rf` from the host user succeeds.
- **Windows / WSL2:** native Linux rules apply inside the WSL2 distro.
  Running `scripts/start.sh` from a PowerShell shell through a Docker
  Desktop backed by WSL2 should work the same as Linux; scripts assume
  POSIX tools (`bash`, `python3`, `curl`, `mktemp`).
- **Colima / non-Docker-Desktop:** untested but should work as long as
  the runtime supports `docker compose` and bind mounts. Report back if
  you hit issues.

If you're on a platform where the in-container cleanup path can't reach
the algorand/algod image (offline, rate-limited, etc.), `stop.sh
--purge` falls back to a host-side `rm -rf` best-effort — you may see
a "root-owned files still present" warning and need to `sudo rm -rf
netroot/` manually.

## Troubleshooting

- **`docker compose up` fails with "missing netroot/Node1"**: run
  `scripts/start.sh` (not `docker compose up` directly) — it bootstraps
  the tree before invoking compose.
- **Nodes never advance past round 0**: verify each Node's `config.json`
  has `NetAddress = 0.0.0.0:4161` (not `127.0.0.1:<port>` from the
  goal-generated default). `start.sh` does this rewrite; if you poked
  at netroot/ manually, re-run `stop.sh --purge && start.sh`.
- **Rust node doesn't connect to Go nodes**: check the Rust container's
  logs with `docker logs phase6-rust-node-4`. Common cause: the
  `--genesis-id` passed in the compose file doesn't match what
  `goal network create` actually produced. `start.sh` captures the ID
  into `netroot/.phase6-genesis-id` AND exports it as the
  `PHASE6_GENESIS_ID` environment variable; `docker-compose.yml`
  interpolates that via `${PHASE6_GENESIS_ID:-phase6net-v1}` so custom
  templates / renamed networks pick up the right value automatically.
  If you invoke `docker compose up` directly (bypassing `start.sh`),
  export the id first: `PHASE6_GENESIS_ID="$(cat ops/mixed-cluster/netroot/.phase6-genesis-id)" docker compose -f ops/mixed-cluster/docker-compose.yml up`.
- **"address already in use" / "Only one usage of each socket address"
  on a host port**: another service is bound to one of the REST ports
  (an AlgoKit localnet uses 4001/4002). `start.sh` now detects this
  before `docker compose up` and prints the port; re-run with
  `PHASE6_HOST_PORT_BASE=5000` (see *Host ports*). Only the gossip port
  `4161` still needs a hand edit of the compose file's `ports:` section.

## Scope

Everything TASK-86 originally deferred has since shipped:

| Originally deferred | Status |
|---|---|
| Long soak with a metrics collector (TASK-87) | Shipped — `scripts/soak.sh` + `scripts/metrics.py` + `scripts/analyze.py` |
| Fork detection / cert cross-verify (TASK-88, TASK-95) | Shipped — `algo-fork-detector`, `algo-cert-crossverify`, `tools/cert-authenticate` via `scripts/verify-soak.sh` |
| Rust consensus participation | Shipped — issue #468 (key interop) + #469 (online participant); the Rust node votes and proposes |
| CI integration | Shipped — issue **#488**: `.github/workflows/consensus-cluster.yml` runs Tier 1 (`up` → `status` → `smoke` → `down`) and Tier 2 (`consensus-cluster-test RESTART_SCENARIOS=1 NEGATIVE_CASES=1`) nightly at 02:41 UTC, plus on `workflow_dispatch`. **Never per-PR** — a container build + release build + 200-round soak is far too slow for that, so there is no `pull_request`/`push` trigger and all cluster tests stay `#[ignore]`d behind `MIXED_CLUSTER=1`. Artifacts (`summary.json`, `soak.jsonl`, `analyze.summary.json`, verifier reports) are kept 30 days. See `docs/MIXED_CLUSTER_HARNESS.md` §3. |

## Related docs

| Question | Read |
|---|---|
| What does this harness prove, and which test proves it? | `docs/PHASE6_VALIDATION.md` |
| Why is the topology shaped this way? | `docs/MIXED_CLUSTER_HARNESS.md` |
| How does Layer 9 fit the overall conformance plan? | `docs/CONFORMANCE_STRATEGY.md` §11 |
| What does the soak measure, with what thresholds? | `docs/SOAK_METHODOLOGY.md` |
| How do I run go + algod-rust under a rich transaction workload, locally or in CI? | `docs/MIXED_CLUSTER_RUNBOOK.md` |
| All the make targets | `make help` |

Note that `docker/docker-compose.mixed-cluster.yml` is a *different*
harness serving a different purpose — gossip / catchup interop testing
(`make mixed-cluster-*`), not consensus agreement.

## Late-joining online account (issue #1821)

`scripts/late_join.py` exercises the balance-lookback policy of
`LookupAgreement` (#1809/#1820) on the live cluster. On a running cluster it
creates a fresh account, funds it with a slice of the supply (`--percent`,
default 18), installs a participation key on go-node-1 and goes online, then
waits for the *activation round* (keyreg round + `2 * SeedRefreshInterval *
SeedLookback`, 320 by default) plus a margin and reports how many `VoteAccepted`
records the Go nodes logged for the account before and after activation (must be
0 before, > 0 after: the lookback rule seen from the Go side).

```bash
ops/mixed-cluster/scripts/start.sh
python3 ops/mixed-cluster/scripts/late_join.py --out late_join.json
# decisive check: Go certificates carrying the joiner's votes must verify under
# the Rust verifier and the go-algorand verifier
ops/mixed-cluster/scripts/verify-soak.sh --from-round <activation_round> --stride 1     --rust-account <account> --min-rust-vote-rounds 1
```

Post-hoc certificate verification and online-account history: verifying the
cert of round `r` needs the online-account state at `r - BalanceLookback`
(320), and the Rust ledger -- like a go node, whose `onlineaccounts` trimming
keeps `MaxBalLookback` rounds behind the committed DB round
(`ledger/acctonline.go` `onlineAccountsDelete`, `MaxAcctLookback` = 4) -- only
retains that history back to about `tip - 320`. A `verify-soak.sh` pass over an
old range therefore fails on any run whose tip is more than ~320 rounds past
the sampled rounds (the voters' earlier rows are gone), which is NOT a node
divergence (issue #1854). `verify-soak.sh --cert-latest N` takes the ledger
snapshot first and verifies only the snapshot's own newest N rounds (N=1 is
exact); `late_join.py` uses it and retries until a cert that carries the late
joiner's vote verifies under both the Rust and go-algorand verifiers (exit 3 if
none does). Unit tests: `python3 ops/mixed-cluster/scripts/late_join_test.py`.

### Server-side array-form injection (issue #2698 item 5)

`ARRAY_FORM_SERVER=1` (`consensus-cluster.yml` input `array_form_server`) runs
`scripts/array_form_server.py` after the negative stage: `scripts/array_form_proxy.py`
(a `python:3.12-alpine` container on the cluster network) relays to go-node-1 and is
the only peer of two fresh client nodes, a go v5.1.1 one and an algod-rust one. In
`blocks: array` mode it answers catchup block requests, over HTTP (`{block, cert}`)
and over the gossip websocket (`TS` topics `blockData`), with the array form of the
struct; both clients must stay at round 0. In pass mode both must catch up, then
each client's tx-sync request is answered with its own valid payment in array form
(must reach neither pool) and in map form (must reach both). The proxy's
`requests.jsonl` and the client logs are copied to `array_form_server/`.
