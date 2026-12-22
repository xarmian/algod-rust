# PROJECT_SCOPE.md — Algod-Rust Full Project Scope

_Last updated: 2026-05-22_

This document defines the **complete scope and definition of done** for the `algod-rust` project: a full Rust implementation of the Algorand **node and operator toolchain**, compatible with the existing network and interoperable with the existing go-algorand binary set.

---

# 1. Project Vision

The goal of **Algod-Rust** is to create a **fully compatible, production-grade implementation of the Algorand node** written in Rust that can:

- Join the Algorand network
- Participate in consensus
- Validate and produce blocks
- Execute the AVM
- Maintain ledger state
- Provide compatible APIs
- Interoperate seamlessly with existing nodes

Beyond the node itself, the project must also deliver a **Rust operator toolchain** that is at functional parity with the go-algorand binary set an operator/user actually invokes day-to-day (`kmd`, `goal`, `algokey`, `tealdbg`). The Rust toolchain must interoperate with go-algorand binaries (Rust `goal` ↔ Go `kmd`, Go `goal` ↔ Rust `algod`, etc.) so the ecosystem can mix-and-match implementations.

The Rust implementation should be:

- **Consensus compatible**
- **Protocol compatible**
- **Operationally equivalent**
- **CLI / toolchain compatible** — same subcommands, same flags, same output shapes for documented user-facing flows
- **Performance competitive or superior**

Ultimately, the deliverable is a **drop-in alternative to go-algorand** — both the daemon and the CLI ecosystem an operator uses to run it.

---

# 2. Definition of “Complete”

Algod-Rust is considered **complete** when the following conditions are met.

## Network Compatibility

A Rust node can:

- Connect to mainnet/testnet peers
- Participate in gossip protocol
- Validate incoming blocks
- Participate in consensus committees
- Produce blocks when selected

## Ledger Compatibility

Rust produces identical results to Go for:

- Block validation
- Transaction execution
- Ledger state transitions
- State roots
- Rewards calculations

## API Compatibility

Rust exposes equivalent APIs including:

- algod REST endpoints
- node health endpoints
- transaction submission endpoints
- block and account queries
- kmd REST endpoints (wallet, key, signing)

## CLI / Toolchain Compatibility

Rust ships drop-in equivalents of the user-facing go-algorand binaries:

- `goal-rust` — operator CLI (account, asset, app, clerk, node, wallet, network subcommands)
- `kmd-rust` — Key Management Daemon
- `algokey-rust` — offline key tool
- `tealdbg-rust` — TEAL debugger

These must accept the same subcommands and flags as their Go counterparts for documented flows, and must interoperate bidirectionally (Rust CLI → Go daemon and Go CLI → Rust daemon).

## Operational Readiness

The node supports:

- archival nodes
- participation nodes
- relay nodes
- catchpoint sync
- snapshots
- protocol upgrades

**Logging model (decided in issue #1137):** algod-rust logs exclusively to
stdout via `tracing`/`tracing-subscriber` (configured once at process
startup in `bin/algod-rust/src/main.rs`, controlled by `RUST_LOG`) — it
does not implement go-algorand's file-based log-archival subsystem
(`logging.CreateGlobalLogger`/`ResolveLogPaths`, which writes a rotated
on-disk `node.log`). This is a deliberate, permanent design decision, not
an open gap: every deployment mechanism this repo ships for algod-rust
(`docker/docker-compose*.yml`, `ops/mixed-cluster*/`) already captures a
running node's full output via `docker logs`/stdout redirection rather
than reading an on-disk log file, matching the standard
containerized/systemd-supervised operational model (stdout logs collected
by the container runtime or init system, not rotated in-process). Adding
file-based log rotation would duplicate that existing log-capture path
for no operational benefit. Consequently, `config.json`'s `LogFileDir`/
`LogArchiveDir` fields are accepted and round-tripped (for compatibility
with go-algorand config files) but permanently ignored — see
`algo_config::Local::log_file_dir`/`log_archive_dir` in
`crates/node/algo-config/src/lib.rs` for the field-level disposition.

## Security and Reliability

The Rust node must:

- pass protocol conformance tests
- survive fuzz testing
- survive adversarial network conditions
- run long‑term without crashes or memory leaks

---

# 3. System Architecture Overview

The final system will consist of these primary subsystems:

- Networking Layer
- Consensus Engine
- Ledger Engine
- AVM Execution Engine
- Block Validation Engine
- Catchup / Sync Engine
- Storage Layer
- REST / RPC APIs

These components together form the full node runtime.

---

# 4. Major Subsystems

## Networking Layer

Handles peer-to-peer communication.

Responsibilities:

- peer discovery
- gossip message propagation
- block propagation
- transaction propagation
- peer reputation
- rate limiting
- DOS protection

---

## Consensus Engine

Implements the Algorand consensus protocol.

Responsibilities:

- committee selection (VRF)
- proposal validation
- vote aggregation
- fork resolution
- protocol upgrades

Consensus correctness is the **most critical property** of the system.

---

## Ledger Engine

Responsible for the state of the blockchain.

Responsibilities:

- account balances
- asset state
- application state
- rewards distribution
- participation state

Core operations include:

- apply_block
- validate_block
- apply_transaction_group
- update_state_root

Ledger results must match the reference implementation exactly.

---

## AVM Execution Engine

Implements the **Algorand Virtual Machine (TEAL)**.

Responsibilities:

- opcode execution
- contract state changes
- cost accounting
- deterministic evaluation

AVM behavior must remain **byte‑for‑byte compatible** with the reference implementation.

---

## Block Validation

Ensures blocks follow protocol rules.

Validation includes:

- transaction group correctness
- signature verification
- protocol rule enforcement
- AVM execution
- ledger updates

---

## Catchup and Fast Sync

Allows nodes to synchronize quickly.

Methods include:

- block-by-block sync
- catchpoints
- snapshot-based sync

Efficient catchup is critical for node usability.

---

## Storage Layer

Persistent blockchain state storage.

Data stored includes:

- blocks
- accounts
- assets
- applications
- participation state
- snapshots

Requirements:

- high write throughput
- efficient queries
- archival capability
- pruning support

---

## REST / RPC APIs

Expose node functionality externally.

Typical endpoints include:

- block queries
- account queries
- transaction submission
- transaction status
- node status
- metrics

API compatibility allows existing tooling to work with the Rust node.

---

## Operator Toolchain (CLI Ecosystem)

The Rust toolchain mirrors the user-facing surface of go-algorand. Binaries are tiered by how often a real operator/user invokes them.

### Tier 0 — Core daemons (drop-in mandatory)
- `algod-rust` — the node (this repo's existing binary; covered by Phases 0–7)
- `kmd-rust` — Key Management Daemon. Own REST API on its own port, SQLite-backed wallet store, mnemonic / Ed25519 / multisig / logicsig signing. Reference: `../go-algorand/daemon/kmd/`

### Tier 1 — Daily operator CLIs (drop-in mandatory)
- `goal-rust` — Primary operator CLI. Subcommand groups: `account`, `asset`, `app`, `clerk`, `node`, `wallet`, `network`, `kmd`, `protocol`. Talks to `algod` REST + `kmd` REST. Reference: `../go-algorand/cmd/goal/`
- `algokey-rust` — Offline key tool. Generate, sign (txn / arbitrary bytes), mnemonic ↔ key, multisig partial sigs. No daemon dependencies. Reference: `../go-algorand/cmd/algokey/`
- `tealdbg-rust` — TEAL debugger / DAP server for IDE integration. Drives the AVM interpreter step-by-step. Reference: `../go-algorand/cmd/tealdbg/`

### Tier 2 — Power-user / config / ops (best-effort)
- `algocfg`, `diagcfg`, `nodecfg` — config tooling
- `msgpacktool` — canonical msgpack inspect/encode
- `catchpointdump`, `catchupsrv` — catchpoint introspection / serving
- `algofix`, `algoh`, `carpenter` — config migration / host wrapper / log viewer

### Tier 3 — Internal release / test infra (not required for drop-in)
- `algons`, `algorelay`, `dispenser`, `dbgen`, `genesis`, `incorporate`, `loadgenerator`, `netdummy`, `netgoal`, `pingpong`, `updater`, `util`, `opdoc`, `buildtools`, `partitiontest_linter`

**Interop requirement.** Rust toolchain binaries must interoperate with their Go counterparts bidirectionally — Rust `goal` driving Go `kmd` + Go `algod`, Go `goal` driving Rust `kmd` + Rust `algod`, and all mixed permutations. This is what makes the toolchain drop-in rather than a parallel-but-isolated reimplementation.

---

# 5. Development Phases

## Phase 0 — Conformance Harness

Rust follower that consumes Go blocks and validates decoding and hashing.

Deliverables:

- block fixture capture
- canonical encoding
- conformance reporting

---

## Phase 1 — Stateless Block Validation

Add:

- transaction decoding
- signature verification
- protocol rule validation

---

## Phase 2 — Ledger Execution

Implement:

- account state transitions
- asset state updates
- reward calculations

Verify ledger roots against Go nodes.

---

## Phase 3 — AVM Execution

Implement:

- TEAL interpreter
- opcode execution
- contract state updates

---

## Phase 4 — Catchup and Sync

Add:

- fast synchronization
- catchpoints
- snapshots

Rust nodes can sync the entire chain.

---

## Phase 5 — Networking Integration

Replace REST ingestion with real P2P gossip.

Rust node becomes a **network observer node**.

---

## Phase 6 — Consensus Participation

Implement:

- VRF sortition
- vote generation
- proposal generation

Rust node becomes a **participation node**.

---

## Phase 7 — Production Hardening

Add:

- metrics
- observability
- fuzz testing
- performance optimization
- operational tooling

---

## Phase 8 — Operator Toolchain Parity

Deliver Rust equivalents of the user-facing go-algorand binaries (Tier 0 + Tier 1):

- `algokey-rust` — sequencing first (smallest surface, pure crypto, establishes the CLI crate pattern)
- `kmd-rust` — wallet daemon (REST API + SQLite key store)
- `goal-rust` — operator CLI (largest surface, decomposed by subcommand group; depends on algod REST + kmd REST)
- `tealdbg-rust` — TEAL debugger / DAP server

Acceptance:

- Each subcommand documented in `../go-algorand/cmd/<bin>/README.md` (or equivalent help text) has a Rust equivalent with the same flags + output shape.
- Cross-implementation interop tests pass: Rust CLI ↔ Go daemon and Go CLI ↔ Rust daemon for all documented flows.
- Tier 2 / Tier 3 binaries tracked as opportunistic follow-ups, not gating drop-in claim.

---

## Phase 9 — go-algorand Version-Upgrade Parity Sweeps

Ongoing maintenance phase, run whenever the pinned go-algorand reference version advances. Each sweep is its own epic (see `docs/epics/Epic-19-Go-Algorand-v4.6.0-Parity.md` for the first instance, `v4.5.1-stable` → `v4.6.0-stable`; `docs/epics/Epic-20-Go-Algorand-v4.7.0-Parity-And-P2P.md` for the second, `v4.6.0-stable` → `v4.7.0-stable`, also filed under its own `docs/PHASE10_PROPOSAL.md`; `docs/epics/Epic-21-Go-Algorand-v4.7.2-Parity.md` for the third, `v4.7.0-stable` → `v4.7.2-stable`, filed under `docs/PHASE11_PROPOSAL.md`; `docs/epics/Epic-22-Go-Algorand-v4.7.3-Parity.md` for the fourth, `v4.7.2-stable` → `v4.7.3-stable`, filed under `docs/PHASE12_PROPOSAL.md`; `docs/epics/Epic-23-Go-Algorand-v4.7.4-Parity.md` for the fifth, `v4.7.3-stable` → `v4.7.4-stable`, filed under `docs/PHASE13_PROPOSAL.md`; `docs/epics/Epic-24-Go-Algorand-v5.0.0-Parity.md` for the sixth, `v4.7.4-stable` → `v5.0.0-stable`, filed under `docs/PHASE14_PROPOSAL.md`; `docs/epics/Epic-28-Go-Algorand-v5.0.1-Parity.md` for the seventh, `v5.0.0-stable` → `v5.0.1-stable`, filed under `docs/PHASE18_PROPOSAL.md`; `docs/epics/Epic-29-Go-Algorand-v5.0.2-Parity.md` for the eighth, `v5.0.1-stable` → `v5.0.2-stable`, filed under `docs/PHASE19_PROPOSAL.md`; `docs/epics/Epic-30-Go-Algorand-v5.0.3-Parity.md` for the ninth, `v5.0.2-stable` → `v5.0.3-stable`, filed under `docs/PHASE20_PROPOSAL.md`): analyze every upstream change since the last pin, classify it (consensus-critical / api / avm / network / behavioral-other / not-applicable), open one issue per feature-level change, implement, and re-pin. See `docs/PHASE9_PROPOSAL.md`/`docs/PHASE10_PROPOSAL.md`/`docs/PHASE11_PROPOSAL.md`/`docs/PHASE12_PROPOSAL.md`/`docs/PHASE13_PROPOSAL.md`/`docs/PHASE14_PROPOSAL.md`/`docs/PHASE18_PROPOSAL.md`/`docs/PHASE19_PROPOSAL.md` and the `algod-version-upgrade` skill for the full process. Does not gate on or block Phase 7/8 — orthogonal maintenance work, can interleave with either.

The `v4.6.0-stable → v4.7.0-stable` sweep additionally closes algod-rust's previously-deliberately-scoped-out libp2p P2P transport gap (see Phase 5's WS-gossip-only delivery above): a full `rust-libp2p`-based host, Kademlia DHT peer discovery, gossipsub block/vote/tx propagation, and capability advertisement, offered alongside the existing WS-gossip network in a configurable hybrid mode.

The `v4.7.0-stable → v4.7.2-stable` sweep is a small, security/bounds-check-focused patch release with no consensus version bump: a new group-level pre-signature-verification transaction screen, codec-level required-field decode enforcement, a defense-in-depth state-proof TreeDepth guard, and a msgpack decode nesting-depth cap. Complete — see `docs/PHASE11_VALIDATION.md` for the evidence map.

The `v4.7.2-stable → v4.7.3-stable` sweep is a small, security/robustness-focused patch release with no consensus version bump: a tightened anti-zip-bomb gossip decompression bound, and a Go-specific panic-recovery hardening pass whose Rust-equivalent parity work is an audit-and-fix pass over algod-rust's own block-evaluation pipeline. Complete — see `docs/PHASE12_VALIDATION.md` for the evidence map.

The `v4.7.3-stable → v4.7.4-stable` sweep is a small, safety/durability-focused patch release with no consensus version bump: go-algorand's early block-proposal screen now cryptographically recomputes each transaction group's ID (rather than only checking group boundaries) and enforces a max-group-size bound before accepting/relaying a proposal. algod-rust's deep validation path already performed this strong check, but its early pre-acceptance proposal screen did not. Complete — see `docs/PHASE13_VALIDATION.md` for the evidence map.

The `v4.7.4-stable → v5.0.0-stable` sweep is a consensus-upgrade release (V41 → V42): native post-quantum (Falcon-1024) account signatures, big-transaction size pricing (per-byte fee surcharge, larger notes/args/program-pages/LogicSigs), AVM v13 (poseidon2, app_params_set, foreign-box opcodes, variable-length branches, auto-salted LogicSig addresses), a new `SelectF128` 128-bit-software-float sortition/committee-selection algorithm (the epic's highest consensus risk, live-verified via a 30-round mixed-cluster soak), a new `GET /v2/node/peers` endpoint, and removal of the `dryrun` REST endpoint. Complete — see `docs/PHASE14_VALIDATION.md` for the evidence map.

The `v5.0.0-stable → v5.0.1-stable` sweep is a small security/safety patch release with no consensus version bump: the state proof verifier now pins Merkle proofs to the protocol-fixed hash algorithm and rejects wrong-sized proof-path elements instead of silently zero-padding/truncating them. See `docs/PHASE18_PROPOSAL.md` and epic issue [#1537](https://github.com/xarmian/algod-rust/issues/1537).

The `v5.0.1-stable → v5.0.2-stable` sweep is a small safety/durability patch release with no consensus version bump: three agreement-layer hardening changes against untrusted network input — a stateless bound check rejecting any vote/bundle/proposal step above `down`, isolating bundle-verification crypto contexts to be round-scoped only (never keyed by a bundle's own unauthenticated claimed period), and removing the `cert`-step exemption from bundle freshness checking so stale cert bundles are discarded like any other bundle. See `docs/PHASE19_PROPOSAL.md` and epic issue [#1547](https://github.com/xarmian/algod-rust/issues/1547).

The `v5.0.2-stable → v5.0.3-stable` sweep is a one-change patch release: the IANA root KSK-2024 (key tag 38696) trust anchor is added to go-algorand's DNSSEC root anchor set ahead of the root key rollover. algod-rust delegates DNSSEC validation to `hickory-resolver`, whose built-in anchors already include KSK-2024, so the work is proving and guarding that parity. See `docs/PHASE20_PROPOSAL.md` and epic issue [#1864](https://github.com/xarmian/algod-rust/issues/1864).

The `v5.0.3-stable → v5.0.5-stable` sweep ships consensus version v43 (`CloseRequiresBaseMinBalance`: closing an account now requires its minimum balance to be exactly the base, closing a hole left by AppSizeUpdates size-sponsors), a generate-only (pool/assembly/simulation) close-out guard, and zstd decode support for agreement crash-recovery snapshots. See `docs/PHASE22_PROPOSAL.md` and epic issue [#2025](https://github.com/xarmian/algod-rust/issues/2025).

The `v5.0.5-stable → v5.0.5-stable` sweep (Phase 24) is a one-change hardening release with no protocol upgrade: a generate-only check that each transaction a node assembles into a block decodes back (`SignedTxnInBlock.GetEncodedLength(decode)`). See `docs/PHASE24_PROPOSAL.md` and epic issue [#2308](https://github.com/xarmian/algod-rust/issues/2308).

The TEAL corpus parity check (Phase 25) proves algod-rust's TEAL disassembler and assembler byte-identical to go-algorand's (`Disassemble`, `AssembleString`, source maps, errors, warnings and the `/v2/teal/*` handlers) on every distinct program and original source of the public [ARC56Registry](https://github.com/scholtz/ARC56Registry), and keeps proving it nightly: `.github/workflows/teal-corpus-parity.yml` is green only on zero mismatches, panics and timeouts in the `disassemble`, `reassemble` and `source` stages (and the REST sample). It introduces no protocol change and no divergence. See `docs/PHASE25_VALIDATION.md`, `docs/TEAL_CORPUS_PARITY.md` and epic issue [#2364](https://github.com/xarmian/algod-rust/issues/2364).

---

## Phase 15 — Licensing and Legal-Framework Compliance

Brings algod-rust into full compliance with the legal framework it operates under. go-algorand's node software is AGPL-3.0-or-later with section 7e Additional Terms, and its `COPYING_FAQ` states that reimplementing the node/APIs/consensus automatically produces an AGPL-licensed work — which is exactly what algod-rust is. The project-owner decisions this phase implements: algod-rust as a whole is classified as a **modified work based on go-algorand under AGPL-3.0-or-later** (preserving the inherited section 7e trademark terms); **MIT is preferred wherever legally possible** for files not derived from AGPL material; the legal entity for all algod-rust copyright/attribution statements is **`Algod DAO`**. Scope: full per-file AGPL/MIT/third-party audit, repo-level `COPYING`/`LICENSE-MIT`, per-file modified-work headers with SPDX identifiers, `Cargo.toml` license metadata, `docs/LICENSING.md` (AGPL section 13 network-source obligation, trademark posture, patent rationale, third-party attributions such as gnark-crypto's Apache-2.0 poseidon2), and updates to `CLAUDE.md`/`.claude/skills/*` so future files get correct headers by default. Complete — 637 source/config files headered as pure insertions across three sweeps, `Cargo.toml` license metadata on all 27 crates, a CI license-header-presence check plus a `cargo-deny` dependency-license gate, and an in-node AGPL section 13 source-availability pointer (`X-Algod-Rust-Source` response header + startup banner). See `docs/PHASE15_VALIDATION.md` for the evidence map, `docs/PHASE15_PROPOSAL.md`, `docs/epics/Epic-25-Licensing-Compliance.md`, and epic issue [#732](https://github.com/xarmian/algod-rust/issues/732).

---

## Phase 16 — Node Configuration and Consensus-Parameter Parity

Audited algod-rust's node-configuration surface and consensus-parameter struct against go-algorand's, field by field, and closed every real divergence found — unlike phases 9–14, which only tracked *version-delta* parity (what changed between two pins) and had no reason to catch a gap present since the original phase 0–3 port. Headline findings at the start of the phase: algod-rust had no `config.json` ingestion mechanism at all (go-algorand's ~97 real `Local` fields were ~9 matching, ~20 different, ~10 not-applicable, and ~58 with no equivalent); 23 consensus-parameter fields were absent from `consensus.rs` (8 self-documented as skipped, 15 silently missing — several were historical-replay-correctness risks, i.e. bugfix-activation flags that must be version-gated rather than applied unconditionally); and no custom consensus.json load/merge/save mechanism existed, even though a real go-algorand-authored one already sat unused in the repo (`docker/config/vfuture-consensus.json`). Complete — 30 sub-issues closed (12 originally scoped plus 18 follow-ups filed as gaps surfaced, none disposed as unreachable/deferred): a full `config.json` loading/migration mechanism (`config.Local` equivalent) with per-area field parity across networking, storage, REST/API, catchup/sync, agreement, and telemetry/metrics; a custom consensus.json load/merge/save mechanism threaded through every `consensus_params_for_version` call site and live-verified over the wire; all 23 previously-missing `ConsensusParams` fields, including a from-scratch independent state-proof voter-set formation/verification implementation; and a fully wired transaction-sync loop plus automatic catchpoint generation, both with go-algorand-matching wire/file-format fidelity and graceful-shutdown/atomicity guarantees. See `docs/PHASE16_VALIDATION.md` for the evidence map, `docs/PHASE16_PROPOSAL.md`, `docs/epics/Epic-26-Configuration-Consensus-Parity.md`, and epic issue [#745](https://github.com/xarmian/algod-rust/issues/745).

---

# 6. Project Success Criteria

The project succeeds when:

### Consensus Compatibility

Rust nodes agree with Go nodes on:

- block validation
- ledger roots
- state transitions

### Network Participation

Rust nodes can:

- sync mainnet
- participate in consensus
- produce valid blocks

### Reliability

Nodes run continuously for long periods without failure.

### Performance

Performance is:

- comparable or better than Go implementation
- memory efficient
- stable under network load

---

# 7. Non‑Goals

The project does **not** attempt to:

- redesign the Algorand protocol
- modify consensus rules
- introduce incompatible APIs
- create a new blockchain

The goal is strict **protocol compatibility**.

Strict compatibility is about the wire, the ledger and consensus — not
about being a line-by-line translation. Where algod-rust deliberately
differs in *how* something is implemented, built or configured (for
example the pure-Rust Falcon-1024 port, `DIV-001`), the difference is
recorded in `docs/DIVERGENCES.md` with a stable id, source markers, and
the evidence that proves the wire/consensus result is unchanged; parity
sweeps treat those entries as intended.

---

# 8. Long‑Term Opportunities

After the Rust node is stable, additional improvements become possible:

- parallel transaction execution
- improved storage engines
- WASM execution engines
- more efficient catchup
- improved relay architecture

---

# 9. Project Risks

Major risks include:

- consensus incompatibility
- encoding mismatches
- AVM behavioral differences
- protocol edge cases

Mitigation strategies:

- strong conformance harness
- differential testing vs Go
- replay testing against historical blocks

---

# 10. Estimated Timeline

A realistic timeline for a small team:

Phase 0 — 2–3 months  
Phase 1 — 3–4 months  
Phase 2 — 4–6 months  
Phase 3 — 3–4 months  
Phase 4 — 2–3 months  
Phase 5 — 4–6 months  
Phase 6 — 3–4 months  
Phase 7 Hardening — 3–6 months  
Phase 8 Toolchain Parity — 4–6 months (some work parallelizable with Phase 7)

Estimated total:

**2.5–3.5 years**

---

# Final Definition of Done

Algod-Rust is complete when:

- Rust nodes run on **Algorand mainnet**
- They **participate in consensus**
- They **produce valid blocks**
- They **maintain identical ledger state**
- They run **reliably in production**
- The Rust **operator toolchain** (`goal-rust`, `kmd-rust`, `algokey-rust`, `tealdbg-rust`) is at functional parity with the Go equivalents and **interoperates bidirectionally** with go-algorand binaries

At that point the ecosystem benefits from **two independent end-to-end stacks** — node and operator toolchain — increasing decentralization, resilience, and operator choice.

The `v5.0.5-stable → v5.1.1-stable` sweep (Phase 26) is the first minor release since 5.0 and has no protocol upgrade: post-quantum account schemes (Falcon-512, salted keys, `ed`, `ls`), AVM v14 (`mldsa_verify`, `bmodexp`, length-based costs), `RequireLogicSigArgAccess`, grouped heartbeats, agreement/network/DNSSEC hardening — all new consensus rules `vFuture`-gated. It also re-maps 3,397 Go tests (294 added, 91 removed, 234 body-changed). See `docs/PHASE26_PROPOSAL.md` and epic issue [#2559](https://github.com/xarmian/algod-rust/issues/2559).

The `v5.1.1-stable → v5.1.2-stable` sweep (Phase 27) is a hardening release with no protocol upgrade: ML-DSA native accounts (`m4`/`m6`/`m8`, `vFuture`-only), required state-proof msgp fields, a proposal payset inner-txn nesting cap, agreement restart/shutdown fixes, pool recompute deferral, and many hostile-peer limits across the websocket network, rpcs and libp2p (DHT address filter, one gossip setup per peer). It re-maps 3,463 Go tests (66 added, 14 moved, 93 body-changed). Complete. See `docs/PHASE27_PROPOSAL.md`, `docs/PHASE27_VALIDATION.md` and epic issue [#2798](https://github.com/xarmian/algod-rust/issues/2798).
