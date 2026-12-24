# Intended divergences from go-algorand

algod-rust's premise is byte-level, behaviour-level parity with go-algorand
at the pinned reference version. This file is the **single register of the
places where algod-rust deliberately differs** from go-algorand — in how it
is built, implemented or configured — while staying wire- and
consensus-compatible. It exists for three readers:

1. **Parity sweeps, version-upgrade passes and Phase 17 test-parity audits**
   (human or AI): a difference listed here is *intended*. Do not file it as
   a bug, do not "fix" it back to the go-algorand shape, and do not classify
   its tests as gaps. If an upstream change touches an area listed here,
   re-verify the entry's "How parity is proven" evidence instead.
2. **algod-rust developers** adding a new deliberate difference: add a row
   and a section here **in the same PR**, put a `DIVERGENCE DIV-NNN: <why>`
   marker comment at every code site that embodies it, and keep
   `python3 scripts/check_divergences.py` green (it runs in CI and
   `make lint`).
3. **go-algorand maintainers**: each `### DIV-NNN` section below is written
   so that you can see exactly what changed relative to your tree, what
   stayed identical, which test proves it, and how you could port it if you
   like it.

## Rules

- **Scope.** A divergence is any place where algod-rust, *on purpose*, is
  not a straight translation of go-algorand: a different implementation of
  the same algorithm, an algod-rust-only configuration field, a different
  build/dependency choice with observable consequences, a deliberately
  different operational default. Bugs, not-yet-ported features and
  out-of-scope subsystems are **not** divergences — those are tracked as
  issues and in `docs/PHASE17_TEST_PARITY.md`.
- **Wire and consensus compatibility is not negotiable.** A divergence must
  not change what goes on the wire, what a block hashes to, or what a
  transaction/program evaluates to. The "Wire / consensus impact" column
  must say `none` and the section must say how that is proven.
- **IDs** are `DIV-001`, `DIV-002`, … allocated sequentially and never
  reused. A row may be added as `reserved` before the code lands.
- **Status** is one of `reserved` (id allocated, nothing landed),
  `in-progress` (partially landed), `landed`, `retired` (no longer differs, no marker needed;
  keep the row for history).
- **Marker grammar.** `DIVERGENCE DIV-NNN: <one line>` inside any comment
  (`//`, `///`, `#`, `/* */`, …). `grep -rn "DIVERGENCE DIV-"` lists every
  site. `scripts/check_divergences.py` asserts that every marker has a
  register entry, every non-`reserved` entry has at least one marker, ids are
  sequential, and every marker has a description.
- **Each section** answers, for a go-algorand reader: what changed, what is
  identical, why, how parity is proven (tests, fixtures, CI jobs), how to
  switch back (if there is a switch), and how to port it to go-algorand.

## Register

| ID | Title | Area | Status | Since | Wire / consensus impact | algod-rust files | Upstream files | Proof |
|---|---|---|---|---|---|---|---|---|
| DIV-001 | Falcon-1024 `det1024` implemented in pure Rust; vendored C kept as a runtime-selectable backend (`config.json` `FalconBackend`) | crypto / state proofs / PQ accounts / AVM `falcon_verify` | landed | 2026-10-14 | none (bit-identical keys, signatures, verify decisions, CT conversion) | `crates/core/algo-falcon/`, `crates/node/algo-config/src/lib.rs` (`FalconBackend`), `bin/algod-rust/src/commands/node.rs`, `crates/tools/algokey-rust` | `crypto/falconWrapper.go`, module `github.com/algorand/falcon` v0.2.0 (`falcon.go`, `deterministic1024.c`, `deterministic512.c`, Pornin's reference C) | Go-generated vector corpus diffed in CI, per-function differential tests vs the vendored C, fuzz target (epic #1926) |
| DIV-002 | `goal node pendingtxns` prints each pending transaction in the REST API's JSON form instead of Go's `encoding/json` dump of its decoded `SignedTxn` structs | goal-rust CLI output | landed | 2026-10-17 | none (client-side formatting of data the node already serves) | `crates/tools/goal-rust/src/cmd/node.rs` (`format_pending_txns`) | `cmd/goal/node.go` (`pendingTxnsCmd`), `libgoal/libgoal.go` (`GetParsedPendingTransactions`) | unit test of the exact text for the empty and non-empty pool, mock-node end-to-end test |
| DIV-003 | `algo-abi` rejects ABI types whose encoded head size overflows `usize` at parse time, and caps zero-size array element expansion in `decode` | ABI type parsing / decoding (REST `abi:` box names, goal CLI) | landed | 2026-10-24 | none (no such type can be encoded; valid ARC-4 vectors byte-identical) | `crates/core/algo-abi/src/lib.rs` (`check_static_size`, `MAX_ZERO_SIZE_ELEMS`) | `github.com/algorand/avm-abi` `abi/abi_type.go` (`TypeOf`, `GetEncodedSize`), `abi/abi_encode.go` | `algo-abi` unit tests (overflow/huge-array/zero-size cases) plus the unchanged ARC-4 vector suite (#2057) |
| DIV-004 | (retired) Map-form-only decoders of non-wire forms: the agreement codec's authenticated-form decoders and algokey's PQ key-file reader read only the map form, go also reads a struct sent as an array | none: every reader follows go v5.1.1 (map only; the array form only under go-codec's reflection decode) | retired | 2026-10-24 (narrowed 2026-11-18 by #2424, 2026-11-21 by #2426; retired 2026-11-21 by #2521) | none | none (the authenticated-form decoders were deleted; `crates/tools/algokey-rust/src/commands/pq/key.rs` reads the key file through `rmp_decode::struct_keys`) | `data/transactions/msgp_gen.go` (`SignedTxn.UnmarshalMsgWithState` struct-from-array branch), `cmd/algokey/msgp_gen.go` (`pqSigningMaterial`), algorand/msgp `msgp/read_bytes.go` | `docs/BYTES_DECODE_PARITY.md` "Issue #2065: final disposition", "Issue #2424", "Issue #2426", "Issue #2521"; `strict_unknown_fields_go_parity` (go v5.1.1 array-form rows of every wire entry point, all rejections, 100000-case fuzz); the `algokey` strict-decode fixture set (`the_key_file_decoder_matches_go_on_every_mutated_file`) |
| DIV-005 | `algokey keyreg` and the `--network` presets accept `voimain` (Voi mainnet) and `aramidmain` (Aramid mainnet), networks absent from go-algorand's `validNetworks` map | network presets / algokey genesis-hash table | landed | 2026-10-25 | none (additive preset; the four go networks resolve exactly as before) | `crates/core/algo-types/src/networks.rs`, `bin/algod-rust/src/commands/network_common.rs` | `cmd/algokey/keyreg.go` (`validNetworks`) | genesis-hash pin tests (`networks_parity`, `genesis_test::test_voimain_genesis_hash_matches_fixture`) against the live Voi `/genesis` and `/versions` (epic #2068, #2069, #2070) |
| DIV-006 | A network preset's bundled `consensus.json` (aramidmain) contributes only protocol versions the binary does not already define; go loads every entry of a `consensus.json` wholesale | `--network aramidmain` consensus table | landed | 2026-10-25 | none (the aramidmain chain only ever uses `aramidmain-v1.0/1..4`, which are loaded exactly as go loads them; the file's stale copies of `future`/`v7`..`v12`/spec-URL protocols are never used by that chain) | `crates/core/algo-types/src/consensus.rs` (`preload_consensus_protocols_with_bundle`), `bin/algod-rust/src/commands/network_common.rs` | `config/config.go` (`PreloadConfigurableConsensusProtocols`), `config/consensus.go` (`ConsensusProtocols.Merge`) | `aramidmain_consensus_test.rs` (`custom_protocols_merge_like_go`, `custom_protocols_equal_what_go_loads`, `bundle_adds_only_unknown_protocols`, `data_dir_file_overrides_bundle`) and the live aramidmain catchup + follow (#2070) |
| DIV-007 | `simulate` serves a past `Request.Round` only from undo data held in memory for at most the last 320 rounds and at most a 16 MiB budget (whichever is fewer rounds), which starts empty at every node start; go serves back to its tracker `dbRound` (about `MaxAcctLookback` behind the latest round) at once after a restart | simulate (`POST /v2/transactions/simulate` with `round`) | landed | 2026-10-31 | none (affects only whether a simulate request with a past round is served; no block, state or consensus path) | `crates/core/algo-ledger/src/undo_journal.rs` (`UndoJournal`), `crates/core/algo-ledger/src/simulation/mod.rs` (`Simulator::rewind`), `crates/core/algo-ledger/src/sqlite.rs` (`undo_note_*`) | `ledger/simulation/simulator.go` (`Simulate`, `simulatorLedger.start`), `ledger/acctupdates.go` (`RoundOffsetError`) | `simulate_past_round_oracle_test.rs` (go oracle: rounds 1, 2 and the latest on a rewards-accruing chain), `simulate_past_round_test.rs` (state, window edge, header rewards state incl. a recalculation round), `undo_journal` unit tests, `simulation_gaps_test.rs` (store without undo data); the latest-round path stays proven by the #2118 go oracle (`simulation_rewards_oracle_test.rs`) |
| DIV-008 | The ledger checkpoints the tracker WAL (PASSIVE, `main` only) every time it opens a `ReadSnapshot`, under the ledger lock, and sets `journal_size_limit` (64 MiB on the tracker, 32 MiB on the block archive file) on the connections that write those WALs so a long read pin leaves no peak-size WAL file behind; go has no long-lived read snapshot and sets no limit | ledger SQLite WAL maintenance (pool evaluator snapshot) | landed | 2026-11-02 | none (a checkpoint only copies committed pages from the WAL into the database file, `journal_size_limit` only truncates the WAL file after a restart; durability settings unchanged) | `crates/core/algo-ledger/src/sqlite.rs` (`SqliteLedger::open_read_snapshot`, `checkpoint_tracker_wal_for_snapshot`, `DEFAULT_TRACKER_WAL_SIZE_LIMIT`, `SqliteLedger::set_tracker_wal_size_limit`, `open_ledger_connection_with_sync_mode`), `crates/core/algo-ledger/src/follow_timing.rs` (metrics) | `util/db/dbutil.go` (`_journal_mode=wal`, default `wal_autocheckpoint`) | `wal_overlapping_reader_test.rs` (WAL bound, foreign-reader limit, 40 randomized kills, cost benchmark), live betanet follow, replay-corpus final-state equality (#2166); `sqlite::tests::the_tracker_wal_file_returns_to_its_limit_after_a_pinning_export_snapshot_ends`, `opening_a_file_backed_ledger_sets_the_default_tracker_wal_size_limit`, `a_negative_tracker_wal_size_limit_is_rejected` (#2206) |
| DIV-009 | A block's archive rows (`put_block` / `put_block_cert`) are buffered during the block span and committed to the block file on a second connection BEFORE the tracker transaction commits (go: blockdb commit, then trackers lag); a ledger crash leaves the archive at most one block ahead of the tracker | ledger SQLite commit order (`commit_block`) | landed | 2026-11-02 | none (same files, schema and rows; the archive rows become durable one commit earlier, durability settings unchanged) | `crates/core/algo-ledger/src/sqlite.rs` (`PendingArchive`, `SqliteLedger::flush_pending_archive`, `reconcile_orphans`, `begin_block`, `put_block`, `put_block_cert`, `forget_before`, `open_split`), `crates/core/algo-ledger/src/read_pool.rs` (`ArchiveInflight`, `in_flight`) | `ledger/ledger.go` (`AddValidatedBlock`: `blockQ.putBlock` before `trackers.newBlock`), `ledger/tracker.go` (`loadFromDisk`) | `wal_overlapping_reader_test.rs` (failpoint crash at every commit step in both write orders, randomized hard kills, abort/sync-ahead/savepoint tests, cost benchmark) (#2209) |
| DIV-010 | The catchup pass's fetch window is `CatchupParallelBlocks + min(CatchupParallelBlocks, 32)` rounds ahead of the apply cursor (in flight plus fetched and waiting; `1` stays 1, deliberately no prefetch for the serial setting) with at most `CatchupParallelBlocks` fetches in flight, and once a round's fetch has finally failed new claims are bounded by the apply cursor plus the started workers (rounds already claimed stay claimed); go's window holds `limitedParallelRequests` rounds in total | block catchup / replay scheduling (`CatchupService::sync_pass_core`) | landed | 2026-11-07 | none (the same blocks are fetched, authenticated and applied in round order; only how many fetched blocks may wait for an earlier slow round differs) | `crates/core/algo-ledger/src/catchup_service.rs` (`FETCH_AHEAD_MAX_EXTRA`, `fetch_window`, `sync_pass_core`) | `catchup/service.go` (`pipelinedFetch`, `limitedParallelRequests`, `fetchAndWrite`) | `catchup_service` tests (`a_slow_round_does_not_idle_the_other_workers`, `sync_range_fetch_window_never_exceeds_the_parallel_budget`, `at_the_tip_only_rounds_within_the_lookback_keep_probing`, `past_the_tip_no_round_beyond_the_cursor_plus_the_workers_is_requested`, `the_tip_gate_claims_exactly_up_to_the_limit_however_many_workers_race`, `the_fetch_window_is_exact_for_one_worker_and_capped_for_many`), live betanet replay with the block-hash gate (PR #2236, evidence in the entry) |
| DIV-011 | While a catchup pass applies many blocks in a row (8 consecutive blocks of one pass, never at the tip), the tracker SQLite connection runs at `synchronous=NORMAL` instead of the configured `LedgerSynchronousMode` `FULL`/`EXTRA`; the block archive keeps the configured level, and the mode is restored (with a PASSIVE checkpoint) when the pass ends; and (step 2) the blocks' archive rows are staged in the tracker (`algod_rust_staged_archive`, written in the block's own tracker transaction) and moved to the block file in one transaction every 64 blocks, at the end of the bulk apply, before any archive write outside a block span and at the next open | durability of the tracker during catchup / replay (`SqliteLedger::set_bulk_apply`, `stage_pending_archive`, `drain_staged_archive`, `recover_staged_archive`, `CatchupService::sync_pass_core`) | landed | 2026-11-13 | none (same blocks, same state, same bytes; only which committed tracker rows survive a POWER loss during the bulk apply differs: a suffix may be lost, never the archive) | `crates/core/algo-ledger/src/sqlite.rs` (`set_bulk_apply`, `effective_tracker_synchronous`), `crates/core/algo-ledger/src/catchup_service.rs` (`BulkApplyGuard`, `BULK_APPLY_AFTER`), `crates/core/algo-ledger/src/agreement_bridge.rs` | `ledger/blockqueue.go` (`syncer`: blocks written in group commits), `ledger/tracker.go` / `ledger/acctupdates.go` (`commitSyncer`: tracker flushed in the background, many rounds per transaction), `config/localTemplate.go` (`LedgerSynchronousMode`, `AccountsRebuildSynchronousMode`) | `crates/core/algo-ledger/tests/bulk_apply_sync_test.rs` (pragma levels, a tracker lagging the archive by 1, 2, 7, 40 and 59 blocks reopens and resumes to the uninterrupted state), `catchup_service` tests (`a_long_pass_turns_bulk_apply_on_after_eight_blocks_and_off_at_the_end`, `a_short_pass_never_turns_bulk_apply_on`), `wal_overlapping_reader_test` (DIV-009 crash order unchanged), replay-corpus final-state gate |
| DIV-012 | The ledger SQLite connection runs with `PRAGMA temp_store=MEMORY`: the statement and sub-journals of SAVEPOINTs and temporary b-trees stay in memory instead of spilling to (deleted) temp files once they pass 64 KiB | local storage engine (`SqliteLedger::init`) | landed | 2026-11-14 | none (same blocks, same state, same bytes; only where SQLite keeps rollback data inside one open transaction differs) | `crates/core/algo-ledger/src/sqlite.rs` (`init`, `temp_store_mode`) | go-algorand uses go-sqlite3 with the SQLite default temp store (`util/db/dbutil.go` `makeAccessorImpl`: only `_journal_mode`, `_synchronous`, `_busy_timeout`, `_secure_delete`) | `crates/core/algo-ledger/tests/temp_store_test.rs`, replay-corpus final-state gate |

## Entries

### DIV-001 — Falcon-1024 `det1024` in pure Rust, C kept as a selectable backend

**Status:** landed — the pure-Rust backend is the default since Phase 21
stage 11 (#1937); epic
[#1926](https://github.com/xarmian/algod-rust/issues/1926),
`docs/PHASE21_PROPOSAL.md`. Long-form engineering notes:
`docs/falcon/FALCON_RUST_PORT.md`.

**What go-algorand does.** `crypto/falconWrapper.go` wraps the Go module
`github.com/algorand/falcon` v0.2.0, which is Thomas Pornin's reference
Falcon C implementation plus Algorand's deterministic `det1024` layer
(`deterministic1024.c` / `deterministic512.c`: seed-derived keygen via SHAKE256, deterministic signing
with a 1-byte salt version instead of a 40-byte random salt, header `0xBA`
for compressed and `0xDA` for CT signatures, `FALCON_FPEMU=1` emulated
floating point; `FALCON_KG_CHACHA20` is left disabled so key generation
samples directly from SHAKE256). The C is called through cgo.

**What algod-rust does instead.** The same `det1024` algorithm is
implemented in Rust (`crates/core/algo-falcon/src/rs/`), module for module
after the C files (`shake.c`, `codec.c`, `fpr.h/.c`, `fft.c`, `vrfy.c`,
`common.c`, `rng.c`, `sign.c`, `keygen.c`, `falcon.c`, `deterministic1024.c`, `deterministic512.c`).
The vendored C stays in the crate behind the cargo feature `c-backend`
(default on) and is selectable at runtime through the algod-rust-only
`config.json` field `FalconBackend` (`"rust"`, the default, or `"c"`), the
first configuration key that has no go-algorand counterpart.

**What is identical.** Every byte: public/private key encoding, the
compressed and CT signature encodings, the salt-version scheme, the accept
and reject decisions (including every malformed-input rejection) and the
numeric error codes. Floating point uses native IEEE-754 binary64 for
`+ - * / sqrt` (which Falcon's emulated FP is designed to match bit for bit)
and the C library's own 64-bit fixed-point `fpr_expm_p63` (the one routine
whose native-double variant is *not* bit-identical).

**Why.** Remove the only non-Rust code from the consensus path (no C
toolchain or cgo-equivalent needed to build a node), make the signing path
faster than emulated-FP C, and give the port a permanent oracle.

**How parity is proven.** (1) A vector corpus
(`crates/core/algo-falcon/tests/fixtures/falcon/vectors.jsonl`: seeds →
keys, messages → compressed + CT signatures, negative cases, and
go-algorand's own hard-coded `falcon_verify` vector) generated by a Go tool
that links go-algorand's `crypto` package (`tools/falcon-vector-capture`),
regenerated and `git diff --exit-code`-ed in CI; the same corpus is
reproduced byte-for-byte by the vendored C and by the Rust port. (2)
Per-function differential tests of every ported module against the C
internals (feature `c-internals-test`). (3) A differential fuzz target for
`falcon_verify`. (4) The existing go-algorand-ported unit tests run under
both backends. (5) An adversarial differential hunt of the floating-point
layer (`crates/core/algo-falcon/src/rs/fpr_adversarial.rs`, issue #2016)
proves every operation is bit-identical to the `FALCON_FPEMU` C on normal
finite operands, records the operand tuples where the two legitimately differ
(underflow flush-to-zero, subnormal/non-finite operands, overflow without an
infinity, the sign of zero for `fpr_div(0, negative)` and `fpr_half(-0)`) in
`tests/fixtures/falcon/fpr_divergences.jsonl`, and a domain tracker shows
keygen and signing never reach them
(`docs/falcon/FALCON_RUST_PORT.md`).

Falcon-512 (`det512`, go `github.com/algorand/falcon` v0.2.0, the `f5`
signature scheme, #2546) has both backends since #2633: the vendored C is
falcon v0.2.0 (`deterministic1024.c`, `deterministic512.c`), and `FalconBackend`
selects the backend for `f5` like for Falcon-1024. Parity is proven by
`crates/core/algo-falcon/tests/fixtures/falcon/vectors512.jsonl`, generated by
`tools/falcon-vector-capture` from go's `crypto.GenerateFalcon512Signer` (keys
from seeds, signatures, verify verdicts, CT form and salt version), replayed on
both backends and diffed in CI like `vectors.jsonl`, and by the Rust-vs-C
differential tests `tests/backend_parity512.rs` and (feature
`c-internals-test`) `rs::det512::tests::matches_the_vendored_c_module_by_module`.

**How to switch back.** `"FalconBackend": "c"` in `config.json`
(requires a build with the default `c-backend` feature). `algokey-rust
--falcon-backend c`.

**How go-algorand could port it.** The Rust modules keep the C function
names and structure, so a Go port can be reviewed side by side against
`github.com/algorand/falcon`'s C. The corpus is the acceptance test; the
one trap is floating point: Go's `float64` is strict IEEE-754 for
`+ - * / sqrt` (no FMA contraction on amd64/arm64 when written as separate
statements), `math.Sqrt` is correctly rounded, and `expm_p63` must be the
fixed-point integer version. See `docs/falcon/FALCON_RUST_PORT.md` once it
lands.

### DIV-002 — `goal node pendingtxns` prints the REST JSON form of each transaction

**Status:** landed (#1992).

**What go-algorand does.** `goal node pendingtxns` fetches
`/v2/transactions/pending?format=msgpack`, decodes the response into Go
`transactions.SignedTxn` structs and prints each one with
`json.MarshalIndent(txn, "", "    ")`. Those structs carry only `codec:` tags,
so `encoding/json` falls back to the Go field names (`Sig`, `Msig`, `Txn`,
`Type`, `Header`, ...) and renders byte arrays and addresses according to
each type's `MarshalText` / array rules. The shape is an accident of the Go
struct layout rather than a documented format.

**What algod-rust does instead.** It fetches and decodes the answer as go
does (`format=msgpack&max=N`, go-codec's msgpack decode into
`PendingTransactions`, issue #2489), then prints each entry of
`top-transactions` in the REST API's JSON form (`format=json`: lowercase
canonical keys such as `txn`, `sig`, `type`), indented with the same four
spaces. The header line (`Pending Transactions (Truncated max=N, Total in
pool=M): `) and the `None` line for an empty pool are byte-identical to go.

**What is identical.** The header, the empty-pool text, the `-m/--maxPendingTxn`
flag and its semantics, the 4-space indentation, one document per
transaction, error messages and exit codes.

**Why.** Reproducing `encoding/json` over Go's struct layout would mean
re-implementing the Go field-name and `MarshalText` rules for every
transaction type to print data the node already serves in a documented,
stable JSON form that other tooling (the SDKs, `goal clerk inspect`) uses.

**How parity is proven.** Not applicable to the transaction bodies (that is
the divergence); `format_pending_txns` has unit tests for the header, the
empty-pool text and the indentation, `node_ops_e2e.rs` runs the command
against a mock node, and `goal_algod_reads_e2e.rs` holds go's output for an
empty pool and every failure of the request and of the decode.

**How to switch back.** There is no switch; the command line is unchanged.

**How go-algorand could port it.** Print `GetRawPendingTransactions` with
`format=json` instead of decoding to structs, if a stable JSON form is
preferred over the struct dump.

### DIV-003 — `algo-abi` bounds oversized ABI types and zero-size expansion

**Status:** landed (#2057, audit FIND-ba9c86e5-03).

**What go-algorand does.** `avm-abi` computes static type sizes with plain
`int` arithmetic and expands `[N]T` arrays during decode without bounding the
work by the input length, so `uint64[65535][65535][65535][65535][65535]`
wraps silently and nested zero-size arrays can expand without limit.

**What algod-rust does instead.** `AbiType::byte_len`/`head_len` use checked
arithmetic; `type_of` returns an error for any type whose head size overflows
`usize`; `decode` checks the minimum encoded size before expanding an array
and caps the total number of zero-byte array elements expanded per call at
1,048,576 (2^20, aggregate across the call).

**What is identical.** Every type with a representable size parses, encodes
and decodes byte-for-byte as before, except values that contain more than
2^20 zero-byte array elements in total (e.g. `()[65535][65535]`), which are
rejected; error behaviour for malformed data is otherwise unchanged apart
from earlier detection. Overflow boundaries assume a 64-bit `usize`.

**Why.** Closes a REST/CLI-reachable panic (debug) / wrap (release) and
allocation amplification. Not consensus-affecting.

**How parity is proven.** The whole existing `algo-abi` ARC-4 vector suite is
unchanged and green; new unit tests cover the rejected cases and the boundary
(`uint8[65535]^4` still parses, `()[65535]` still decodes).

**How to switch back.** No switch.

**How go-algorand could port it.** Use overflow-checked multiplication in the
size computation and validate `len*minElemSize <= len(data)` before decoding.

### DIV-004 — Map-form-only decoders of non-wire forms (no struct-from-array) [retired]

**Status:** retired (#2521). It was landed in #2065 (audit chain #2046 ->
#2063 -> #2065), narrowed by #2424 (a repeated key decodes into the populated
field) and by #2426 (every wire entry point reads go's array form), and ended
by #2521: nothing reads only the map form any more, so algod-rust and
go-algorand no longer differ here. The entry stays as history and as the
record of what parity now rests on; it has no source marker.

**What go-algorand does.** Up to v5.0.5 every generated
`UnmarshalMsgWithState` first called `msgp.ReadMapHeaderBytes`; on a
`TypeError` it retried `ReadArrayHeaderBytes` and decoded the fields
positionally in Go declaration order ("struct-from-array",
`ErrTooManyArrayFields` on excess). **go v5.1.1 (algorand/msgp 1.1.66, go
#6774) generates map-only decoders**: an array where a struct is expected is
the `TypeError` (`msgp: attempted to decode type "array" with method for
"map"`), empty or not, deep or truncated. go-codec (`protocol.DecodeReflect`)
still reads a struct from an array (`kStruct`): positionally in the source
order of the struct's encodable fields, a `nil` element zeroing the field, an
element more than the fields an error. Since go #6729 the tx-sync response is
generated msgp (`protocol.Decode`, `rpcs/httpTxSync.go`), so go-codec is left
with `DecodeReflect` callers (libgoal / goal reading a node's answer, a JSON
simulate request body, the state proof keys of
`POST /v2/participation/{id}`, the agreement crash-state file).

**What algod-rust does.** Matches v5.1.1 (#2609; #2426's array reading was
correct for v5.0.5 and is superseded). `rmp_decode::struct_keys` reads only a
map, so every reader on it (the transaction, block, header and block-response
readers of `algo-types`, the agreement codec, the tx-sync response, the
identity-handshake messages, the key-store types of `algo-consensus-crypto`,
algokey's PQ key-file reader and the catchpoint file readers of
`algo-ledger`) rejects an array. What go decodes with go-codec goes through
the ports of go-codec itself (`algo_codec::go_codec_json`,
`algo_codec::go_codec_msgpack`), which read the array form (#2875 removed the
go-codec mode these readers had). The field layout the fixtures are made from,
`scripts/strict-decode/go_struct_order.json`, is dumped from go's types by
`tools/strict-decode-oracle`. Proof: the go-generated rows of every
`strict_decode` fixture set (`map` -2 rows: array forms of every struct, an
array under a struct-valued key, headers cut short, arrays nested up to 300
deep), all `go_ok: false`.
One difference is invisible: go's `[]byte` field is nil after a `nil` and
empty after an empty `bin`; algokey's key-file reader holds a `Vec`, and
`validate()` only reads the length.

Everything else about a struct decode is go's. Since #2424 every consensus
reader (transactions, blocks, headers, the PQ and state-proof structs, the
agreement codec's votes, bundles and proposal payloads), the raw `dt` / `spt`
subtrees and the tx-sync response decode a **repeated key** exactly as go
does: the field is decoded again INTO its current value (a nested struct
merges and `nil` resets it; a slice is re-sliced within go's capacity, hidden
elements coming back; a `[N]byte` keeps the bytes past a shorter value; a map
gains entries), and the `required` checks run on the merged result. `dt` and
`spt` are kept as go's canonical re-encode of what go decodes. The
transactions of a simulate request are decoded by the same readers without the
`required` and `allocbound` checks. The tx-sync
response, the non-consensus catchpoint, identity-handshake and peer-meta
readers decode a repeated key like go's generated code too (#2421).

Since #2394 the catchup `decode_block_response` uses the hand-written reader too
(`decode_block_response_serde` is the old path).
Since #2319 `decode_block` (catchup, archive replay, apply, gossip block source)
uses the hand-written reader too (behind the same depth pre-scan); its old
serde path is `decode_block_serde`, the reference of
`crates/core/algo-codec/tests/decode_block_differential_test.rs`. Over 88k
mutated blocks the two differ only in the classes listed there, and in each the
hand reader is the side that matches go: a non-UTF-8 `str` key in
`state_proof_tracking` is kept as a `str` (serde turned it into `bin`, which
changes the header's canonical re-encode and so the block hash); an integer
where a map key belongs is rejected (serde used it as a field index; go's
`ReadMapKeyZC` rejects it); a nil integer, boolean or struct decodes to zero
(serde errors; go decodes zero); a `[N]byte` of another length follows
`ReadExactBytes` (serde is strict); a transaction without `type` is rejected
at decode (serde accepts; go decodes it, failing later in `WellFormed`: only
for non-canonical input no node emits, and never for a block whose digest a
certificate authenticates); a struct sent as an array is decoded positionally
like go's (#2426; serde accepts only a degenerate array); a repeated key
decodes into the populated field (serde: last wins). Since #2421 a `bin` or uint8 array where a go `string` belongs is read
as its bytes, as go's `ReadStringZC` does (serde rejects it).

**`LogicSig` (#2390).** The `LogicSig` / `MultisigSig` / `PQSig` readers
carry go's allocation bounds (`l` at most 16000 bytes, `arg` at most 255
elements of at most 4096 bytes, `subsig` at most 255, `pqsig` `pk`/`sig` at
most 1793/1538 bytes) and a `nil` `msig`/`lmsig` fails the `required` checks
as go's zero `MultisigSig` does; before, a `SignedTxn` go refuses at decode
with one of these reached evaluation here. The array form of this entry still
applies to them: `algo_codec::decode_logicsig_go` is a faithful port of go's
decode (array form, merging, every msgp leniency) for tools that must accept
exactly what go does (`goal clerk compile -D`), and
`crates/core/algo-codec/tests/logicsig_go_decode_test.rs` pins, on the records
of `tests/common/lsig_cases.rs` (also run through a real go `goal` in
`crates/tools/goal-rust/tests/clerk_compile_e2e.rs`), that the consensus
reader never accepts a record the port rejects.

**Unknown keys (#2394) are not part of this divergence.** go's msgp
decoders (and the reflection codec, `ErrorIfNoField = true`) fail with
`msgp.ErrNoField` on a key the struct lacks, on every path that decodes a
message: gossip proposal payloads / votes / bundles, catchup and REST blocks,
block DB reads. Every reader rejects them at any nesting level, including the
raw `rmpv::Value` subtrees (`dt` and `spt` are decoded by
`crates/core/algo-types/src/go_eval_delta.rs`, the block response's `cert` is
checked by `crates/core/algo-types/src/msgp_schema.rs`), proven by
`crates/core/algo-agreement/tests/strict_unknown_fields_go_parity.rs` against
go's real decoders (`scripts/strict-decode/strict_decode_fixtures.py`).

**What is identical.** All canonical input (go's encoder always writes a
map), nil -> zero for integers/bools/map headers, every byte-field form
(`docs/BYTES_DECODE_PARITY.md`), a `bin` or uint8-array value for a go
`string` field (#2421), unknown-key handling (since #2394), every repeated key
(since #2424, proven value for value by the strict-decode fixtures and a
160k-case differential fuzz against go), and every hash, ID and signature
input (all are over the canonical re-encode of the decoded struct in both
implementations).

**Why it was open.** Positional decoding needs a per-struct field-order table
(go's declaration order with embedded structs flattened, not the sorted
wire-key order) in every reader; the only inputs that benefit are hand-crafted
non-canonical encodings that no node emits. Closed by #2426 and #2521.

**How parity is proven.** The strict-decode fixture sets (consensus, ledger,
network, p2p and, since #2521, algokey: go-generated cases and fuzz, array form
included) replayed by `strict_unknown_fields_go_parity` and the per-crate
`replay` tests, plus the differential tests named in
`docs/BYTES_DECODE_PARITY.md` ("Issue #2065: final disposition", "Issue
#2424", "Issue #2426", "Issue #2521").

**How to switch back.** Not applicable.

**How go-algorand could port it.** Not applicable.

### DIV-005 — `voimain` network preset

**Status:** landed (#2069, epic #2068).

**What go-algorand does.** `algokey keyreg --network` only accepts the four
Algorand networks in `validNetworks`; go-algorand has no notion of Voi.

**What algod-rust does instead.** Adds a `voimain` preset (genesis id
`voimain-v1.0`, hash `r20fSQI8gWe/kFZziNonSPCXLwcQmH/nxROvnnueWOk=`, vendored
genesis, Voi REST endpoint, Voi DNS bootstrap template) to `--network` and to
the algokey hash table. See `docs/NETWORK_PRESETS.md`.

**What is identical.** Voi mainnet runs standard Algorand consensus versions;
all four go networks, their hashes, and the unknown-network error text
(which still lists only Go's four networks) are unchanged.

**Why.** Following Voi mainnet is a supported use case.

**How parity is proven.** Pinned-hash tests plus a byte-exact genesis fixture
from the live Voi node (hash recomputed and compared to `/versions`).

**Help text.** `algokey keyreg --network` help lists `voimain` while the
unknown-network error text deliberately does not (kept Go-identical).

**How to switch back.** Remove the preset row and enum variant.

**How go-algorand could port it.** Add the hash to `validNetworks`.

### DIV-006 — preset-bundled `consensus.json` adds unknown protocols only

**Status:** landed (#2070, epic #2068).

**What go-algorand does.** `PreloadConfigurableConsensusProtocols` reads
`<data_dir>/consensus.json` and `ConsensusProtocols.Merge` replaces (or deletes)
every version named in the file wholesale. The aramidmain operators ship a
`consensus.json` that, besides the custom `aramidmain-v1.0/1..4`, carries stale
copies of `future`, `v7`..`v12` and the spec-URL protocols from an older
go-algorand.

**What algod-rust does instead.** `--network aramidmain` embeds that file
(`bin/algod-rust/consensus/aramidmain-consensus.json`) and merges only the
protocol versions the binary does not already define (the custom ones).
A `<data_dir>/consensus.json` is then merged on top exactly like go (wholesale,
wins per version). The bundle applies only when the genesis network name
AND (where known) genesis id and hash equal the preset's, so a private net
reusing the name `aramidmain` gets none; skipped versions are logged at
startup (warn).

**What is identical.** The custom protocols are loaded field-for-field
like go; every field they set is modelled or is permanently on in algod-rust
(`ApplyData`, `TxnCounter`, and fields go itself no longer has). The standard
protocols the file also lists are never used by the aramidmain chain.

**The `MaxAbsolute*` caps come from the file.** go v5 decodes an entry into a
zero struct, so a cap the file leaves out is 0 and is enforced as 0, with no
fallback to the soft caps; algod-rust does the same (issue #2441). The
operators' file for go v4.7.3 left them out, so neither go v5 nor algod-rust
could follow the chain past a transaction with a note. The bundled file sets
them (issue #2599), and go v5.1.2 and algod-rust both accept the chain's large
notes with it.

**Why.** Replacing `future` with a years-old definition would silently
downgrade this node's own `future` protocol for no benefit.

**How parity is proven.** `aramidmain_consensus_test.rs` (the file loads
field for field, equal to what go v5.1.2 loads) and the go verdicts of
`tools/custom-consensus-oracle` for both files, in
`crates/core/algo-types/tests/fixtures/aramidmain/`.

**How to switch back.** Drop the `!base.contains_key` filter in
`preload_consensus_protocols_with_bundle`.

**How go-algorand could port it.** Not applicable (go has no network presets).

### DIV-007 — simulate serves a past round only from in-memory undo data

**Status:** landed (#2123 latest round only; #2148 undo data).

**What go-algorand does.** `Simulator.Simulate` sets `simulatorLedger.start =
Request.Round`, and every account, app, asset and box read, plus `Totals`, is
served as of `start` from the tracker's in-memory deltas. Any round back to
`dbRound` works; older rounds fail with `round %d before dbRound %d`
(`RoundOffsetError`). After a restart the tracker rebuilds its deltas from the
blocks after the committed round, so the window is there again at once.

**What algod-rust does instead.** The ledger store keeps only the latest state.
With the undo journal on (`LedgerStore::set_undo_window`, 320 rounds on a
node, go's default `MaxAcctLookback`, and `set_undo_budget_bytes`, 16 MiB), `SqliteLedger` records, for every
account, holding, asset/app param, local state and box a block writes, its
value before the block first touched it, plus the account totals before the
block (`UndoJournal`). `Simulator::simulate` rewinds the store to `start` by
writing the earliest pre-image after `start` of each touched key, takes the
rewards state and the transaction counter from the header of `start` and the
reward units from the totals before round `start + 1`, runs the simulation in
one SQL transaction, and puts the latest values back. A round older than the
journal fails with go's `round %d before dbRound %d`, `dbRound` being the oldest
retained round minus one.

**Where it differs.** The journal is memory-only: after a restart it is empty
and grows back one round per block, so until 320 blocks are applied the
earliest servable round is later than go's `dbRound`. It is also bounded by an
estimated 16 MiB (`DEFAULT_UNDO_BUDGET_BYTES`): the oldest rounds are evicted
beyond it (the newest round is always kept), so on a busy chain the window is
shorter than 320 rounds (measured below). The in-memory test backend
`LedgerState` keeps no journal and serves only its latest round.

**Measured cost** (synthetic worst case: 400 rounds of pure account writes on a
20 000-account ledger, release build, median of 3, ignored test
`undo_journal_memory_and_rewind_cost`; real blocks do far more work per touched
account, so the apply overhead there is smaller):

| touched accounts per round | retention | journal estimate | RSS delta (n=3) | rewind to `latest - 1` | rewind to the earliest round |
|---|---|---|---|---|---|
| 500 | off | - | 0.7 MiB | - | - |
| 500 | 320 rounds, no budget | 72 MiB / 320 rounds | 140 MiB | 6 ms | 331 ms |
| 500 | 320 rounds, 16 MiB | 15.8 MiB / 70 rounds | 32 MiB | 6 ms | 152 ms |
| 2 000 | off | - | 0.5 MiB | - | - |
| 2 000 | 320 rounds, no budget | 288 MiB / 320 rounds | 553 MiB | 23 ms | 359 ms |
| 2 000 | 320 rounds, 16 MiB | 15.3 MiB / 17 rounds | 33 MiB | 20 ms | 139 ms |

Without the budget memory grows with how busy the chain is (a 5 000-account
round gave 1.1 GiB), hence the budget; with it the RSS cost is about twice the
estimate (allocator and map overhead), a flat ~32 MiB. The account-write apply
path went from 2.87 s to 3.67 s (500/round) and 15.2 s to 14.9 s (2 000/round)
in the same runs (noise is of that order). A rewind holds the ledger mutex (as
every simulate already does) for as long as it writes the touched keys twice:
at most about 150 ms for the earliest retained round under the 16 MiB budget,
20 ms or less for `latest - 1`; that is the limit of this design, a larger
budget raises it proportionally.

**What is identical.** The simulated state, rewards and failure texts for every
retained round (proven by the go oracle), and the text and class of the
`before dbRound` and `does not have entry` errors.

**Why.** Persisting the pre-images would double the write volume of block apply;
go rebuilds its deltas by replaying blocks, which needs the same old values we
do not keep.

**How parity is proven.** The tests listed in the table row; the error text is
from `ledger/acctupdates.go`.

**How to switch back.** Not applicable (a node with `set_undo_window(0)` serves
only its latest round, as before #2148).

**How go-algorand could port it.** Not applicable (go already serves history).

### DIV-008 — checkpoint the tracker WAL before opening a read snapshot, and cap its file size

**Status:** landed (#2166 checkpoint, #2206 file-size limit).

**What go-algorand does.** `util/db/dbutil.go` opens the ledger databases with
`_journal_mode=wal` and leaves `wal_autocheckpoint` at SQLite's default: after
a commit that leaves the WAL at 1000 frames or more, SQLite runs a PASSIVE
checkpoint on the committing connection. go's readers are short transactions
(`Rdb.Atomic` / `Handle` calls), so there is almost always a moment with no
reader and the WAL restarts from its start.

**What algod-rust does instead.** The transaction pool's block evaluator keeps
a `ReadSnapshot` (one SQLite read transaction on its own connection, for
point-in-time account lookups) alive between blocks, and after each committed
block drops it and opens the next (`TransactionPool::on_new_block`). A snapshot
is therefore alive across every commit. SQLite restarts a WAL only when every
frame is backfilled and no reader holds a WAL read mark, so the WAL was never
restarted and grew with every block while the node followed the chain (about
80 KB a block on betanet: 1.28 GB after a 15 minute catchup against go's
126 MB). `SqliteLedger::open_read_snapshot` now runs
`PRAGMA main.wal_checkpoint(PASSIVE)` on the ledger connection first, in the
gap between the old snapshot's drop and the new one's first read. The new
snapshot then starts with every frame backfilled, reads straight from the
database file (WAL read mark 0), and does not stop the next commit from
restarting the WAL. Only the tracker file is checkpointed (`main.`): the
attached block archive is neither copied nor fsynced. Calling it inside a
`begin_block`..`commit_block` span skips the checkpoint (contract: call
between blocks).

**Residual file size after a long pin (#2206).** A catchpoint export, the lazy
trie loader or an external tool holds one read transaction for a long time and
pins the WAL; the growth during the pin (about 80 KB a block) is inherent to a
consistent snapshot (a snapshot opened right after a checkpoint grows just the
same, measured), but SQLite keeps the peak file size after the WAL restarts
unless `journal_size_limit` is set. The connections that write the tracker WAL
set `PRAGMA main.journal_size_limit` to 64 MiB
(`DEFAULT_TRACKER_WAL_SIZE_LIMIT`), so the next restart cuts the file back:
the `SqliteLedger` connection (`init`) and the raw rebuild connection
`open_ledger_connection_with_sync_mode` (catchpoint import/verify and other
bulk-loading maintenance). It is not set on read-only connections (snapshots,
the lazy trie loader, the read pool), which never restart the WAL. The block
archive file got the same treatment in #2205 (`DEFAULT_BLOCK_WAL_SIZE_LIMIT`,
32 MiB, `blockdb` on the ledger connection and `main` on the archive writer;
`SqliteLedger::set_block_wal_size_limit`): the Docker `catchup` tier measured
`ledger.block.sqlite-wal` at 248 MB beside a 4 MB block file after a betanet
catchup. That one is not a high-water mark: inside a block span the ledger
connection reads the attached `blockdb` (the previous header), so it holds a
read mark on the block WAL when the archive writer commits the span's blocks,
and SQLite can neither backfill past the mark nor restart the WAL. A PASSIVE
checkpoint from another connection at the end backfilled all 80,638 frames, and
`/proc/locks` showed no reader on the block file's shared memory, so nothing
was blocking it between spans. `commit_block` therefore runs a non-waiting
`PRAGMA blockdb.wal_checkpoint(TRUNCATE)` between blocks once the file is at
least 4 MiB (`BLOCK_WAL_RESTART_BYTES`), retried after the next block if a pooled
reader holds it; `journal_size_limit` is the safety net for the other pins. The
limit bounds only the residual file, not growth during
the pin. There is no `config.json` field: it is a disk-space safety net far
above any working set, and a negative value (SQLite's "no limit") is rejected
by `SqliteLedger::set_tracker_wal_size_limit`. Wire and consensus impact: none
(a size hint of the local database file).

**Cost.** The checkpoint runs under the ledger mutex, once per snapshot open
(once per block on the follow path; the pool is paused during catchup). With
nothing to backfill a PASSIVE checkpoint does no I/O. Measured with the
`#[ignore]`d `bench_snapshot_checkpoint_cost` (release build, Windows NVMe,
300 blocks, per block): with `synchronous=FULL` the snapshot open went from
0.15 ms to 1.56 ms and the commit from 0.76 ms to 1.19 ms; with
`synchronous=NORMAL` 0.24 ms to 2.17 ms and 0.12 ms to 0.57 ms. That is about
2 ms of extra lock-hold time per block against a 2.8 s round, and it is
visible as `algod_rust_follow_block_snapshot_wal_checkpoint_seconds`. Running the
checkpoint with a lower `synchronous` would not save the fsync (a checkpoint
syncs the WAL and the database file under both NORMAL and FULL) and is not
done.

**Best effort.** Any other long-lived reader of the tracker file still pins the
WAL: the lazy trie loader's connection, a catchpoint export snapshot (#2206),
an external tool. The checkpoint then reports busy or partial, counted in
`algod_rust_follow_block_snapshot_wal_checkpoint_partial_total` and logged (warning,
at most once a minute). `a_foreign_long_lived_reader_still_pins_the_wal` pins
this limit (the WAL grows to MB while such a reader lives and is reclaimed when
it is released).

**What is identical.** Database contents, schema, journal mode, `synchronous`,
commit semantics and what every reader sees: a checkpoint copies committed
pages into the database file and changes no logical state. The snapshot is the
same point-in-time view as before.

**How parity is proven.** Nothing consensus-visible changes. Measured WAL:
ledger-level replay of the pool's handover (`wal_overlapping_reader_test`)
leaves a tracker WAL of 0.23 MB with the fix against 2.7 MB after 200 blocks
(99 MB after 6000) without it; native betanet follow (12 minutes after a
catchpoint catchup): tracker WAL 0.7 MB flat with the fix (the block
archive's own WAL stays at its normal ~4 MB autocheckpoint cycle), against
+0.8 MB per 25 s (tracker WAL 15.1 MB and rising) without it. Durability: 40 randomized hard kills of a
ledger process that commits with snapshot handovers (so kills land inside
commits and checkpoints) reopen with every reported round and pass
`PRAGMA integrity_check` on both files (a kill between the tracker and block
archive commits was a separate, older problem, fixed by DIV-009, #2209). The replay-corpus tier
(small, testnet-prefix50, testnet-head) ends on the same final state as
`corpus.json`.

**How to switch back.** Delete `checkpoint_tracker_wal_for_snapshot` and its
call in `open_read_snapshot`.

**How go-algorand could port it.** go has no such long-lived snapshot; the
lesson applies to any reader that is replaced rather than released between
commits: checkpoint in the gap between the two.

### DIV-009 — commit the block archive before the block's tracker transaction

**Status:** landed (#2209).

**What go-algorand does.** The block is written to the block database first
(`Ledger.AddValidatedBlock`: `l.blockQ.putBlock(blk, cert)`, which waits for the
blockdb commit) and only then handed to the trackers (`l.trackers.newBlock`).
The tracker database commits later in the background, so the tracker is always
behind or level with blockdb (`dbRound` plus in-memory deltas); at startup
`trackerRegistry.loadFromDisk` replays the missing blocks forward. A crash at
any point leaves trackers <= blocks.

**What algod-rust did.** `SqliteLedger` keeps the tracker as the `main` schema
and attaches the block file as `blockdb`; `begin_block` opened one
`BEGIN IMMEDIATE` over both and the block rows were written inside it. SQLite
commits the databases of one transaction file by file in attach order (tracker
first), and in WAL mode that is not atomic across files, so the block rows
became durable after the tracker commit that depends on them. A hard kill
between the two left the tracker one round ahead of the archive, and
`SqliteLedger::open` refused the ledger (`ledger inconsistency:
acctrounds.acctbase reports round N already committed, but blockdb.blocks has
no row for it`): 2 of 40 randomized kills in the #2166 kill test.

**What algod-rust does instead.**
- Inside a block span `put_block`, `put_block_cert`, the header
  `flush_chain_state` synthesizes for a block without `put_block`, and the
  block part of `forget_before` do not touch the block file: they are buffered
  in memory as an ORDERED list of writes (`PendingArchive`), so a
  `forget_before` between two puts keeps its place, exactly as the immediate
  statements had it. The span reads them back (`get_block_data` / `header_data`
  / `cert` / `proto`, honouring a later prune), so `apply_block` sees the block
  it stored; the other readers of `blockdb` on the main connection are either
  outside any span (`reconcile_cross_file`, `max_block_round_in_blockdb`,
  asserted), go through those getters (`block_header_digest_at_round`), or
  fold the buffer into their fingerprint (`tracker_rows_fingerprint`).
  Outside a span the writes go straight to the file as before. The buffer holds
  one copy of each payload (the trait takes slices); a read copies once.
- `begin_block` takes the TRACKER write lock only (`BEGIN DEFERRED` plus a
  no-op `UPDATE acctrounds`, whose lock wait is the busy handler's, like
  `BEGIN IMMEDIATE`); `BEGIN IMMEDIATE` would also lock the attached block file.
- `commit_block` first commits the buffer to the block file in ONE transaction
  on a second connection to it (`flush_pending_archive`, same `synchronous`
  level, opened on first use), then commits the tracker transaction. The
  ordering therefore lives in `commit_block` and holds for every caller (the
  follower, sync, replay, catchup, genesis seeding, devmode, the synthesized
  header). An aborted block just drops the buffer.
- The second connection opens the file that is really attached as `blockdb`
  (taken from `PRAGMA database_list` at `open_split`), not a path derived from
  the ledger prefix: the block DB directory is configurable, so it need not sit
  next to the tracker. The writer's own `database_list` is compared with the
  attached file when it opens and the commit fails loudly if they differ.
- A crash leaves the archive at most one block AHEAD of the tracker
  (`CrossFileState::Consistent`), which `open` already accepts; the follower
  commits that block again (the write is an upsert). If the tracker COMMIT
  fails (not a crash) after the archive commit, the rows that commit CREATED
  are deleted again (`reconcile_orphans`); a failed delete keeps the rounds in
  the in-flight marker, so the read pool keeps hiding them, and it is retried
  at the next `begin_block` and archive commit. Rows that already existed
  (written ahead by sync) are not touched, they were visible before.
- In-memory ledgers (no files, nothing to crash) and a span whose own
  connection already wrote the block file (test fixtures) write the buffer
  through the main connection inside the tracker transaction, as before.
- The lock-free read pool must keep serving committed state only. The writer
  publishes the range of rounds archived but not yet tracker-committed
  (`ArchiveInflight`, stored before the archive commit, cleared after the
  tracker commit or after the created rows are deleted), and
  `LedgerReadPool::in_flight` reports every row of that range above the
  committed round as absent; when the committed round cannot be read the pool
  answers `Fallback` and the locked path decides. Correctness: a reader that
  found a row either sees the marker (and then compares with the committed
  round, read after the row) or the marker was already cleared, which happens
  after the tracker commit. Rows above the tracker that are not in the range
  (written ahead by sync) are served as before.
- Pruning: the archive prune of a span (`forget_before`) is committed with the
  buffer, i.e. before the tracker's own `txtail` deletion of the same call. That
  is safe because both prune strictly BELOW a round far under the committed
  tracker round (`apply_block` calls `forget_before((round + 1) - (MaxTxnLife + DeeperBlockHeaderHistory))` or less),
  the only readers of old blocks are lookback reads of rounds at or above that
  bound, and the crash window only ever leaves the archive pruned FURTHER than
  the tracker (never the reverse); `crash_after_an_archive_commit_that_pruned_reopens_and_continues`
  kills right between the two commits of pruning blocks and reopens, continues,
  and ends on the uninterrupted state.
  As in go (`ledger/blockqueue.go` `maxDeletionBatchSize`) one prune deletes at
  most 10,000 rounds, so after a shorter retention is set the archive keeps
  older blocks for some more rounds. The getters of a span do not know this: they
  report every round below a buffered prune as gone. That is not observable,
  as `apply_block` is the one caller in a span, prunes at the end of a block, and
  no block reads one below the bound; of several prunes in a span only those that
  a later one does not cover are written.

**Cost.** One extra archive commit per block (the block file was already
fsynced as part of the single multi-file commit; now it has its own commit).
Measured with the `#[ignore]`d `bench_block_commit_archive_first` (release,
Windows NVMe, 400 blocks of 60 KB, whole `begin_block`..`commit_block` with the
certificate write, three runs each): `synchronous=FULL` (the default)
0.97-1.03 ms on main, 1.02-1.06 ms after (about +0.05 ms); `synchronous=NORMAL`
0.40-0.43 ms on main, 0.46-0.49 ms after (about +0.06 ms).

**What is identical.** Files, schema, rows, journal mode, `synchronous`, and
what every reader sees after a block commits. A ledger written by this build is
byte-for-byte what a clean run produced before.

**How parity is proven.** Nothing consensus-visible changes. Failpoint aborts at
`before_archive_commit`, `after_archive_commit` and `after_tracker_commit` (five
block offsets each, for both the follower's write order and `apply_block`'s
state-first order, with the block file next to the tracker and in another
directory) and hundreds of randomized process kills in both layouts
(alternating the two orders) reopen, never have the tracker ahead of the
archive, keep every reported round with its block and certificate, pass
`PRAGMA integrity_check`, and after the follower resumes end on the state
(account, rounds, every block and certificate) of an uninterrupted run. Further
tests pin: an aborted block leaves the archive byte-identical (including a row
and certificate written ahead by sync), a block written ahead by sync is
committed over, a savepoint open in a span survives the commit, blocks go to
the attached file when it is in another directory (and no stray file appears),
a failed tracker commit neither exposes nor keeps the block, `forget_before`
keeps its order among buffered writes, the pool hides every in-flight round and
falls back on an unreadable committed round, and the pool tests
(`never_serves_uncommitted_data_during_an_open_block`,
`concurrent_readers_never_see_a_block_ahead_of_its_state`) still hold.

**How to switch back.** Make `main_wrote_blocks` true in
`flush_pending_archive`; the buffer is then written inside the tracker
transaction as before (and the kill window returns).

**How go-algorand could port it.** go already has this order; nothing to port.


### DIV-010 — a fetch window larger than the number of concurrent fetches

**Status:** landed (#2204, PR #2236, 2026-11-07). The live evidence below is a manual native run, not a CI result; the Docker catchup-tier row and the go-side comparison are tracked in #2205.

**What go-algorand does.** `catchup/service.go` `pipelinedFetch` keeps a
sliding window of `limitedParallelRequests` rounds (`CatchupParallelBlocks`,
16 by default) starting at the first round not yet written: a worker fetches
its round (`fetchAndWrite`), then waits for the previous round to be written
before writing its own, and a new round enters the window when the first one
is written. A fetched round that waits for an earlier slow one therefore
still occupies its slot, and the number of fetches actually in flight falls
below the window whenever one round is slower than the others. After the
first failed fetch (the tip) it launches no more.

**What algod-rust did.** The same: a permit pool of `parallel_blocks` permits,
returned when a round is applied. On the live betanet catchup (three relays,
a 160/173/303 ms request round trip per relay, blocks of about 600 bytes) the
fetches in flight averaged 11 of 16 (Little's law over the per-request
timings) and the replay ran at 56 blocks/s, the window divided by the
slowest-of-the-window latency rather than by the average latency.

**What algod-rust does instead.** `sync_pass_core` gives out
`fetch_window(workers) = workers + min(workers, FETCH_AHEAD_MAX_EXTRA = 32)`
permits (32 for the default 16 workers, 96 for 64), computed from the workers
that actually started; the number of workers (concurrent fetches) stays
`parallel_blocks`. The serial setting is deliberate: up to
`NO_PREFETCH_WORKERS = 1` worker keeps a window of 1 (`CatchupParallelBlocks:
1` stays strictly serial, no prefetch), while two workers already get a window
of 4, because with concurrency there is something for a slow round to idle. A
worker whose round is fetched takes the next round while an earlier one is
still slow, up to that window.

The window opens the way go's does (#2718): a pass starts with
`max(1, seedLookback)` rounds (go `limitedParallelRequests`,
`catchup/service.go:520-524`), refills to the full window above only after a
block completes within `uncapParallelDownloadRate` (1 s) of the previous one,
and back to `seedLookback` after a slower one (`:590-597`; the previous
completion time outlives the pass, as go's `prevBlockFetchTime`). Only the
full window's size differs from go.

Once ANY round's fetch has finally failed (normally the network tip: a round
whose peer answered "no block" a seventh time, go's per-peer
`errNoBlockForRoundThreshold`, issue #2729; the apply loop stops the pass at the first
failed round whatever the lower rounds do; the flag is `fetch_failed`, a
transient "no block" answer a later attempt resolves does not set it), NEW
claims are bounded by `applied + started workers` (go's
window; go launches nothing after the first failure); rounds already claimed
stay claimed, so the claims in flight at that moment (up to the window) are
still fetched. The bound check and the claim are one atomic
compare-and-swap, and gated workers sleep on a condition variable that the
apply loop notifies (only once the gate is engaged) when the cursor moves, with
a version counter so a notification between the failed claim and the sleep is
not lost (a 100 ms timeout is only a safety net). One transient "no block"
answer that a later attempt resolves does not engage the gate. So the 404-bound
requests past the tip are not doubled (8 workers: 13 requests beyond the tip
in the unit test, 21 without the gate; with the cursor stuck at round 1 the
highest round ever requested is at most 8, it reaches 16 without the gate). If
no fetch worker can be started at all (a failing thread spawn, #1650) the pass
ends as a retryable `NoBlock`, not `Done` (the service loop treats it like any
`NoBlock` exit, the tip included: retry at the next tick, `sync_now` waiters
answered `NoBlock`, and the warning is rate limited to one per 30 s); with
fewer workers than requested
the window and the gate bound follow the workers that started. Apply order,
authentication, the commit path, the retry and tip-probe rules are unchanged.

**Memory and wasted work.** Bounded by a block COUNT, not bytes: at most
`min(workers, 32)` fetched blocks wait beyond the workers' own, i.e. 16 extra
blocks by default and 32 extra at `CatchupParallelBlocks >= 32` (96 rounds in
the window at 64; 288 at the clamp ceiling of 256 workers: with completely full
5 MiB blocks about 1.4 GiB, of which 1.25 GiB is the operator's own
`CatchupParallelBlocks` choice and at most 160 MiB is the extra prefetch of
this change; the extra is operator-visible only through that setting). The byte worst case is the window times the consensus block
maximum (`MaxTxnBytesPerBlock`, 5 MiB from consensus v33): 32 x 5 MiB = 160 MiB
by default (80 MiB more than a window of 16), 96 x 5 MiB = 480 MiB at 64
workers, and it needs consecutive completely full blocks (a betanet block is
about 600 bytes; mainnet blocks are far from the maximum). No byte bound and no
config switch were added: a byte bound would need the size of a block that is
still being fetched (unknown until it arrives), and a new `config.json` field
would be algod-rust-only configuration for a case `CatchupParallelBlocks`
already controls (it scales the window; `1` is strictly serial). The work
discarded when a round stops the pass grows by the same number of blocks. (A
block that fails its checks does not stop it: as in go, the peer is ranked down
and the round is fetched again, up to `catchupRetryLimit` requests; #2947.)

**Wire / consensus impact.** None: the same rounds are requested and every
block is authenticated and applied in round order exactly as before.

**How parity is proven.** `catchup_service` tests: the window test bounds the
rounds claimed ahead by `fetch_window(parallel_blocks)` and asserts the
concurrent fetches never exceed `parallel_blocks`;
`a_slow_round_does_not_idle_the_other_workers` holds round 1 and asserts, by
notification and not by timing, that exactly rounds `1..=fetch_window` are
claimed (it fails with a window of `workers`); the tip-probe test bounds the
requests past the tip; `the_fetch_window_is_exact_for_one_worker_and_capped_for_many`
pins the window function (the serial setting included).

**Live evidence (PR #2236).** Native release builds on one Windows 11
machine, betanet over its three public relays (`r1s`, `r2s`, `r3s`
`.betanet.algodev.network:4162`), 2026-11-06 and 2026-11-07. Each run:
an empty data directory, the node started with the betanet `genesis.json`,
`POST /v2/catchup/<latest label of the betanet catchpoint index>`, then
`/v2/status` polled each second; the replay rate is the blocks applied between
the catchpoint clearing and the node being within 12 rounds of the public node
`betanet-api.4160.nodely.dev`'s head (6.4k to 7k blocks per run in the final set, 12k to 15k in the earlier ones). After each
run the hashes of five recent rounds (`/v2/blocks/{round}/hash`; a
non-archival node keeps only recent blocks) were compared with the public
node's: equal in every run (6 of 6 in each set). Alternating runs of `main`
and this change (final head), blocks/s: 53.7 / 53.8 / 54.7 (mean 54.1) against
86.5 / 85.8 / 87.9 (mean 86.7, +60 %); the set before it: 53.0 / 53.1 / 54.4
against 88.6 / 86.3 / 89.3; the set on the first version of the change:
55.9 -> 87.7.
Profile of the `main` runs: request round trip p50 160 / 173 / 303 ms for the
three relays, 11.1 fetches in flight on average. The process CPU over 60
seconds at the tip was no worse (final set: main 0.84 / 1.23 / 1.19 s, this
change 0.84 / 0.92 / 1.06 s; the set before: 1.07 s mean against 1.09 s; about
1.5 to 2 % of a core). The procedure is a MANUAL native betanet check, reproducible with
`python3 scripts/bench/catchup_native.py --bin <algod-rust> --genesis
docker/algod/genesis/betanet/genesis.json --follow-secs 60` (run it once per
binary, alternating, to compare); it needs the public network and is not part
of CI. go on the same host and the Docker `catchup` tier were not run (no go
build and no Docker daemon on that machine), and go's own `pipelinedFetch` tip
behaviour (no new fetches after the first failure) was reasoned from the
source, not run.

**How to switch back.** Make `fetch_window` return its argument.

**How go-algorand could port it.** Give `pipelinedFetch` a second, larger
bound on the number of rounds fetched ahead of the write cursor, keep the
worker count at `limitedParallelRequests`, and stop claiming beyond
`limitedParallelRequests` after the first failure.

### DIV-011 — the tracker runs at `synchronous=NORMAL` during a bulk catchup apply

**Status:** landed (#2315: step 1 PR #2329, 2026-11-13, tracker `NORMAL`; step 2, 2026-11-14, staged block archive rows).

**What go-algorand does.** Blocks are written by `blockQueue.syncer`, which drains the queue into ONE `Atomic` transaction (`ledger/blockqueue.go`), and the trackers keep new rounds in memory (`trackers.newBlock`) and flush account deltas to the tracker database from `commitSyncer`, many rounds per transaction (`ledger/tracker.go`, `ledger/acctupdates.go`). `LedgerSynchronousMode` is `FULL` (2) by default, so each of those commits `fsync`s, but there are about one per 3.5 blocks. Replaying the small corpus (2,000 blocks) made 584 `fsync`s.

**What algod-rust did.** `SqliteLedger::commit_block` committed two SQLite transactions per block on the apply thread, the block archive (DIV-009) then the tracker, both at `FULL` in WAL mode, one `fsync` each: 4,168 `fsync`s for the same replay, about 4 s of its 5.3 s on ext4 (`strace -f -c -w`; the same replay on tmpfs, where `fsync` is free, took 1.5 s).

**What algod-rust does instead.** A catchup pass that has applied `BULK_APPLY_AFTER` (8) blocks in a row calls `CatchupLedger::set_bulk_apply(true)`; the pass calls `set_bulk_apply(false)` when it ends, whatever ends it (`BulkApplyGuard`). `SqliteLedger::set_bulk_apply` then runs the TRACKER connection at `NORMAL` (WAL: a commit does not `fsync`) when the configured level is `FULL` or `EXTRA`; a configured `NORMAL` or `OFF` is never raised. The block archive writer keeps the configured level. The mode is entered only after 8 blocks of the pass committed at the configured level, and a `FULL` commit `fsync`s the whole WAL, so everything written before it (a catchpoint import included) is already durable. The pass leaves the mode when a worker is told "no such block" (the tip) or when it ends, whatever ends it; leaving restores the configured level and runs a best-effort `PASSIVE` checkpoint (it syncs the WAL only when there are frames to move and no reader pins them; otherwise the bulk window becomes durable with the next `FULL` commit or checkpoint, and until then only the archive holds those blocks). A pass at the tip applies one or two blocks and never enters it; a node that is 8 or more rounds behind does, for the seconds it takes to catch up.

**Step 3 (#2316): fewer WAL checkpoints during the bulk apply.** SQLite checkpoints the tracker WAL once it holds 1,000 frames (about 4 MB) and every checkpoint `fsync`s on the apply thread. While `set_bulk_apply(true)` the threshold is `BULK_AUTOCHECKPOINT_FRAMES` = 15,000 frames (about 62 MB, below the 64 MiB `DEFAULT_TRACKER_WAL_SIZE_LIMIT` of DIV-008), held per connection in `SqliteLedger::wal_autocheckpoint` and read by the WAL hook of `follow_timing`; `set_bulk_apply(false)` restores 1,000 and checkpoints. Small-corpus replay on ext4: 264 to 168 `fsync`s, wall 1.50 to 1.66 s to 1.38 to 1.39 s. The WAL is a recovery log, not state: a larger one only means a longer replay of it at the next open after a crash (about 62 MB at most), and no committed byte is lost or reordered.

**Why the crash model still holds.** `commit_block` makes the archive rows of a block durable BEFORE it issues the tracker `COMMIT` (DIV-009), and that is unchanged. With the tracker at `NORMAL` a power loss can lose an unsynced suffix of tracker commits (the WAL's cumulative checksum makes the surviving part a prefix), never an archive row the tracker depends on. The ledger is then in the state "tracker <= archive" that `reconcile_cross_file` classifies as `Consistent` and that a crash between the two commits already produced, only further behind: the catchup loop re-applies the rounds the tracker lost (`put_block` replaces the existing row). A process crash (no power loss) loses nothing in either mode. go's own tracker is always behind its block database for the same reason.

**Wire / consensus impact.** None: identical blocks, identical state, identical bytes; the replay-corpus final-state equality gate is unchanged.

**How parity is proven.** `bulk_apply_sync_test.rs`: the pragma levels (tracker 1, archive 2 in bulk; restored after; a configured lower level never raised; a configuration change during bulk keeps the tracker lowered) and recovery from a tracker lagging the archive by 1, 2, 7, 40 and 59 blocks (the tracker files as they were `k` blocks ago, the archive as it is now): the ledger reopens, reports round `last - k`, and after the loop re-commits the lost rounds ends on exactly the state, rounds, blocks and certificates of an uninterrupted run. `catchup_service` tests pin when the mode is entered and left. Measured (i7-13700, WSL2 ext4, small corpus, n = 3): replay wall 5.4 / 6.2 / 5.8 s to 3.7 / 3.9 / 3.7 s (go 1.2 to 1.35 s); on tmpfs it is unchanged (1.5 to 1.6 s), as expected.

**Step 2: staged block archive rows.** With the tracker at `NORMAL` the block file still cost one `fsync` per block (the DIV-009 archive commit), 2,000 of them in the replay: the ext4 replay took 3.5 to 3.6 s, and 1.65 to 1.80 s with that `fsync` switched off (an unsafe measurement only). During a bulk apply `commit_block` therefore does not commit the block's buffered archive writes to the block file; it appends them to `algod_rust_staged_archive` in the TRACKER, inside the block's own tracker transaction, so they commit atomically with the block's tracker rows (one file, one WAL commit, no extra `fsync`). They are moved to the block file in ONE transaction (one `fsync`) every `STAGE_MAX_BLOCKS` (64) blocks, when the bulk apply ends (`set_bulk_apply(false)`), before any archive write outside a block span (`put_block`, `put_block_cert`, a header-only row, `forget_before`: the staged writes go first, in order), and at the next open if the process stopped before (`recover_staged_archive`, at the start of `init`, before anything reads the archive). A move commits the block file first and deletes the staged rows second, in two transactions, so a crash in between only repeats it: the writes are idempotent upserts, certificate updates and prunes applied in their original order. Readers on the ledger connection find staged blocks through the same buffer lookup as the open span's writes (`buffered_block`, `get_block_cert`, the row-existence check of `put_block_cert`); the read pool, which reads the block file, sees a miss at a committed round and falls back to the ledger, and the staged rounds are also in its in-flight marker. **Crash model:** whatever survives (process crash or power loss, any WAL prefix of the tracker and of the block file) has every committed round's block either in the block file or in the staged rows of the same tracker commit, so the tracker is never durable ahead of its blocks, and the next open restores the block file to at least the tracker. Measured (small corpus, ext4, n = 3, go alongside): 3.46 / 3.58 / 3.60 s (step 1) to **1.67 / 1.66 / 1.66 s**, go 1.24 to 1.30 s. On tmpfs, where `fsync` is free, the extra copy of each block through the tracker costs a little (1.36 to 1.39 s to 1.46 to 1.50 s). A block in the staged set is not in the block FILE yet: another process reading that file directly (not through the ledger or its read pool) sees it at most 64 blocks or one bulk-apply end later. `max_block_round_in_blockdb` reads the file and is only used at open (after the recovery) and in tests. Details settled in review (PR #2335): staging also continues after the bulk apply ends while older blocks are still staged (a move that failed or was deferred because a span was open), so no block reaches the file before the staged blocks ahead of it; a move deletes exactly the staged rows it moved (`seq <= staged_max_seq`, also at open), never rows another ledger instance on the same files staged meanwhile; if moves keep failing (the block file is unwritable), a block commit is refused once 4 x 64 blocks are staged, as the per-block archive commit refused it before, instead of piling blocks up in memory; a staged header-only row (a block committed without `put_block`) is readable before the move; and a block's rounds are removed from the orphan list once its tracker commit succeeds, so a stale orphan entry left by a failed delete can no longer delete a committed block later (that last one also fixes the same, harder to reach, flaw of the DIV-009 path). **Downgrade:** a binary without this change, opening a tracker that a crash during a bulk apply left with staged rows, sees the tracker ahead of its block file and refuses it; run the new binary once to move them.

**How to switch back.** Make `BULK_APPLY_AFTER` unreachable (`u64::MAX`), or make `effective_tracker_synchronous` return the configured level; for step 2 alone, make `stage_pending_archive` return `Ok(false)` (the block file is then written per block as in DIV-009).

**How go-algorand could port it.** Nothing to port: go already commits blocks in groups and flushes trackers in the background; this change brings algod-rust closer to that.

### DIV-012 — SQLite temporary storage stays in memory

**Status:** landed (#2316, 2026-11-14).

**What go-algorand does.** It opens its ledger databases through go-sqlite3 with SQLite's default `temp_store` (the compile-time default, a file). A transaction that makes many page changes inside a SAVEPOINT (its per-group rollback points) keeps the rolled-back-page copies in a sub-journal that SQLite spills to a temp file once it passes 64 KiB.

**What algod-rust did.** The same, through rusqlite's bundled SQLite. A `perf`/`strace` attribution of the small-corpus replay (2,000 blocks, ext4) showed 213 MB of its 380 MB of written bytes going to deleted temp files (44,156 writes of about 4.8 KB), more than the tracker WAL (140 MB), and `subjournalPageIfRequired` at 6.4% of the samples.

**What algod-rust does instead.** `SqliteLedger::init` runs `PRAGMA temp_store=MEMORY` on the ledger connection, so sub-journals, statement journals and temporary b-trees stay in memory. After the change the replay writes no temp file bytes (strace: tracker WAL 140 MB, tracker 19 MB, block WAL 9 MB, block file 8 MB), 177 MB in total. A single block's sub-journal is bounded by the pages that block changes, so the memory cost is small.

**Wire / consensus impact.** None. Nothing in a database file, a block, a certificate or a response changes; the pragma only decides where SQLite holds data that exists inside one open transaction.

**How parity is proven.** `crates/core/algo-ledger/tests/temp_store_test.rs`: the pragma reads back `2`, and a savepoint that changes 6,000 existing accounts opens no deleted temp file (it opens one when the pragma is `DEFAULT`; both tests were red without the change). The replay-corpus final-state gate and the DIV-009/011 crash suites are unchanged.

**How to switch back.** Remove the pragma in `SqliteLedger::init`.

**How go-algorand could port it.** Add `_temp_store=memory` to the go-sqlite3 connection string of the tracker and block databases, if write amplification during catchup matters there too.
