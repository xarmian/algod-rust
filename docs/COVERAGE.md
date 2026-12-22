# Test Coverage

How coverage is measured, reported, and gated in algod-rust, and the practices
we expect from contributors. Introduced by issue #440.

## Why we measure coverage

algod-rust is consensus-critical software. An untested branch in the AVM
interpreter, ledger apply logic, or transaction validation is not just an
ordinary bug risk — it is a potential chain fork. Coverage does **not** prove
correctness (the conformance harness against go-algorand does that); it proves
that the test suite actually *reaches* the code. The two are complementary:

- **Fixtures / conformance** — prove behavior matches go-algorand
  byte-for-byte for the inputs we have.
- **Coverage** — exposes which code paths no fixture or unit test exercises,
  so we know where conformance evidence is missing and can prioritize fixture
  generation in `algo-fixtures`.

## Tooling

We use [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov) —
source-based LLVM instrumentation, the current best practice for Rust. It is
accurate at region (branch) granularity, covers unit, integration, and doc
tests, and works on both Linux and Windows. We deliberately do not use
ptrace-based tools (e.g. older `tarpaulin` modes): they are Linux-only and
less accurate.

### Running locally

```bash
cargo install cargo-llvm-cov          # one-time; also: rustup component add llvm-tools-preview
make coverage                          # HTML report, opens in browser
make coverage-lcov                     # lcov.info for editor integrations (e.g. Coverage Gutters)
```

Both targets instrument the default `cargo test --workspace` targets. The
Docker-backed e2e suites (localnet, mixed-cluster, relay) are feature/env-gated
and excluded, so no go-algorand binaries or libsodium are needed.

To see which lines of the shipped code no test reaches, take the `lcov`
artifact of a CI run (or `make coverage-lcov`) and, on the same revision:

```bash
python3 scripts/coverage_production.py lcov.info                                 # totals and per crate
python3 scripts/coverage_production.py lcov.info --missed crates/core/algo-codec # missed lines per file
```

**Windows note:** run from a shell where `cargo` is on PATH (the MSVC
developer environment via `vcvarsall.bat` if your setup requires it). Golden
fixture tests require LF checkouts — see `.gitattributes`; a CRLF-mangled
checkout fails `block_json_test` regardless of coverage tooling.

## Two figures: Codecov's and production code

Codecov counts every line of a `src` file, the `#[cfg(test)]` modules included.
Half of the lines it sees are test code, which is nearly always covered, so its
figure is several points higher than the coverage of the code the node ships.
Read the **production code** figure in the summary of the Coverage job (from
`scripts/coverage_production.py`) when judging how well the node is tested;
Codecov's figure is what the thresholds below are checked against.

## CI pipeline

`.github/workflows/coverage.yml` runs once a day and on manual dispatch, not on
pull requests:

1. The workspace tests run under cargo-nextest in an instrumented release build,
   without retries: a race fails the job. Doctests are not part of this run.
2. The multi-process tests in `bin/algod-rust/tests/` run next, two at a time.
   They start real nodes on loopback and are `#[ignore]`d elsewhere, so this is
   the only job that runs them. A node must be stopped with
   `common::stop_node` (SIGTERM): a process that is killed writes no profile,
   and nothing it ran is counted.
3. The LCOV file and a browsable HTML report are attached as workflow
   artifacts (14-day retention), and the production code figure is written to
   the job summary. Files under `tests/` and `benches/` are left out.
4. The LCOV file is uploaded to [Codecov](https://codecov.io), which drives the
   status checks below.

The tests against a live go-algorand node (`live_*`, mixed cluster) run in their
own workflows and are not counted here.

> **Setup:** the repository needs a `CODECOV_TOKEN` Actions secret (Codecov
> requires a token for non-fork uploads). Until it is configured, the workflow
> still runs and publishes artifacts; only the Codecov upload is skipped.

## Thresholds and gating (`codecov.yml`)

| Check | Scope | Rule |
|---|---|---|
| `project` | `crates/core`, `crates/node`, `bin` | overall coverage may not drop more than **0.5%** |
| `patch` | `crates/core`, `crates/node`, `bin` | new/changed lines must be **≥ 80%** covered |
| `tooling` | `crates/tools` | reported, **informational only** (never blocks) |

Components (`core`, `node`, `bin`, `tools`) give a per-area breakdown in the
PR comment and the Codecov UI.

### What the tests must prove

The aim is that every production line is reached by a test **that compares with
go-algorand**. A number reached any other way is worth nothing here:

- **Expected values come from go**: a ported go test, or a fixture written by a
  go program (`tools/*-oracle`, `algo-fixtures`). Never copy what the Rust code
  returns today into an assertion.
- **A new test that disagrees with go has found a bug.** File an issue and fix
  the Rust code.
- **Delete code nothing calls** instead of testing it
  (`scripts/find_unused_code.py` lists candidates). If go has the same function,
  first check that the Rust side is not missing the call.
- Lines that stay uncovered (I/O errors that cannot be provoked, code for
  another platform) are listed with the reason in issue #2875 or its
  sub-issues, not hidden with an exclusion.

## Best practices for contributors

- **Every new opcode, REST handler, or ledger rule lands with tests for both
  the success path and the rejection/error paths.** For AVM work, cover the
  version-gating boundary (opcode available at vN, rejected at vN−1).
- **Prefer conformance fixtures over hand-written expectations** where
  go-algorand output can be captured — coverage tells you *where* a fixture is
  missing; `make fixtures` / `algo-fixtures` produce it.
- **Read the region (branch) numbers, not just line coverage** — a line with a
  `?`/`match`/short-circuit can be "covered" while half its branches never
  ran. The HTML report shows uncovered regions inline.
- **Coverage exclusions are exceptional.** Use
  `#[cfg_attr(coverage_nightly, coverage(off))]` (or an entry in
  `codecov.yml` `ignore`) only for genuinely unreachable/uninstrumentable code
  (e.g. `unreachable!` arms mandated by exhaustiveness), and justify every
  exclusion in review.
- **Don't write tests to move the number.** If a threshold blocks a PR, the
  right fix is a test that pins real behavior (ideally against a go-algorand
  fixture), not a test that merely executes lines.
- **A dropped threshold is a conversation, not a workaround.** If gating is
  wrong for a legitimate change (e.g. large generated code), adjust
  `codecov.yml` in the same PR with a rationale in the description.
