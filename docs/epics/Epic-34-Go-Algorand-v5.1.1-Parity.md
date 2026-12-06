# Epic: go-algorand v5.1.1-stable parity

Tracks moving algod-rust's parity target from go-algorand `v5.0.5-stable` to
`v5.1.1-stable`, per the `algod-version-upgrade` skill. GitHub epic issue:
[#2559](https://github.com/xarmian/algod-rust/issues/2559).

## Stage 1 — Tags in range

- `OLD` = `v5.0.5-stable` (`31186e99a69e74483ad95e9ce872903b74758abf`)
- `NEW` = `v5.1.1-stable` (`0cb826e3fb62ccb5666cbb1552d840585ac3cfe5`)
- `TAGS_IN_RANGE` = `{v5.1.0-beta, v5.1.1-beta, v5.1.1-stable}`

## Stage 2 — Classified inventory

See `docs/PHASE26_PROPOSAL.md`. Test-parity delta: 294 added / 91 removed /
234 body-changed (`docs/phase26/test_parity_delta.md`).

## Stage 6 — Sub-issues (dependency order)

- [x] #2558 — pin sweep + `repin`
- [x] #2543 — ConsensusParams / fnet5
- [x] #2544 — grouped heartbeats, group duplicates
- [x] #2546 — SigScheme registry (Falcon-512, `ed`)
- [x] #2547 — `ls` scheme
- [x] #2548 — RequireLogicSigArgAccess
- [x] #2545 — ledger eval changes
- [x] #2549 — AVM v14
- [x] #2550 — TEAL corpus parity
- [x] #2553 — state-proof path lengths
- [x] #2552 — agreement
- [x] #2551 — verified-txn cache / pool / txHandler
- [x] #2554 — network
- [x] #2555 — REST API / simulate
- [x] #2556 — tools
- [x] #2557 — residual test-parity sweep

## Epic-level acceptance criteria

- [x] No `phase:26` issue open.
- [x] `python3 scripts/phase17_parity_delta.py check --tag v5.1.1-stable --go-algorand ../go-algorand` exits 0 (partial = 0 except the 3 user-accepted named rows).
- [x] Full gate + live mixed-cluster against v5.1.1-stable Go nodes.
- [x] `docs/PHASE26_VALIDATION.md` written.
- [x] Close-out completeness re-check of the upstream releases page.

## Close-out (2026-12-06)

All sub-issues and follow-ups are closed, the last being #2742, #2759, #2761
and #2762. `phase17_parity_delta.py check --tag v5.1.1-stable --go-algorand
../go-algorand` exits 0. Every PR in the `gh release view` notes of
`v5.1.0-beta` / `v5.1.1-beta` / `v5.1.1-stable` maps to a sub-issue or a
non-goal (see `docs/PHASE26_VALIDATION.md` "Close-out"). Live evidence:
`docs/PHASE26_VALIDATION.md`.
