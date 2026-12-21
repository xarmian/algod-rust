# Phase 27 Validation — go-algorand v5.1.2-stable Parity

_Status: **complete** (2026-12-22)._

Phase 27 moves algod-rust's parity target from go-algorand `v5.1.1-stable`
to `v5.1.2-stable` (tags in range: `v5.1.2-beta`, `v5.1.2-stable`, identical
trees; no protocol upgrade, ML-DSA native accounts are gated on `vFuture`).
Evidence map for [`docs/PHASE27_PROPOSAL.md`](PHASE27_PROPOSAL.md) and
[`docs/epics/Epic-35-Go-Algorand-v5.1.2-Parity.md`](epics/Epic-35-Go-Algorand-v5.1.2-Parity.md).
Tracking epic: [#2798](https://github.com/xarmian/algod-rust/issues/2798).

## Close-out (2026-12-22)

- No `phase:27` issue is open except the epic itself, which this document closes.
- `python3 scripts/phase17_parity_delta.py check --tag v5.1.2-stable --go-algorand ../go-algorand`
  exits 0, with the go checkout at `v5.1.2-stable`. Its output is under
  [Test parity](#test-parity).
- The CI ratchet `docs/phase17/pending_unclassified.tsv` is empty and deleted.
- Release-notes and tag re-check: no tag newer than `v5.1.2-beta` and
  `v5.1.2-stable` exists upstream, and every bullet of both notes is accounted
  for in [Release notes](#release-notes).
- No new `DIV-` entry.

## Criteria and evidence

| Area | Evidence |
|---|---|
| Pin sweep and `repin` (#2799) | PR #2831; the remaining live-pin strings in two workflows and the algokey README are fixed in the close-out PR. |
| ML-DSA native accounts `m4` / `m6` / `m8`, `vFuture` (#2800) | PR #2832 |
| State-proof required msgp fields (#2801) | PR #2833 |
| State-proof verifier check order, signature cache, Falcon error text (#2802) | PR #2835; DIV-001 evidence re-verified |
| Proposal payset inner-transaction nesting cap (#2803) | PR #2836 |
| Effects of earlier group members when executing a group (#2834, found in #2803) | PR #2844 |
| Deferred payload: decoded once, canonical encoding checked (#2804) | PR #2837 |
| Agreement restart and failed crash-state write (#2805) | PR #2841 |
| Crypto verifier quit and shutdown (#2806) | PR #2842 |
| Inner-error attributes, `approval-program-hash` (#2807) | PR #2845 |
| Pool recompute deferral, app-call reserve, skipped re-verification (#2808) | PR #2846 |
| Tx handler P2P threshold, hybrid bridge limiter (#2809) | PR #2847 |
| Websocket incoming limits, 412 body, read timeout (#2810) | PR #2848 |
| Per-origin open-connection limit (#2811) | PR #2849. The 10 s bound on the TLS handshake has no test of its own. |
| Response deadlines and block memory limits (#2812) | PR #2850 |
| Peer message filter, bulk-queue responses (#2813) | PR #2852 |
| Tx-backlog rate limiter (#2814, #2839) | PRs #2853, #2858 |
| DHT address filter (#2815) | PR #2854 |
| P2P stream setup and peer protection (#2816, #2817) | PR #2855 |
| Stake-priority handshake (#2838, found in #2813) | PR #2859 |
| algokey: ed25519 from the seed, ML-DSA keys (#2818) | PR #2856 |
| kmd `swagger.json` (#2819) | PR #2857 |
| Participation registry write queue (#2824) | PR #2861 |
| Residual test-parity rows (#2820, #2821, #2822, #2823, #2825, #2826) | PR #2863 |
| Live REST conformance and mixed cluster against go v5.1.2 | [Live evidence](#live-evidence) |

Two defects older than this phase were found and fixed during it. They are not
`phase:27` issues:

- #2843 (PR #2864), found in #2824: after a key renewal the node signed with the
  old key.
- #2860 (PR #2862), found while the open soak reports were checked: an account
  that was created and emptied in one transaction still counted as non-empty, so
  algod-rust refused valid mainnet blocks. Ten nightly mainnet soaks from
  2026-12-07 to 2026-12-16 stopped for this reason. The same PR deletes the row
  and the trie element of an emptied account, as go does.

Other differences from go that are older than this phase and were closed next to
it: gossip listener timeouts and header limits (#2865), backlog congestion and
limiter order (#2866), pubsub settings (#2867), and, in PR #2873, announced
observed addresses (#2840), dials from the listen port (#2871) and dials to DNS
names (#2872).

## Live evidence

Runs of the CI workflows with go `v5.1.2-stable` nodes, all successful:

| Workflow | Run | Commit |
|---|---|---|
| Dual-node REST conformance | [50906795781](https://github.com/xarmian/algod-rust/actions/runs/50906795781) | `4f0c6359` |
| Consensus cluster, 3 go + 1 Rust, rich workload | [50906779399](https://github.com/xarmian/algod-rust/actions/runs/50906779399) | `4f0c6359` |
| P2P consensus soak | [50906784767](https://github.com/xarmian/algod-rust/actions/runs/50906784767) | `4f0c6359` |
| P2P transport interop | [50906801866](https://github.com/xarmian/algod-rust/actions/runs/50906801866) | `4f0c6359` |
| Transaction gossip topology | [50906789896](https://github.com/xarmian/algod-rust/actions/runs/50906789896) | `4f0c6359` |

`4f0c6359` is `main` with every `phase:27` issue merged. What the consensus
cluster run shows (103 of 103 checks):

- Rust proposed 29 of 300 rounds, and the go nodes committed those blocks. The
  300 blocks were compared byte for byte on the four nodes, with no mismatch.
- The payments, asset, application (34 transactions with inner transactions) and
  heartbeat transactions of the workload got the same admission decision from
  both implementations in every case. The Rust node refused no go proposal, so the
  proposal screening of #2803 lets valid blocks through. That it refuses what go
  refuses is shown by the unit tests of #2803, not by this run.
- The Rust node answered the priority challenge of all three go relays (#2838).
- Malformed votes, proposals and array-form messages got the same answer from
  both, and the chain went on.

The P2P fixes that came after `4f0c6359` had their own runs on the branches of PR
#2870 (50912982860, 50912988147, 50912992956) and PR #2873 (50921897551,
50921903273, 50921908503), all successful.

The mainnet soak with the fix of #2860
([50896661564](https://github.com/xarmian/algod-rust/actions/runs/50896661564))
followed mainnet from round 68090000 to 68103687 without a failed block. It does
not prove that fix: the five soaks before it were green without the fix, as no
such block came up. The proof is `empty_account_tests.rs` in `algo-ledger`, which
runs the shape of mainnet block 67932096. The nightly
aramidmain soak is still red. Its issues are open and are not part of this phase.

## Release notes

| Upstream | Disposition |
|---|---|
| #6845 approval program hash in inner create errors | #2807 |
| #6837 skip `verifyForPendingBlock` | #2808 |
| #6828 failed crash-state write | #2805 |
| #6840 peer versions in gossip errors | #2810 |
| #6842, #6844 P2P protection and stream setup | #2816, #2817 |
| #6827 participation registry deadlock | #2824 |
| #6834 ed25519 key pair from the seed | #2818 |
| #6821 multisig types moved | #2819 (kmd swagger), #2820 to #2823 (rows) |
| #6822 ML-DSA native accounts | #2800 |
| #6843 filesystem walk errors in `IsEmpty` | #2814 |
| #6859 libp2p dependencies | not applicable: wire-neutral |
| #6857 `FairQueue.Offer` cache | not applicable: Go performance only |
| #6855 `logfilter` exit code | not applicable: algod-rust has no logfilter |
| #6854 dependabot | not applicable |
| Unitemised hardening (`bb6ad30bb`) | #2801 to #2806, #2808 to #2815, from the diff |

## Test parity

`docs/phase27/test_parity_delta.md`: 3,397 → 3,463 Go tests in the report; 66
added, 0 removed, 14 moved, 93 body-changed.

```text
pin: v5.1.2-stable; rows: 3463; inventory: 3463
  matched-1:1: 1393
  matched-1:many: 1016
  matched-many:1: 310
  partial: 3
  out-of-scope: 741

accepted `partial` rows (user decision, issue #2557; notes in each row):
  - TestUnstakedNetworkLinearGrowth  (docs/phase17/parity_agreement.md:65)
  - TestStakedNetworkQuadricGrowth  (docs/phase17/parity_agreement.md:66)
  - TestAgreementSynchronousFuture5_DynamicFilterRounds  (docs/phase17/parity_agreement.md:274)

OK - parity map is pinned, complete, and gap-free (except the accepted `partial` rows above)
```

## Known limitations

- The 3 accepted `partial` rows of Phase 26 (user decision, issue #2557) remain:
  `TestUnstakedNetworkLinearGrowth`, `TestStakedNetworkQuadricGrowth`,
  `TestAgreementSynchronousFuture5_DynamicFilterRounds`.
- The hostile-peer limits (#2809 to #2816) are proven by unit and integration
  tests. The live clusters show that they do not disturb normal peers, not that
  each limit triggers.
