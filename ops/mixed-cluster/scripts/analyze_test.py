#!/usr/bin/env python3

# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Unit tests for the issue #470 verifier logic added to analyze.py.

Run directly (no pytest dependency):

    python3 ops/mixed-cluster/scripts/analyze_test.py
    # or
    make consensus-cluster-analyzer

The TDD requirement in issue #470 is "each new verifier assertion first
demonstrated failing against a recorded soak from the *non*-participating
topology (or a doctored dataset), then passing on the participating one".
Every check below therefore has BOTH a negative case built from the
observer topology's data shape (Rust address absent from the proposer
histogram / no attest lines in the log) and a positive case built from
the real numbers observed on the participating cluster.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import analyze  # noqa: E402

# The 30/30/30/10 template.json split: three Go accounts and the Rust one.
GO1 = "A" * 58
GO2 = "B" * 58
GO3 = "C" * 58
RUST = "GACNGSR26F4WW5CDFQ2MOFWEUN2BVAVNBI5OCOV7LRHIE2KSWIV22PKQC4"

ANALYZE_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "analyze.py")
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
# Rounds 35-95 of Nightly P2P Consensus Soak run 35977230012's real
# soak.jsonl (issue #1590): every block-header ts delta is exactly
# MaxTimestampIncrement (25 s) because Tier 2 resumed Tier 1's 40-minute-old
# chain, while the per-node commit_ts_utc show the cluster closing rounds
# every ~2.7 s.
STALE_GENESIS_FIXTURE = os.path.join(
    FIXTURES, "issue-1590-stale-genesis-catchup.jsonl")


class ProposerShareTest(unittest.TestCase):
    """#470 §1 — proposer-share statistics."""

    def test_observer_topology_zero_rust_proposals_fails(self):
        """Negative case: the pre-#469 observer topology.

        The Rust node held no participation keys, so its address never
        appears in the proposer histogram at all. That MUST fail, and
        must fail on the explicit zero gate rather than only on sigma.
        """
        hist = {GO1: 70, GO2: 65, GO3: 65}
        res = analyze.proposer_share_check(hist, RUST, 0.10, 3.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["rust_proposals"], 0)
        self.assertEqual(len(res["failures"]), 1)
        self.assertIn("ZERO", res["failures"][0])

    def test_real_participating_run_passes(self):
        """Positive case: the actual #482 soak — 13 of 200 at p=0.10.

        mu = 20, sd = 4.243, z = -1.65. Must pass at the 3σ default.
        """
        hist = {GO1: 64, GO2: 62, GO3: 61, RUST: 13}
        self.assertEqual(sum(hist.values()), 200)
        res = analyze.proposer_share_check(hist, RUST, 0.10, 3.0)
        self.assertTrue(res["ok"], res["failures"])
        self.assertEqual(res["rust_proposals"], 13)
        self.assertAlmostEqual(res["expected"], 20.0)
        self.assertAlmostEqual(res["sd"], 4.2426, places=3)
        self.assertAlmostEqual(res["z"], -1.6499, places=3)
        self.assertFalse(res["normal_approx_weak"])

    def test_two_sigma_would_have_flagged_the_real_run(self):
        """Documents *why* the default is 3 sigma and not 2 sigma."""
        hist = {GO1: 64, GO2: 62, GO3: 61, RUST: 13}
        res2 = analyze.proposer_share_check(hist, RUST, 0.10, 2.0)
        self.assertTrue(res2["ok"], "2 sigma still accepts z=-1.65, but barely")
        self.assertLess(abs(res2["z"]), 2.0)
        self.assertLess(2.0 - abs(res2["z"]), 0.36, "only 0.35 sigma of headroom")
        # Two fewer wins on the same 200-round window and a 2-sigma gate
        # would have failed a healthy run: 11/200 gives z = -2.12.
        hist_two_less = {GO1: 66, GO2: 62, GO3: 61, RUST: 11}
        res3 = analyze.proposer_share_check(hist_two_less, RUST, 0.10, 2.0)
        self.assertFalse(res3["ok"])
        # The same data is comfortably inside the 3-sigma default.
        res4 = analyze.proposer_share_check(hist_two_less, RUST, 0.10, 3.0)
        self.assertTrue(res4["ok"], res4["failures"])

    def test_over_proposing_also_fails(self):
        """The bound is two-sided: a 50% share at p=0.10 is a bug too."""
        hist = {GO1: 50, GO2: 25, GO3: 25, RUST: 100}
        res = analyze.proposer_share_check(hist, RUST, 0.10, 3.0)
        self.assertFalse(res["ok"])
        self.assertIn("out of bound", res["failures"][0])
        self.assertGreater(res["z"], 3.0)

    def test_small_sample_flags_weak_normal_approximation(self):
        hist = {GO1: 27, RUST: 3}
        res = analyze.proposer_share_check(hist, RUST, 0.10, 3.0)
        self.assertTrue(res["normal_approx_weak"])
        self.assertTrue(res["ok"], res["failures"])

    def test_no_proposer_data_fails_rather_than_dividing_by_zero(self):
        res = analyze.proposer_share_check({}, RUST, 0.10, 3.0)
        self.assertFalse(res["ok"])
        self.assertIsNone(res["observed_fraction"])
        self.assertIn("no blocks", res["failures"][0])

    def test_malformed_stake_fraction_rejected(self):
        for bad in (0.0, 1.0, -0.5, 2.0):
            res = analyze.proposer_share_check({GO1: 10, RUST: 1}, RUST, bad, 3.0)
            self.assertFalse(res["ok"], f"stake_fraction={bad} should be rejected")
            self.assertIn("stake-fraction", res["failures"][0])


class ParticipationLogTest(unittest.TestCase):
    """#470 §3 — vote-step coverage parsed from the Rust node log."""

    # Verbatim shape of a real line (ANSI escapes included, as they
    # survive `docker logs > file`).
    ATTEST_LINE = (
        "2026-08-22T13:37:52.276556Z \x1b[32m INFO\x1b[0m "
        "algo_agreement::service: attested to ProposalValue {{ "
        "original_period: Period(0), original_proposer: Address(3004d34a3af1796b), "
        "block_digest: Digest(99194c69), encoding_digest: Digest(648df563) }} "
        "at ({round}, {period}, {step})"
    )

    def line(self, rnd, period, step):
        return self.ATTEST_LINE.format(round=rnd, period=period, step=step)

    def test_observer_topology_log_has_no_attests(self):
        """Negative case: a node with no partkeys never attests."""
        text = "\n".join(
            [
                "2026-08-22T13:37:23Z  INFO algod_rust: starting consensus participation",
                "2026-08-22T13:37:25Z  INFO algo_agreement::player: round start round=10",
                "2026-08-22T13:37:27Z  INFO algo_agreement::service: committed round 10",
            ]
        )
        parsed = analyze.parse_rust_participation_log(text)
        self.assertEqual(parsed["attests_total"], 0)
        check = analyze.step_coverage_check(parsed, ["soft", "cert"])
        self.assertFalse(check["ok"])
        self.assertIn("no 'attested to", check["failures"][0])

    def test_soft_and_cert_coverage_passes(self):
        text = "\n".join(
            [self.line(r, 0, "soft") for r in range(100, 110)]
            + [self.line(r, 0, "cert") for r in range(100, 110)]
        )
        parsed = analyze.parse_rust_participation_log(text)
        self.assertEqual(parsed["attests_total"], 20)
        self.assertEqual(parsed["steps"], {"soft": 10, "cert": 10})
        self.assertEqual(parsed["rounds_attested"], 10)
        self.assertEqual(parsed["first_round"], 100)
        self.assertEqual(parsed["last_round"], 109)
        self.assertEqual(parsed["period_advanced_rounds"], [])
        check = analyze.step_coverage_check(parsed, ["soft", "cert"])
        self.assertTrue(check["ok"], check["failures"])
        self.assertFalse(check["period_advancement_observed"])

    def test_cert_only_log_fails_the_soft_requirement(self):
        text = "\n".join(self.line(r, 0, "cert") for r in range(100, 110))
        parsed = analyze.parse_rust_participation_log(text)
        check = analyze.step_coverage_check(parsed, ["soft", "cert"])
        self.assertFalse(check["ok"])
        self.assertEqual(check["missing_steps"], ["soft"])

    def test_next_step_and_period_advancement_detected(self):
        text = "\n".join(
            [
                self.line(200, 0, "soft"),
                self.line(200, 0, "cert"),
                self.line(200, 0, "next"),
                self.line(200, 1, "soft"),
                self.line(200, 1, "cert"),
            ]
        )
        parsed = analyze.parse_rust_participation_log(text)
        self.assertEqual(parsed["period_advanced_rounds"], [200])
        self.assertEqual(parsed["periods"], {0: 3, 1: 2})
        check = analyze.step_coverage_check(parsed, ["soft", "cert", "next"])
        self.assertTrue(check["ok"], check["failures"])
        self.assertTrue(check["period_advancement_observed"])

    def test_next_plus_n_satisfies_a_next_requirement(self):
        """Step's Display renders steps > 3 as `next+N`."""
        text = "\n".join(
            [
                self.line(300, 0, "soft"),
                self.line(300, 0, "cert"),
                self.line(300, 2, "next+2"),
            ]
        )
        parsed = analyze.parse_rust_participation_log(text)
        self.assertIn("next+2", parsed["steps"])
        check = analyze.step_coverage_check(parsed, ["soft", "cert", "next"])
        self.assertTrue(check["ok"], check["failures"])

    def test_reproposals_counted(self):
        text = (
            "INFO algo_agreement::service: repropose to ProposalValue { x } "
            "at (400, 1, propose)"
        )
        parsed = analyze.parse_rust_participation_log(text)
        self.assertEqual(parsed["reproposals"], 1)
        self.assertEqual(parsed["period_advanced_rounds"], [400])

    def test_malformed_input_does_not_raise(self):
        for junk in ("", "\x00\x01\x02", "attested to at (,,)", "at (1, 2, )"):
            parsed = analyze.parse_rust_participation_log(junk)
            self.assertEqual(parsed["attests_total"], 0)


class CadenceTest(unittest.TestCase):
    """#470 §4 — block cadence gate."""

    def test_disabled_by_default(self):
        res = analyze.cadence_check({"n": 5, "mean": 99.0, "p95": 120.0}, 0.0, 0.0)
        self.assertTrue(res["ok"])

    def test_mean_and_p95_bounds(self):
        bt = {"n": 199, "mean": 2.6, "p95": 3.4}
        self.assertTrue(analyze.cadence_check(bt, 5.0, 6.0)["ok"])
        self.assertFalse(analyze.cadence_check(bt, 2.0, 0.0)["ok"])
        self.assertFalse(analyze.cadence_check(bt, 0.0, 3.0)["ok"])

    def test_no_samples_but_bound_requested_fails(self):
        res = analyze.cadence_check({"n": 0, "mean": None, "p95": None}, 5.0, 0.0)
        self.assertFalse(res["ok"])
        self.assertIn("no consecutive block pairs", res["failures"][0])

    # ── issue #1590: wall-clock cadence vs header-timestamp catch-up ────

    def test_wall_clock_distribution_is_preferred_over_header_ts(self):
        """The failing nightly's shape: header ts saturated at 25 s/round
        (MaxTimestampIncrement catch-up) while rounds actually closed
        every ~2.7 s. The gate must judge the wall-clock number."""
        header = {"n": 199, "mean": 13.64, "p95": 25.0}
        wall = {"n": 199, "mean": 2.69, "p95": 3.2}
        res = analyze.cadence_check(header, 10.0, 20.0, wall)
        self.assertTrue(res["ok"], res["failures"])
        self.assertEqual(res["source"], "wall_clock")
        # ... and it still gates for real when the wall clock is slow.
        slow = analyze.cadence_check(header, 10.0, 20.0,
                                     {"n": 199, "mean": 12.0, "p95": 30.0})
        self.assertFalse(slow["ok"])
        self.assertIn("wall_clock", slow["failures"][0])

    def test_falls_back_to_header_ts_without_commit_timestamps(self):
        """Pre-#1590 JSONL (no commit_ts_utc) keeps analyzing on header ts."""
        header = {"n": 50, "mean": 13.64, "p95": 25.0}
        for wall in (None, {"n": 0, "mean": None, "p95": None}):
            res = analyze.cadence_check(header, 10.0, 20.0, wall)
            self.assertFalse(res["ok"])
            self.assertEqual(res["source"], "block_header")

    def test_header_ts_catch_up_detection(self):
        # Steady 2/3 s header deltas after catch-up: nothing to flag.
        steady = analyze.block_ts_catch_up_check([2, 3, 3, 2, 3] * 20)
        self.assertFalse(steady["detected"])
        self.assertEqual(steady["saturated_pairs"], 0)
        # One 25 s delta could be a genuine stall — not the signature.
        one = analyze.block_ts_catch_up_check([2, 3, 25, 3, 2])
        self.assertFalse(one["detected"])
        # A run of MaxTimestampIncrement deltas is the stale-genesis signature.
        catching_up = analyze.block_ts_catch_up_check([25] * 105 + [2, 3] * 47)
        self.assertTrue(catching_up["detected"])
        self.assertEqual(catching_up["saturated_pairs"], 105)
        self.assertEqual(catching_up["max_timestamp_increment_s"], 25)
        # ... when the header ts were far behind wall clock (resumed chain).
        resumed = analyze.block_ts_catch_up_check(
            [25] * 105 + [2, 3] * 47, [2182.0 - 22.3 * i for i in range(199)])
        self.assertTrue(resumed["detected"])
        self.assertAlmostEqual(resumed["max_header_lag_s"], 2182.0)
        # A fresh chain's boot catch-up (the post-fix live run: block 1
        # captured 115 s behind wall clock, 5 saturated deltas, caught up
        # by round 6) is reported but NOT flagged as a resumed chain.
        boot = analyze.block_ts_catch_up_check(
            [25] * 5 + [2, 3] * 97, [114.7, 91.7, 69.7, 47.7, 25.7, 3.7] + [3.0] * 193)
        self.assertFalse(boot["detected"])
        self.assertEqual(boot["saturated_pairs"], 5)
        self.assertAlmostEqual(boot["max_header_lag_s"], 114.7)


class StaleGenesisRegressionTest(unittest.TestCase):
    """Issue #1590 — analyze the real failing nightly's JSONL (trimmed)."""

    def _summary(self):
        records = list(analyze.load_jsonl([STALE_GENESIS_FIXTURE]))
        self.assertTrue(records)
        return analyze.summarize(records, 5)

    def test_real_run_header_ts_saturated_but_wall_clock_fast(self):
        summary = self._summary()
        header = summary["block_time_s"]
        wall = summary["wall_block_time_s"]
        # Every consecutive header pair in the window is exactly +25 s.
        self.assertEqual(header["n"], 60)
        self.assertEqual(header["min"], 25.0)
        self.assertEqual(header["max"], 25.0)
        # ... while the cluster was closing rounds every ~3 s in real time.
        self.assertEqual(wall["n"], 60)
        self.assertLess(wall["mean"], 4.0)
        self.assertLess(wall["p95"], 5.0)
        self.assertGreater(wall["min"], 1.0)
        cu = summary["block_ts_catch_up"]
        self.assertTrue(cu["detected"])
        self.assertEqual(cu["saturated_pairs"], 60)
        # Round 35 was captured ~36 minutes behind wall clock.
        self.assertGreater(cu["max_header_lag_s"], 2000)

    def test_real_run_old_gate_failed_new_gate_passes(self):
        summary = self._summary()
        # What the nightly used to compute (header ts only): FAIL.
        old = analyze.cadence_check(summary["block_time_s"], 10.0, 20.0)
        self.assertFalse(old["ok"])
        # What it computes now (wall clock): PASS at the same bounds.
        new = analyze.cadence_check(summary["block_time_s"], 10.0, 20.0,
                                    summary["wall_block_time_s"])
        self.assertTrue(new["ok"], new["failures"])
        self.assertEqual(new["source"], "wall_clock")

    def test_cli_reports_catch_up_and_passes_cadence(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "summary.json")
            res = subprocess.run(
                [sys.executable, ANALYZE_PY, STALE_GENESIS_FIXTURE,
                 "--max-mean-block-time", "10", "--max-p95-block-time", "20",
                 "--json-out", out],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("MaxTimestampIncrement", res.stdout)
            self.assertIn("Cadence gate (wall_clock)", res.stdout)
            with open(out) as f:
                sidecar = json.load(f)
            self.assertTrue(sidecar["cadence"]["ok"])
            self.assertEqual(sidecar["cadence"]["source"], "wall_clock")
            self.assertTrue(sidecar["block_ts_catch_up"]["detected"])


class EndToEndCliTest(unittest.TestCase):
    """Drive analyze.py as a subprocess over a synthetic JSONL soak."""

    def _write_soak(self, path, rust_proposals, total=40):
        recs = [
            {"kind": "run_meta", "phase": "start"},
            {
                "kind": "run_meta",
                "phase": "baseline",
                "start_max_round": 0,
                "target_max_round": total,
                "start_round_by_node": {"go-node-1": 0},
                "nodes_rest": ["go-node-1"],
            },
        ]
        for r in range(1, total + 1):
            proposer = RUST if r <= rust_proposals else GO1
            recs.append(
                {
                    "kind": "node_round",
                    "round": r,
                    "node": "go-node-1",
                    "commit_ts_utc": "2026-08-22T13:00:{:02d}+00:00".format(r % 60),
                }
            )
            recs.append(
                {
                    "kind": "node_round",
                    "round": r,
                    "node": "go-node-2",
                    "commit_ts_utc": "2026-08-22T13:00:{:02d}+00:00".format(r % 60),
                }
            )
            recs.append(
                {
                    "kind": "block",
                    "round": r,
                    "proposer": proposer,
                    "block_ts_unix": 1000 + 3 * r,
                }
            )
        recs.append(
            {"kind": "run_meta", "phase": "target_reached", "total_elapsed_s": 1.0}
        )
        with open(path, "w") as f:
            for rec in recs:
                f.write(json.dumps(rec) + "\n")

    def _run(self, soak_path, extra):
        return subprocess.run(
            [sys.executable, ANALYZE_PY, soak_path] + extra,
            capture_output=True,
            text=True,
        )

    def test_cli_fails_on_zero_rust_proposals_and_passes_with_them(self):
        with tempfile.TemporaryDirectory() as d:
            none_path = os.path.join(d, "observer.jsonl")
            some_path = os.path.join(d, "participating.jsonl")
            self._write_soak(none_path, rust_proposals=0)
            self._write_soak(some_path, rust_proposals=4)

            bad = self._run(none_path, ["--rust-account", RUST])
            self.assertEqual(bad.returncode, 1, bad.stdout)
            self.assertIn("ZERO", bad.stdout)

            good = self._run(some_path, ["--rust-account", RUST])
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertIn("Rust proposer share", good.stdout)

            with open(some_path + ".summary.json") as f:
                sidecar = json.load(f)
            self.assertTrue(sidecar["acceptance_ok"])
            self.assertEqual(sidecar["rust_proposer_share"]["rust_proposals"], 4)
            self.assertTrue(sidecar["cadence"]["ok"])

    def test_cli_cadence_gate(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.jsonl")
            self._write_soak(path, rust_proposals=4)
            # Header ts are 3s apart and commit_ts_utc 1s apart by
            # construction; the gate judges the wall-clock (1s) number.
            ok = self._run(path, ["--max-mean-block-time", "2"])
            self.assertEqual(ok.returncode, 0, ok.stdout)
            bad = self._run(path, ["--max-mean-block-time", "0.5"])
            self.assertEqual(bad.returncode, 1, bad.stdout)
            self.assertIn("(wall_clock)", bad.stdout)

    def test_cli_participation_endpoint_gate(self):
        """#473 — the endpoint gate is opt-in and actually gates."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.jsonl")
            self._write_soak(path, rust_proposals=4)
            # Append #473 participation records to the same soak file.
            with open(path, "a") as f:
                for rec in participation_records():
                    f.write(json.dumps(rec) + "\n")

            ok = self._run(path, ["--require-participation-endpoint"])
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("Rust participation endpoint", ok.stdout)

            slow = self._run(path, [
                "--require-participation-endpoint",
                "--max-round-duration-ms", "500",
            ])
            self.assertEqual(slow.returncode, 1, slow.stdout)
            self.assertIn("not keeping pace", slow.stdout)

    def test_cli_participation_gate_fails_when_endpoint_absent(self):
        """A soak with no participation records must fail the opt-in gate."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.jsonl")
            self._write_soak(path, rust_proposals=4)
            res = self._run(path, ["--require-participation-endpoint"])
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("never answered", res.stdout)

    def test_cli_missing_rust_log_reports_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.jsonl")
            self._write_soak(path, rust_proposals=4)
            res = self._run(path, ["--rust-log", os.path.join(d, "nope.log")])
            self.assertEqual(res.returncode, 2)
            self.assertIn("cannot read --rust-log", res.stderr)



# ---------------------------------------------------------------------------
# Issue #473 — participation-endpoint records
# ---------------------------------------------------------------------------


def participation_records(votes_soft=100, votes_cert=100, proposals=4,
                          durations=(2800, 2900, 3100)):
    """A `participation` tick plus the terminal `participation_final`."""
    snapshot = {
        "votes_cast_total": votes_soft + votes_cert,
        "votes_cast_by_step": {"soft": votes_soft, "cert": votes_cert},
        "proposals_made": proposals,
        "proposal_rounds": proposals,
        "proposals_accepted": proposals,
        "proposals_rejected": 0,
        "reproposals": 0,
        "blocks_committed": 100,
        "vote_broadcast_failures": 0,
        "rounds_started": 100,
        "current_round": 101,
        "last_committed_round": 100,
        "round_duration": {
            "count": len(durations),
            "last_ms": durations[-1] if durations else 0,
            "min_ms": min(durations) if durations else 0,
            "max_ms": max(durations) if durations else 0,
            "mean_ms": sum(durations) // len(durations) if durations else 0,
            "sum_ms": sum(durations),
        },
        "round_start_to_first_vote": {
            "count": len(durations), "last_ms": 400, "min_ms": 380,
            "max_ms": 450, "mean_ms": 400, "sum_ms": 1200,
        },
        "round_start_to_proposal": {
            "count": proposals, "last_ms": 120, "min_ms": 100,
            "max_ms": 150, "mean_ms": 120, "sum_ms": 480,
        },
        "recent_rounds": [
            {
                "round": 98 + i,
                "start_to_first_vote_ms": 400,
                "start_to_commit_ms": d,
                "proposed": False,
                "proposal_accepted": False,
                "votes_cast": 2,
            }
            for i, d in enumerate(durations)
        ],
        "uptime_ms": 300000,
    }
    tick = {"kind": "participation", "node": "rust-node-4", "available": True,
            "votes_cast_total": snapshot["votes_cast_total"],
            "votes_cast_by_step": snapshot["votes_cast_by_step"]}
    final = {"kind": "participation_final", "node": "rust-node-4",
             "available": True, "snapshot": snapshot}
    return [tick, final]


class ParticipationEndpointTest(unittest.TestCase):
    """#473 — the endpoint replaces log-scraping as the participation proof."""

    def test_pre_473_soak_has_no_participation_section(self):
        """Negative/compat case: an old soak file must analyze unchanged."""
        summary = analyze.summarize([{"kind": "run_meta", "phase": "start"}], 5)
        self.assertIsNone(summary["rust_participation"])

    def test_summarizes_counters_and_timing(self):
        summary = analyze.summarize(participation_records(), 5)
        part = summary["rust_participation"]
        self.assertTrue(part["endpoint_ever_available"])
        self.assertEqual(part["votes_cast_total"], 200)
        self.assertEqual(part["votes_cast_by_step"]["soft"], 100)
        self.assertEqual(part["proposals_made"], 4)
        self.assertEqual(part["round_duration_ms"]["mean"], 2933)
        self.assertEqual(part["recent_round_duration_ms"]["n"], 3)
        self.assertEqual(part["recent_round_duration_ms"]["max"], 3100)

    def test_unavailable_endpoint_fails_the_check(self):
        """Negative case: the node never answered — pre-#469/#473 topology."""
        recs = [{"kind": "participation", "node": "rust-node-4",
                 "available": False, "reason": "not_participating"}]
        summary = analyze.summarize(recs, 5)
        part = summary["rust_participation"]
        self.assertFalse(part["endpoint_ever_available"])
        self.assertEqual(part["unavailable_reasons"], {"not_participating": 1})

        res = analyze.participation_endpoint_check(part, ["soft", "cert"])
        self.assertFalse(res["ok"])
        self.assertIn("never answered", res["failures"][0])

    def test_zero_votes_fails_the_check(self):
        summary = analyze.summarize(
            participation_records(votes_soft=0, votes_cert=0), 5
        )
        res = analyze.participation_endpoint_check(
            summary["rust_participation"], ["soft", "cert"]
        )
        self.assertFalse(res["ok"])
        self.assertIn("zero votes", res["failures"][0])

    def test_missing_step_fails_the_check(self):
        summary = analyze.summarize(participation_records(votes_cert=0), 5)
        # votes_cast_by_step still lists cert:0 — the check must key off the
        # required step actually being present with votes, not merely listed.
        part = summary["rust_participation"]
        part["votes_cast_by_step"] = {"soft": 100}
        res = analyze.participation_endpoint_check(part, ["soft", "cert"])
        self.assertFalse(res["ok"])
        self.assertIn("cert", res["failures"][0])

    def test_next_plus_n_satisfies_a_next_requirement(self):
        summary = analyze.summarize(participation_records(), 5)
        part = summary["rust_participation"]
        part["votes_cast_by_step"] = {"soft": 10, "cert": 10, "next+2": 3}
        res = analyze.participation_endpoint_check(part, ["soft", "cert", "next"])
        self.assertTrue(res["ok"], res["failures"])

    def test_round_duration_gate(self):
        summary = analyze.summarize(participation_records(), 5)
        part = summary["rust_participation"]
        ok = analyze.participation_endpoint_check(part, ["soft", "cert"], 5000)
        self.assertTrue(ok["ok"], ok["failures"])
        bad = analyze.participation_endpoint_check(part, ["soft", "cert"], 1000)
        self.assertFalse(bad["ok"])
        self.assertIn("not keeping pace", bad["failures"][0])

    def test_healthy_run_passes(self):
        summary = analyze.summarize(participation_records(), 5)
        res = analyze.participation_endpoint_check(
            summary["rust_participation"], ["soft", "cert"], 5000
        )
        self.assertTrue(res["ok"], res["failures"])
        self.assertEqual(res["missing_steps"], [])


def bc_rec(rnd, **kw):
    rec = {"kind": "block_compare", "round": rnd, "txn_count": 0, "complete": True, "identical": True,
           "hash_match": True, "nodes_compared": ["go-node-1", "go-node-2", "go-node-3", "rust-node-4"]}
    rec.update(kw)
    return rec


def rich_blockcompare():
    """A healthy rich run: payments, every non-payment type, inner + box evidence."""
    return [
        bc_rec(1),
        bc_rec(2, txn_count=2, types={"pay": 2}),
        bc_rec(3, txn_count=3, non_payment=True, types={"acfg": 1, "axfer": 1, "afrz": 1}, close_txns=1),
        bc_rec(4, txn_count=2, non_payment=True, types={"appl": 2}, inner_txn_txns=1, box_ref_txns=1),
    ]


def rich_workload(**extra):
    steps = [
        {"kind": "workload_step", "seq": 1, "op": "pay", "outcome": "confirmed", "expect": "confirmed",
         "ok": True, "round": 2, "txids": ["T" * 52]},
        {"kind": "workload_step", "seq": 2, "op": "app_call", "outcome": "confirmed", "expect": "confirmed",
         "ok": True, "round": 4, "txids": ["U" * 52]},
        {"kind": "workload_step", "seq": 3, "op": "pay_below_min_balance", "outcome": "rejected",
         "expect": "rejected", "ok": True, "txids": []},
        {"kind": "workload_summary", "steps": 3},
    ]
    return steps + list(extra.get("more", []))


class RichWorkloadTest(unittest.TestCase):
    """Issue #1674: cross-implementation agreement under the rich workload."""

    def check(self, wl=None, bc=None, **kw):
        return analyze.rich_workload_check(
            rich_workload() if wl is None else wl,
            rich_blockcompare() if bc is None else bc,
            **kw,
        )

    def test_healthy_run_passes(self):
        res = self.check()
        self.assertTrue(res["ok"], res["failures"])
        self.assertEqual(res["blockcompare"]["rounds_non_payment"], 2)
        self.assertEqual(res["workload"]["confirmed"], 2)
        self.assertEqual(res["workload"]["rejected"], 1)

    def test_rust_block_byte_mismatch_fails_with_the_diff(self):
        bc = rich_blockcompare()
        bc.append(bc_rec(5, txn_count=1, identical=False, mismatch_nodes=["rust-node-4"],
                         diff=["$.txns[0].dt.itx: length 1 != 0"]))
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("round 5", res["failures"][0])
        self.assertIn("rust-node-4", res["failures"][0])
        self.assertIn("dt.itx", res["failures"][0])
        self.assertEqual(res["mismatch_rounds"], [5])

    def test_block_hash_mismatch_fails(self):
        bc = rich_blockcompare() + [bc_rec(5, delta_match=True), bc_rec(
            6, delta_match=False, delta_mismatch_nodes=["rust-node-4"], delta_diff=["$.Hdr: missing"])]
        res = self.check(bc=bc)
        self.assertEqual(res["blockcompare"]["delta_rounds"], 2)
        self.assertEqual(res["failures"], ["state delta differs at round 6 on rust-node-4: $.Hdr: missing"])
        bc = rich_blockcompare() + [bc_rec(6, hash_match=False, hashes={"go-node-1": "a", "rust-node-4": "b"})]
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("block hash differs at round 6", res["failures"][0])

    def test_no_comparison_at_all_fails(self):
        res = self.check(bc=[])
        self.assertFalse(res["ok"])
        self.assertIn("no round was compared", res["failures"][0])

    def test_payment_only_run_does_not_prove_the_rich_paths(self):
        bc = [bc_rec(1), bc_rec(2, txn_count=2, types={"pay": 2})]
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        joined = " | ".join(res["failures"])
        self.assertIn("non-payment round", joined)
        self.assertIn("never on chain: axfer,acfg,appl", joined)
        self.assertIn("inner transactions", joined)
        self.assertIn("box references", joined)

    def test_coverage_requirements_can_be_relaxed(self):
        bc = [bc_rec(1), bc_rec(2, txn_count=1, non_payment=True, types={"appl": 1})]
        res = self.check(bc=bc, require_types=("appl",), require_coverage=False)
        self.assertTrue(res["ok"], res["failures"])

    def test_go_rust_admission_divergence_fails(self):
        wl = rich_workload(more=[{"kind": "workload_divergence", "seq": 3, "op": "close_account_with_assets"}])
        res = self.check(wl=wl)
        self.assertFalse(res["ok"])
        self.assertIn("close_account_with_assets", res["failures"][0])

    def test_workload_that_never_ran_fails(self):
        res = self.check(wl=[{"kind": "workload_meta"}])
        self.assertFalse(res["ok"])
        self.assertIn("no steps", res["failures"][0])

    def test_empty_workload_file_is_a_failure_not_a_pass(self):
        # Regression: CI run 37911992082 passed with an EMPTY workload.jsonl
        # (kmd never started) because empty input skipped every workload check.
        res = analyze.rich_workload_check([], [bc_rec(1), bc_rec(2)], workload_expected=True)
        self.assertFalse(res["ok"])
        joined = " | ".join(res["failures"])
        self.assertIn("no steps", joined)
        self.assertIn("non-payment round", joined)

    def test_confirmed_step_in_an_empty_round_fails(self):
        wl = rich_workload()
        wl[0]["round"] = 1  # round 1 carries no txns
        res = self.check(wl=wl)
        self.assertFalse(res["ok"])
        self.assertIn("empty round", " ".join(res["failures"]))

    def test_must_reject_step_that_was_accepted_is_a_failure(self):
        wl = rich_workload(more=[{"kind": "workload_step", "seq": 9, "op": "asset_send_frozen",
                                  "outcome": "confirmed", "expect": "rejected", "ok": False}])
        res = self.check(wl=wl)
        self.assertFalse(res["ok"])
        self.assertIn("asset_send_frozen", " ".join(res["failures"]))

    def test_must_confirm_step_that_failed_is_a_failure(self):
        wl = rich_workload(more=[{"kind": "workload_step", "seq": 9, "op": "app_create",
                                  "outcome": "rejected", "expect": "confirmed", "ok": False}])
        res = self.check(wl=wl)
        self.assertFalse(res["ok"])
        self.assertIn("app_create", " ".join(res["failures"]))

    def test_build_error_step_is_a_failure(self):
        wl = rich_workload(more=[{"kind": "workload_step", "seq": 9, "op": "pay_below_min_balance",
                                  "outcome": "error", "expect": "rejected", "ok": False}])
        self.assertFalse(self.check(wl=wl)["ok"])

    def test_optional_step_failure_is_only_a_note(self):
        wl = rich_workload(more=[{"kind": "workload_step", "seq": 9, "op": "maybe", "optional": True,
                                  "outcome": "rejected", "expect": "confirmed", "ok": False}])
        res = self.check(wl=wl)
        self.assertTrue(res["ok"], res["failures"])
        self.assertIn("maybe", res["notes"][0])

    def test_setup_abort_is_a_hard_failure(self):
        wl = rich_workload(more=[{"kind": "workload_abort", "scenario": "setup", "reason": "kmd never became ready"}])
        res = self.check(wl=wl)
        self.assertFalse(res["ok"])
        self.assertIn("setup", " ".join(res["failures"]))

    def test_any_scenario_abort_is_a_failure(self):
        wl = rich_workload(more=[{"kind": "workload_abort", "scenario": "asset", "reason": "URLError"}])
        self.assertFalse(self.check(wl=wl)["ok"])

    def test_missing_workload_summary_is_a_failure(self):
        wl = [r for r in rich_workload() if r["kind"] != "workload_summary"]
        res = self.check(wl=wl)
        self.assertFalse(res["ok"])
        self.assertIn("workload_summary", " ".join(res["failures"]))

    def test_one_missing_node_in_one_round_fails(self):
        bc = rich_blockcompare() + [bc_rec(5, complete=False, identical=False, missing=["rust-node-4"])]
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("rust-node-4", " ".join(res["failures"]))

    def test_allow_missing_tolerates_a_missing_node(self):
        bc = rich_blockcompare() + [bc_rec(5, complete=False, identical=False, missing=["go-node-3"])]
        res = self.check(bc=bc, allow_missing=True)
        self.assertTrue(res["ok"], res["failures"])

    def test_node_without_hash_fails(self):
        bc = rich_blockcompare() + [bc_rec(5, hash_match=False, hash_missing=["rust-node-4"], hashes={})]
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("rust-node-4", " ".join(res["failures"]))

    def test_coverage_of_the_soak_window_is_required(self):
        res = self.check(expected_rounds=100)
        self.assertFalse(res["ok"])
        self.assertIn("coverage", " ".join(res["failures"]))
        self.assertTrue(self.check(expected_rounds=4)["ok"])
        self.assertTrue(self.check(expected_rounds=4, min_compare_coverage=1.0)["ok"])
        self.assertFalse(self.check(expected_rounds=5, min_compare_coverage=1.0)["ok"])

    def test_rust_node_must_take_part_in_every_compared_round(self):
        bc = rich_blockcompare()
        bc[1]["nodes_compared"] = ["go-node-1", "go-node-2", "go-node-3"]
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("rust-node-4", " ".join(res["failures"]))

    def test_close_to_must_be_committed(self):
        bc = rich_blockcompare()
        bc[2]["close_txns"] = 0
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("close", " ".join(res["failures"]))

    def test_degraded_comparison_fails(self):
        bc = rich_blockcompare() + [{"kind": "block_compare", "round": r, "degraded": True,
                                     "missing": ["rust-node-4"]} for r in range(10, 20)]
        res = self.check(bc=bc)
        self.assertFalse(res["ok"])
        self.assertIn("could not be fetched", " ".join(res["failures"]))

    def test_plain_soak_without_workload_inputs_is_unchanged(self):
        # No --workload: only the byte comparison is gated.
        res = analyze.rich_workload_check([], [bc_rec(1), bc_rec(2, txn_count=1, types={"pay": 1})],
                                          min_nonpay_rounds=0, require_coverage=False)
        self.assertTrue(res["ok"], res["failures"])
        # ... but even then a missing node is fatal
        res = analyze.rich_workload_check([], [bc_rec(1, complete=False, identical=False, missing=["rust-node-4"])],
                                          min_nonpay_rounds=0, require_coverage=False)
        self.assertFalse(res["ok"])
        res = analyze.rich_workload_check([], [bc_rec(1), bc_rec(2, txn_count=1, types={"pay": 1})],
                                          min_nonpay_rounds=0, require_coverage=False)
        self.assertTrue(res["ok"], res["failures"])

    def test_cli_end_to_end(self):
        base = os.path.join(FIXTURES, "issue-1590-stale-genesis-catchup.jsonl")
        with tempfile.TemporaryDirectory() as d:
            wlp, bcp, js = (os.path.join(d, n) for n in ("wl.jsonl", "bc.jsonl", "out.json"))
            for path, recs in ((wlp, rich_workload()), (bcp, rich_blockcompare())):
                with open(path, "w") as f:
                    f.write("\n".join(json.dumps(r) for r in recs) + "\n")
            ok = subprocess.run([sys.executable, ANALYZE_PY, base, "--workload", wlp, "--blockcompare", bcp,
                                 "--json-out", js, "--lag-tolerance", "1000", "--min-compare-coverage", "0"],
                                capture_output=True, text=True)
            self.assertIn("cross-implementation agreement", ok.stdout)
            summary = json.load(open(js))
            self.assertTrue(summary["rich_workload"]["ok"], summary["rich_workload"])
            # Doctor one block: the CLI must now report the mismatch.
            with open(bcp, "a") as f:
                f.write(json.dumps(bc_rec(9, txn_count=1, identical=False, mismatch_nodes=["rust-node-4"],
                                          diff=["$.x"])) + "\n")
            bad = subprocess.run([sys.executable, ANALYZE_PY, base, "--workload", wlp, "--blockcompare", bcp,
                                  "--json-out", js, "--lag-tolerance", "1000", "--min-compare-coverage", "0"],
                                 capture_output=True, text=True)
            self.assertIn("block bytes differ at round 9", bad.stdout)
            self.assertFalse(json.load(open(js))["rich_workload"]["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2, buffer=isinstance(sys.stdout, io.TextIOBase))
