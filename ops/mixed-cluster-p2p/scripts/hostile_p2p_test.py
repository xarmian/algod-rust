#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for hostile_p2p.py's verdict (issue #2698 item 1). No Docker.

    python3 ops/mixed-cluster-p2p/scripts/hostile_p2p_test.py
"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostile_p2p as hp  # noqa: E402


def gossip():
    return {"refused": 1, "deadline": 2, "alive": 0, "other": 0}


def http():
    return {"refused": 1, "deadline": 32, "alive": 0, "other": 0}


def good():
    return {
        "streams": {"gossip": {"go": gossip(), "rust": gossip()}, "http": {"go": http(), "rust": http()}},
        "no_stream": {"low": {"go": [(1_000, 61_000), (121_000, None)],
                              "rust": [(2_000, 37_000), (97_000, None)]},
                      "high": {"go": [(1_000, None)], "rust": [(2_000, None)]}},
        "close_logged": {"low": {"go": True, "rust": True}, "high": {"go": False, "rust": False}},
        "order": [],
        "window_ms": 200_000,
    }


class StreamClass(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(hp.stream_class({"opened": False, "ended_ms": 5}), "refused")
        self.assertEqual(hp.stream_class({"opened": True, "opened_ms": 100, "ended_ms": 300}), "refused")
        self.assertEqual(hp.stream_class({"opened": True, "opened_ms": 100, "ended_ms": 10_150}), "deadline")
        self.assertEqual(hp.stream_class({"opened": True, "opened_ms": 100, "ended_ms": None}), "alive")
        self.assertEqual(hp.stream_class({"opened": True, "opened_ms": 100, "ended_ms": 4_000}), "other")

    def test_summary_counts_every_stream(self):
        rep = {"streams": [{"opened": False, "ended_ms": 1},
                           {"opened": True, "opened_ms": 0, "ended_ms": 10_000},
                           {"opened": True, "opened_ms": 0, "ended_ms": 10_001}]}
        self.assertEqual(hp.stream_summary(rep), gossip())


class Connections(unittest.TestCase):
    def test_lives_of_the_peer_that_dialed_us(self):
        rep = {"events": [
            {"t_ms": 10, "event": "open", "peer": "G", "connection": "c1", "we_dialed": False},
            {"t_ms": 20, "event": "open", "peer": "R", "connection": "c2", "we_dialed": False},
            {"t_ms": 40_010, "event": "close", "peer": "G", "connection": "c1"},
            {"t_ms": 50_000, "event": "open", "peer": "G", "connection": "c3", "we_dialed": False},
        ]}
        self.assertEqual(hp.connection_lives(rep, "G"), [(10, 40_010), (50_000, None)])
        self.assertEqual(hp.connection_lives(rep, "R"), [(20, None)])
        self.assertEqual(hp.connection_lives(rep, "X"), [])


class Verdict(unittest.TestCase):
    def test_same_limits_and_closes_pass(self):
        self.assertEqual(hp.verdict(good()), [])

    def test_a_different_class_count_fails(self):
        o = good()
        o["streams"]["gossip"]["rust"] = {"refused": 0, "deadline": 3, "alive": 0, "other": 0}
        p = hp.verdict(o)
        self.assertIn("gossip rust: no stream refused over the per-peer cap "
                      "({'refused': 0, 'deadline': 3, 'alive': 0, 'other': 0})", p)
        self.assertTrue(any(x.startswith("gossip: go ") for x in p))

    def test_a_stream_never_closed_fails(self):
        o = good()
        o["streams"]["http"]["go"] = {"refused": 1, "deadline": 31, "alive": 1, "other": 0}
        o["streams"]["http"]["rust"] = copy.deepcopy(o["streams"]["http"]["go"])
        self.assertIn("http go: 1 stalled stream(s) never closed "
                      "({'refused': 1, 'deadline': 31, 'alive': 1, 'other': 0})", hp.verdict(o))

    def test_a_missing_report_fails(self):
        o = good()
        del o["streams"]["http"]["rust"]
        self.assertIn("http rust: no report", hp.verdict(o))

    def test_a_wrong_stream_total_fails(self):
        o = good()
        o["streams"]["http"]["go"] = {"refused": 1, "deadline": 30, "alive": 0, "other": 0}
        o["streams"]["http"]["rust"] = copy.deepcopy(o["streams"]["http"]["go"])
        self.assertIn("http go: 31 streams in the report, 33 opened", hp.verdict(o))

    def test_no_gossip_deadline_fails(self):
        o = good()
        o["streams"]["gossip"]["go"] = {"refused": 3, "deadline": 0, "alive": 0, "other": 0}
        o["streams"]["gossip"]["rust"] = copy.deepcopy(o["streams"]["gossip"]["go"])
        self.assertIn("gossip go: no stream closed at the 10 s deadline "
                      "({'refused': 3, 'deadline': 0, 'alive': 0, 'other': 0})", hp.verdict(o))

    def test_never_dialed_fails(self):
        o = good()
        o["no_stream"]["low"]["rust"] = []
        o["no_stream"]["high"]["go"] = []
        p = hp.verdict(o)
        self.assertIn("no-stream low rust: never dialed the hostile peer", p)
        self.assertIn("no-stream high go: never dialed the hostile peer", p)

    def test_low_kept_without_stream_fails(self):
        o = good()
        o["no_stream"]["low"]["go"] = [(1_000, None)]
        self.assertIn("no-stream low go: kept the connection without a gossip stream", hp.verdict(o))

    def test_low_closed_before_the_setup_timeout_fails(self):
        o = good()
        o["no_stream"]["low"]["rust"] = [(1_000, 20_000)]
        self.assertIn("no-stream low rust: closed after 19000 ms, before the 30 s setup timeout", hp.verdict(o))

    def test_low_closed_too_late_fails(self):
        o = good()
        o["no_stream"]["low"]["go"] = [(0, 200_000)]
        self.assertIn("no-stream low go: closed only after 200000 ms", hp.verdict(o))

    def test_low_redialed_right_after_the_close_fails(self):
        # run 47491273249: algod-rust redialed 13 ms after closing (#2742)
        o = good()
        o["no_stream"]["low"]["rust"] = [(3_000, 43_000), (43_013, 80_000), (80_020, None)]
        self.assertIn("no-stream low rust: dialed again 13 ms after the close, not at a later mesh pass",
                      hp.verdict(o))

    def test_low_not_redialed_passes(self):
        # go picks a random GossipFanout subset of its relays per pass, so a
        # closed peer may not be redialed in the window (run 47699176767)
        o = good()
        o["no_stream"]["low"]["go"] = [(1_000, 61_000)]
        self.assertEqual(hp.verdict(o), [])

    def test_low_redialed_late_passes(self):
        o = good()
        o["no_stream"]["low"]["go"] = [(1_000, 61_000), (141_000, None)]
        self.assertEqual(hp.verdict(o), [])

    def test_low_redial_not_due_before_the_window_ends(self):
        o = good()
        o["no_stream"]["low"]["go"] = [(1_000, 150_000)]
        self.assertEqual(hp.verdict(o), [])

    def test_low_close_not_logged_fails(self):
        o = good()
        o["close_logged"]["low"]["rust"] = False
        self.assertIn("no-stream low rust: no 'no gossip stream ... closing the connection' log line",
                      hp.verdict(o))

    def test_high_closed_after_a_failed_attempt_fails(self):
        # run 47490038635: algod-rust closed it after 35 s, go kept it (#2739)
        o = good()
        o["no_stream"]["high"]["rust"] = [(3_983, 38_968), (38_985, None)]
        o["close_logged"]["high"]["rust"] = True
        p = hp.verdict(o)
        self.assertIn("no-stream high rust: closed the connection after 34985 ms; its own stream attempt "
                      "failed, so go keeps it", p)
        self.assertIn("no-stream high rust: logged closing the connection for a failed attempt", p)

    def test_order_problems_fail(self):
        o = good()
        o["order"] = ["not exercised: x"]
        self.assertIn("not exercised: x", hp.verdict(o))


class Order(unittest.TestCase):
    def test_low_and_high_bracket_both_nodes(self):
        self.assertEqual(hp.peer_order_problems({"go": "12D3KooWM", "rust": "12D3KooWN",
                                                 "low": "12D3KooW1", "high": "12D3KooWz"}), [])

    def test_a_node_outside_the_bracket_is_not_exercised(self):
        p = hp.peer_order_problems({"go": "12D3KooW0", "rust": "12D3KooWN",
                                    "low": "12D3KooW1", "high": "12D3KooWz"})
        self.assertEqual(p, ["not exercised: low peer 12D3KooW1 is not below go 12D3KooW0"])


class Logged(unittest.TestCase):
    def test_finds_the_line_naming_the_peer(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".log") as f:
            f.write("x\nINFO P2P: no gossip stream after 30s, closing the connection peer_id=HOSTILE\n")
            path = f.name
        try:
            self.assertTrue(hp.logged_close(path, "HOSTILE"))
            self.assertFalse(hp.logged_close(path, "OTHER"))
            self.assertFalse(hp.logged_close(path + ".missing", "HOSTILE"))
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
