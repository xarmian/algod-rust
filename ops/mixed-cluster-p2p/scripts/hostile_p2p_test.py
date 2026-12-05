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
        "no_stream": {"go": [(1_000, 61_000)], "rust": [(2_000, 37_000)]},
        "close_logged": {"go": True, "rust": True},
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

    def test_never_dialed_fails(self):
        o = good()
        o["no_stream"]["rust"] = []
        self.assertIn("no-stream rust: never dialed the hostile peer", hp.verdict(o))

    def test_kept_without_stream_fails(self):
        o = good()
        o["no_stream"]["go"] = [(1_000, None)]
        self.assertIn("no-stream go: kept the connection without a gossip stream", hp.verdict(o))

    def test_closed_before_the_setup_timeout_fails(self):
        o = good()
        o["no_stream"]["rust"] = [(1_000, 20_000)]
        self.assertIn("no-stream rust: closed after 19000 ms, before the 30 s setup timeout", hp.verdict(o))

    def test_closed_too_late_fails(self):
        o = good()
        o["no_stream"]["go"] = [(0, 200_000)]
        self.assertIn("no-stream go: closed only after 200000 ms", hp.verdict(o))

    def test_close_not_logged_fails(self):
        o = good()
        o["close_logged"]["rust"] = False
        self.assertIn("no-stream rust: no 'no gossip stream ... closing the connection' log line", hp.verdict(o))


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
