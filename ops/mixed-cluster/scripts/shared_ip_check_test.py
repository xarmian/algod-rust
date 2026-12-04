#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for shared_ip_check.py (issue #2698 item 2). No cluster needed.

    python3 ops/mixed-cluster/scripts/shared_ip_check_test.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shared_ip_check as sic  # noqa: E402

GOOD = """
2026-12-04T10:00:00Z DEBUG algo_network::agreement_network: proposal payload queued source=ac120002 sender=go-node-1:4161
2026-12-04T10:00:00Z DEBUG algo_network::agreement_network: proposal payload queued source=ac120003 sender=go-node-2:4161
\x1b[2m2026-12-04T10:00:01Z\x1b[0m \x1b[34mDEBUG\x1b[0m algo_network::agreement_network: proposal payload queued \x1b[3msource\x1b[0m=ac120003 \x1b[3msender\x1b[0m=go-node-2:4162
"""


class Check(unittest.TestCase):
    def test_ip_hex(self):
        self.assertEqual(sic.ip_hex("172.18.0.3"), "ac120003")

    def test_parses_plain_and_colored_lines(self):
        by = sic.sources_by_sender(GOOD)
        self.assertEqual(by, {"go-node-1:4161": {"ac120002": 1}, "go-node-2:4161": {"ac120003": 1},
                              "go-node-2:4162": {"ac120003": 1}})

    def test_one_source_per_ip_passes(self):
        self.assertEqual(sic.verdict(sic.sources_by_sender(GOOD), "172.18.0.2", "172.18.0.3"), [])

    def test_keyed_by_the_dialed_name_fails(self):
        # algod-rust before #2705: the host:port string, hex-encoded
        by = {"go-node-1:4161": {"676f": 3}, "go-node-2:4161": {"aaaa": 2}, "go-node-2:4162": {"bbbb": 2}}
        p = sic.verdict(by, "172.18.0.2", "172.18.0.3")
        self.assertEqual(len(p), 3)
        self.assertIn("go-node-2:4162 queued under source(s) ['bbbb'], want ac120003", p[2])

    def test_a_missing_sender_fails(self):
        by = sic.sources_by_sender(GOOD)
        del by["go-node-2:4162"]
        self.assertEqual(sic.verdict(by, "172.18.0.2", "172.18.0.3"), ["no proposal payload queued from go-node-2:4162"])


if __name__ == "__main__":
    unittest.main()
