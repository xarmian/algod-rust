#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for identity_rejoin.py (issue #2698 item 3). No cluster needed.

    python3 ops/mixed-cluster/scripts/identity_rejoin_test.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import identity_rejoin as ir  # noqa: E402

RUST_LOG = """
2026-12-04T10:00:00Z  INFO algod_rust::commands::participate: netidentity exchange enabled (PublicAddress set) public_address=rust-node-4:4162
2026-12-04T10:00:01Z DEBUG algo_network::connect: identity challenge exchange succeeded addr=go-node-1:4161 peer_key=VerifyingKey(..)
2026-12-04T10:00:01Z DEBUG algo_network::connect: identity challenge exchange succeeded addr=go-node-2:4161 peer_key=VerifyingKey(..)
2026-12-04T10:00:02Z DEBUG algo_network::connect: identity exchange not performed (no response header) addr=go-node-3:4161
"""


def good():
    rs = {"go-node-1": 50, "go-node-2": 50, "go-node-3": 49, "rust-node-4": 50}
    return {
        "enabled": True, "go_public_address": "go-node-1:4161",
        "initial": {"go-node-1": 1, "go-node-2": 1, "go-node-3": 1},
        "after_go_restart": {"go-node-1": 1},
        "after_rust_restart": {"go-node-1": 1, "go-node-2": 1, "go-node-3": 1},
        "duplicates": {c: [] for c in ir.GO + (ir.RUST,)},
        "lockstep": {"initial": True, "after_go_restart": True, "after_rust_restart": True},
        "rounds": {"initial": rs},
    }


class Parsing(unittest.TestCase):
    def test_exchanges_per_relay(self):
        self.assertEqual(ir.exchanges_with(RUST_LOG, "go-node-1"), 1)
        self.assertEqual(ir.exchanges_with(RUST_LOG, "go-node-3"), 0)

    def test_duplicate_lines_from_both_implementations(self):
        text = ('{"level":"warning","msg":"peer identity already in use, disconnecting","remote":"x"}\n'
                '{"msg":"peer deduplicated before adding because the identity is already known"}\n'
                "INFO algo_network::ws_peer: duplicate identity detected on inbound connection\n"
                "INFO something else\n")
        self.assertEqual(len(ir.duplicate_lines(text)), 3)
        self.assertEqual(ir.duplicate_lines(RUST_LOG), [])

    def test_go_relays_deduplicating_each_other_is_not_a_refusal(self):
        line = ('{"level":"warning","msg":"peer deduplicated before adding because the identity is already known",'
                '"remote":"go-node-1:4161"}')
        self.assertEqual(ir.duplicate_lines(line), [])
        rust = line.replace("go-node-1:4161", "172.18.0.5:41234")
        self.assertEqual(len(ir.duplicate_lines(rust)), 1)

    def test_lockstep(self):
        self.assertTrue(ir.lockstep({"a": 10, "b": 15}))
        self.assertFalse(ir.lockstep({"a": 10, "b": 16}))
        self.assertFalse(ir.lockstep({"a": 10, "b": None}))


class Verdict(unittest.TestCase):
    def test_good_run(self):
        self.assertEqual(ir.verdict(good()), [])

    def test_exchange_off_fails(self):
        o = good()
        o["enabled"] = False
        o["go_public_address"] = ""
        o["initial"] = {"go-node-1": 0, "go-node-2": 0, "go-node-3": 0}
        self.assertEqual(len(ir.verdict(o)), 3)

    def test_no_rejoin_exchange_fails(self):
        o = good()
        o["after_go_restart"] = {"go-node-1": 0}
        o["after_rust_restart"] = {"go-node-1": 0, "go-node-2": 0, "go-node-3": 0}
        p = ir.verdict(o)
        self.assertIn("1: no identity exchange with go-node-1 after its restart", p)
        self.assertIn("2: no identity exchange after the algod-rust restart", p)

    def test_a_duplicate_refusal_on_either_side_fails(self):
        o = good()
        o["duplicates"]["phase6-go-node-2"] = ["peer identity already in use, disconnecting"]
        o["duplicates"][ir.RUST] = ["duplicate identity detected on outbound connection"]
        self.assertEqual(len(ir.verdict(o)), 2)

    def test_lost_lockstep_fails(self):
        o = good()
        o["lockstep"]["after_rust_restart"] = False
        self.assertTrue(any(p.startswith("after_rust_restart:") for p in ir.verdict(o)))


if __name__ == "__main__":
    unittest.main()
