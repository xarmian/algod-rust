#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for array_form_server.py's verdict (issue #2698 item 5).

    python3 ops/mixed-cluster/scripts/array_form_server_test.py
"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import array_form_server as afs  # noqa: E402


def good():
    return {
        "phase_a": {c: {"round": 0, "array_blocks": 4} for c in afs.CLIENTS},
        "phase_b": {c: {"caught_up": True, "txsync_array": 3, "in_pool": False} for c in afs.CLIENTS},
        "phase_c": {c: {"txsync_map": 2, "in_pool": True} for c in afs.CLIENTS},
    }


class Verdict(unittest.TestCase):
    def test_both_refusing_array_and_taking_map_passes(self):
        self.assertEqual(afs.verdict(good()), [])

    def test_a_client_advancing_on_array_blocks_fails(self):
        o = good()
        o["phase_a"]["rust"]["round"] = 12
        self.assertEqual(afs.verdict(o), ["A: rust reached round 12 from array-form blocks"])

    def test_no_array_block_fetched_means_the_check_did_not_run(self):
        o = good()
        o["phase_a"]["go"]["array_blocks"] = 0
        self.assertIn("A: go fetched no array-form block (the check did not run)", afs.verdict(o))

    def test_unknown_round_fails(self):
        o = good()
        o["phase_a"]["go"]["round"] = None
        self.assertTrue(afs.verdict(o))

    def test_no_catchup_in_pass_mode_fails(self):
        o = good()
        o["phase_b"]["go"]["caught_up"] = False
        self.assertIn("B: go did not catch up through the proxy in pass mode", afs.verdict(o))

    def test_accepting_the_array_transaction_fails(self):
        o = good()
        o["phase_b"]["rust"]["in_pool"] = True
        self.assertIn("B: rust took the array-form tx-sync transaction (True)", afs.verdict(o))

    def test_unknown_pool_state_fails_both_ways(self):
        o = good()
        o["phase_b"]["go"]["in_pool"] = None
        o["phase_c"]["go"]["in_pool"] = None
        self.assertEqual(len(afs.verdict(o)), 2)

    def test_missing_requests_fail(self):
        o = good()
        o["phase_b"]["rust"]["txsync_array"] = 0
        o["phase_c"]["rust"]["txsync_map"] = 0
        p = afs.verdict(o)
        self.assertIn("B: rust made no tx-sync request answered in array form", p)
        self.assertIn("C: rust made no tx-sync request answered in map form", p)

    def test_map_control_not_taken_fails(self):
        o = good()
        o["phase_c"]["go"]["in_pool"] = False
        self.assertIn("C: go did not take the map-form tx-sync transaction (False)", afs.verdict(o))

    def test_input_unchanged(self):
        o = good()
        before = copy.deepcopy(o)
        afs.verdict(o)
        self.assertEqual(o, before)


class GoNode1(unittest.TestCase):
    """Issue #2737: the step asserts go-node-1 stayed up and was not restarted."""

    def test_unchanged_container_passes(self):
        o = good()
        o["go_node_1"] = {"before": "t0 0", "after": "t0 0", "up_before_payments": True}
        self.assertEqual(afs.verdict(o), [])

    def test_a_restart_during_the_step_fails(self):
        o = good()
        o["go_node_1"] = {"before": "t0 0", "after": "t1 1", "up_before_payments": True}
        self.assertIn("go-node-1's container restarted during the step (t0 0 -> t1 1)", afs.verdict(o))

    def test_a_node_that_does_not_answer_before_the_payments_fails(self):
        o = good()
        o["go_node_1"] = {"before": "t0 0", "after": "t0 0", "up_before_payments": False}
        self.assertIn("go-node-1 did not answer `goal node status` before the payments were built",
                      afs.verdict(o))


class RequestsBy(unittest.TestCase):
    def test_counts_per_client_and_action(self):
        log = [{"client": "1", "action": "block-array"}, {"client": "1", "action": "block-array"},
               {"client": "2", "action": "block-array"}, {"client": "1", "action": "pass"}]
        self.assertEqual(afs.requests_by(log, "1", "block-array"), 2)
        self.assertEqual(afs.requests_by(log, "2", "pass"), 0)


if __name__ == "__main__":
    unittest.main()
