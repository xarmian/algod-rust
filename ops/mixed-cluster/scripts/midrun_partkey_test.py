#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for midrun_partkey.py (issue #2698 item 7). No cluster needed.

    python3 ops/mixed-cluster/scripts/midrun_partkey_test.py
"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import midrun_partkey as mp  # noqa: E402

NEW = "N" * 58
BOOT = "B" * 58
OTHER = "O" * 58


def view(**kw):
    v = {"status": "Online", "incentive-eligible": True, "last-proposed": 700, "last-heartbeat": 420,
         "vote-participation-key": "vk", "selection-participation-key": "sk", "vote-first-valid": 90,
         "vote-last-valid": 100090, "vote-key-dilution": 316}
    v.update(kw)
    return v


def good_summary():
    return {
        "account": NEW,
        "activation_round": 420,
        "scan": {"proposed": {NEW: [430, 700], BOOT: [300]}, "absent": [], "expired": []},
        "go_holds_key": False,
        "views": {"round": 710, mp.GO_NODE: view(), mp.RUST_NODE: view()},
        "rust_key": {"last-block-proposal": 700},
        "final_round": 710,
        "final_hashes": {mp.GO_NODE: "H", mp.RUST_NODE: "H"},
    }


class ScanHeaders(unittest.TestCase):
    def test_proposals_absent_and_expired_of_watched_accounts_only(self):
        headers = [
            (100, {"prp": NEW}),
            (101, {"prp": OTHER, "partupdabs": [OTHER, NEW]}),
            (102, {"prp": BOOT, "partupdrmv": [BOOT]}),
            (103, {}),
        ]
        s = mp.scan_headers(headers, [NEW, BOOT])
        self.assertEqual(s["proposed"], {NEW: [100], BOOT: [102]})
        self.assertEqual(s["absent"], [[101, NEW]])
        self.assertEqual(s["expired"], [[102, BOOT]])

    def test_null_lists_are_empty(self):
        s = mp.scan_headers([(5, {"prp": NEW, "partupdabs": None, "partupdrmv": None})], [NEW])
        self.assertEqual((s["absent"], s["expired"]), ([], []))


class AccountView(unittest.TestCase):
    def test_picks_the_compared_fields(self):
        info = {"status": "Online", "incentive-eligible": True, "last-proposed": 3, "last-heartbeat": 2,
                "amount": 5, "participation": {"vote-participation-key": "vk", "state-proof-key": "x"}}
        v = mp.account_view(info)
        self.assertEqual(v["vote-participation-key"], "vk")
        self.assertNotIn("amount", v)
        self.assertNotIn("state-proof-key", v)
        self.assertIsNone(v["selection-participation-key"])


class Verdict(unittest.TestCase):
    def test_good_run_passes(self):
        self.assertEqual(mp.problems_of(good_summary()), [])

    def test_no_proposal_after_activation_fails(self):
        s = good_summary()
        s["scan"]["proposed"][NEW] = [410]
        self.assertTrue(any("no committed block proposed" in p for p in mp.problems_of(s)))

    def test_absent_or_expired_entries_fail(self):
        s = good_summary()
        s["scan"]["absent"] = [[650, NEW]]
        s["scan"]["expired"] = [[651, BOOT]]
        p = mp.problems_of(s)
        self.assertIn("round 650: {} marked absent".format(NEW), p)
        self.assertIn("round 651: {} marked expired".format(BOOT), p)

    def test_a_go_held_key_voids_the_proof(self):
        s = good_summary()
        s["go_holds_key"] = True
        self.assertTrue(any("go-node-1 lists" in p for p in mp.problems_of(s)))

    def test_view_mismatch_fails(self):
        s = good_summary()
        s["views"][mp.RUST_NODE] = view(**{"last-heartbeat": 421})
        self.assertEqual(mp.problems_of(s), ["account last-heartbeat: go=420 rust=421 at round 710"])

    def test_views_from_different_rounds_fail(self):
        s = good_summary()
        s["views"]["round"] = None
        self.assertTrue(any("no account view of both nodes" in p for p in mp.problems_of(s)))

    def test_offline_or_not_eligible_fails(self):
        s = good_summary()
        s["views"] = {"round": 710, mp.GO_NODE: view(status="Offline", **{"incentive-eligible": None}),
                      mp.RUST_NODE: view(status="Offline", **{"incentive-eligible": None})}
        p = mp.problems_of(s)
        self.assertTrue(any("want Online" in x for x in p))
        self.assertTrue(any("IncentiveEligible" in x for x in p))

    def test_rust_key_record_is_not_judged(self):
        s = good_summary()
        s["rust_key"] = {}
        self.assertEqual(mp.problems_of(s), [])

    def test_final_hash_mismatch_fails(self):
        s = good_summary()
        s["final_hashes"][mp.RUST_NODE] = "X"
        self.assertTrue(any("block hash at round 710" in p for p in mp.problems_of(s)))

    def test_input_is_not_modified(self):
        s = good_summary()
        before = copy.deepcopy(s)
        mp.problems_of(s)
        self.assertEqual(s, before)


class Keyreg(unittest.TestCase):
    INFO = """Parent address:    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ
VRF public key:    AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Voting public key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
State proof key:   AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw==
State proof key lifetime:   256
First round:       90
Last round:        100090
Key dilution:      317
First batch:       0
First offset:      90
"""

    def test_parse_part_info(self):
        info = mp.parse_part_info(self.INFO)
        self.assertEqual((info["votefst"], info["votelst"], info["votekd"]), (90, 100090, 317))
        self.assertTrue(info["selkey"].startswith("AQEB"))
        self.assertIsNone(mp.parse_part_info("error: no such file"))

    def test_address_bytes(self):
        self.assertEqual(mp.address_bytes("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"), bytes(32))
        with self.assertRaises(ValueError):
            mp.address_bytes("AAAA")

    def test_keyreg_txn(self):
        t = mp.keyreg_txn(mp.parse_part_info(self.INFO), bytes([7]) * 32, 5, 505, bytes(32), 2000000)
        self.assertEqual(t["type"], "keyreg")
        self.assertEqual(t["fee"], 2000000)
        self.assertEqual(t["selkey"], bytes([1]) * 32)
        self.assertEqual(t["votekey"], bytes([2]) * 32)
        self.assertEqual(t["sprfkey"], bytes([3]) * 64)
        self.assertEqual((t["votefst"], t["votelst"], t["votekd"]), (90, 100090, 317))
        import phase26_probes as p26  # noqa: PLC0415
        self.assertTrue(p26.enc(t))  # canonically encodable


class ConfirmedRound(unittest.TestCase):
    class Env:
        def __init__(self, rounds):
            self.rounds = list(rounds)
            self.paths = []

        def rest_json(self, path, node="go-node-1"):
            self.paths.append(path)
            return {"confirmed-round": self.rounds.pop(0) if self.rounds else 0}

    TIMEOUT = chr(10).join([
        "Issued transaction from account X, txid ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST (fee 1000)",
        "Transaction ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST still pending as of round 161", ""])

    def test_a_wait_timeout_is_resolved_on_the_ledger(self):
        env = self.Env([0, 163])
        mp.time.sleep = lambda s: None
        self.assertEqual(mp.confirmed_round(env, self.TIMEOUT), 163)
        self.assertTrue(env.paths[0].endswith("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST"))

    def test_a_real_refusal_is_not_polled(self):
        env = self.Env([163])
        self.assertIsNone(mp.confirmed_round(env, "Couldn't broadcast tx: overspend"))
        self.assertEqual(env.paths, [])


if __name__ == "__main__":
    unittest.main()
