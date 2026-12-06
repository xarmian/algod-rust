#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for catchpoint_p2p.py (issue #2698 item 4). No Docker.

    python3 ops/mixed-cluster-p2p/scripts/catchpoint_p2p_test.py
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import catchpoint_p2p as cp  # noqa: E402

LABEL = "336#ABCDEF"
RELAY_GO = "12D3KooWAAAA"
RELAY_RUST = "12D3KooWAAAB"
GO_LINE = ('{"file":"streams.go","level":"info","msg":"12D3KooWzzzz: no gossip stream with ' + RELAY_GO
           + ' after 30s, closing the connection","time":"2026-12-05T08:00:40.123456789Z"}')
RUST_LINE = ("\x1b[2m2026-12-05T08:00:35.500000Z\x1b[0m \x1b[32m INFO\x1b[0m algod_rust: "
             "P2P: no gossip stream after 30s, closing the connection \x1b[3mpeer_id\x1b[0m\x1b[2m=\x1b[0m"
             + RELAY_GO)


def client(t_post=100.0, t_done=150.0, t_synced=160.0, closes=(140.0,)):
    return {"t_post": t_post, "catchpoint_seen": True, "t_done": t_done, "t_synced": t_synced,
            "last_round": 400, "closes": list(closes)}


def good():
    return {
        "order": [],
        "labels": {"round": 336, "go": LABEL, "rust": LABEL},
        "clients": {n: client() for n in cp.CLIENTS},
    }


class Helpers(unittest.TestCase):
    def test_label_round(self):
        self.assertEqual(cp.label_round(LABEL), 336)
        self.assertIsNone(cp.label_round("x#y"))

    def test_parse_ts(self):
        self.assertAlmostEqual(cp.parse_ts("1970-01-01T00:00:01.5Z"), 1.5)
        # go's nanoseconds are cut to micro
        self.assertAlmostEqual(cp.parse_ts("1970-01-01T00:00:01.123456789Z"), 1.123456, places=5)
        self.assertAlmostEqual(cp.parse_ts("1970-01-01T00:00:02Z"), 2.0)
        self.assertIsNone(cp.parse_ts("INFO"))

    def test_close_times_go_and_rust_lines(self):
        go = cp.close_times([GO_LINE, "unrelated"], RELAY_GO)
        self.assertEqual(len(go), 1)
        self.assertAlmostEqual(go[0], cp.parse_ts("2026-12-05T08:00:40.123456Z"), places=3)
        rust = cp.close_times([RUST_LINE], RELAY_GO)
        self.assertEqual(len(rust), 1)
        self.assertAlmostEqual(rust[0], cp.parse_ts("2026-12-05T08:00:35.5Z"), places=3)
        # another peer's close is not the relay's
        self.assertEqual(cp.close_times([GO_LINE], RELAY_RUST), [])

    def test_common_label_round(self):
        h = {"go": {320: "a", 336: "b"}, "rust": {336: "b", 352: "c"}}
        self.assertEqual(cp.common_label_round(h), 336)
        self.assertIsNone(cp.common_label_round({"go": {336: "b"}, "rust": {}}))

    def test_peer_order(self):
        peers = {"relay-go": "12D3KooWA", "relay-rust": "12D3KooWB",
                 "go-from-go": "12D3KooWz", "rust-from-go": "12D3KooWy",
                 "go-from-rust": "12D3KooWx", "rust-from-rust": "12D3KooWw"}
        self.assertEqual(cp.peer_order_problems(peers), [])
        peers["rust-from-rust"] = "12D3KooW0"
        self.assertEqual(len(cp.peer_order_problems(peers)), 1)

    def test_straddled(self):
        self.assertTrue(cp.straddled(client(closes=(140.0,))))
        self.assertFalse(cp.straddled(client(closes=(90.0, 200.0))))
        # not done: any close after the POST
        self.assertTrue(cp.straddled(client(t_done=None, closes=(500.0,))))


class LogScans(unittest.TestCase):
    def test_lost_requests_go_and_rust_lines(self):
        lines = [
            '{"msg":"Failed to download block 135 on attempt 2 out of 1000. Get \"/v1/x/block/3r\": stream reset"}',
            "WARN catchup block fetch failed round=365 error=network error: HTTP block request failed "
            "for round 365: HTTP over stream: REST client error: writing HTTP request over P2P stream",
            '{"msg":"wsStreamHandlerV22: error reading peer meta headers: stream reset"}',
            "WARN catchup block fetch failed round=400 error=block not available",
        ]
        self.assertEqual(len(cp.lost_requests(lines)), 2)

    def test_invariant_warnings(self):
        lines = ["\x1b[33m WARN\x1b[0m algo_ledger::sync: invariant check: warning name=x",
                 "INFO ledger invariant validation: all checks passed"]
        self.assertEqual(cp.invariant_warnings(lines), ["WARN algo_ledger::sync: invariant check: warning name=x"])


class Follow(unittest.TestCase):
    def state(self):
        return {"round": 336}

    def test_done_needs_the_catchpoint_then_the_round(self):
        s = self.state()
        cp.follow(s, {"last-round": 340}, 1.0, 400)
        self.assertIsNone(s.get("t_done"), "normal catchup past the round is not a catchpoint catchup")
        cp.follow(s, {"last-round": 0, "catchpoint": LABEL, "catchpoint-acquired-blocks": 5}, 2.0, 400)
        cp.follow(s, {"last-round": 0, "catchpoint": LABEL, "catchpoint-acquired-blocks": 3}, 3.0, 400)
        self.assertEqual(s["max_acquired_blocks"], 5)
        cp.follow(s, {"last-round": 336, "catchpoint": ""}, 4.0, 400)
        self.assertEqual(s["t_done"], 4.0)
        self.assertIsNone(s.get("t_synced"))
        cp.follow(s, {"last-round": 398}, 5.0, 400)
        self.assertEqual(s["t_synced"], 5.0)

    def test_synced_without_a_seen_catchpoint(self):
        # the catchpoint catchup ended between two polls
        s = self.state()
        cp.follow(s, {"last-round": 399}, 1.0, 400)
        self.assertEqual(s["t_synced"], 1.0)
        self.assertIsNone(s.get("t_done"))

    def test_failed_catchup_is_not_done(self):
        s = self.state()
        cp.follow(s, {"last-round": 0, "catchpoint": LABEL}, 1.0, 400)
        cp.follow(s, {"last-round": 12}, 2.0, 400)
        self.assertIsNone(s.get("t_done"))
        cp.follow(s, None, 3.0, 400)
        self.assertEqual(s["last_round"], 12)


class Verdict(unittest.TestCase):
    def test_good_run_passes(self):
        self.assertEqual(cp.verdict(good()), [])

    def test_label_mismatch(self):
        o = good()
        o["labels"]["rust"] = "336#OTHER"
        self.assertTrue(any("label" in p for p in cp.verdict(o)))

    def test_no_common_label(self):
        o = good()
        o["labels"] = {"history": {}}
        self.assertTrue(any("no catchpoint on both relays" in p for p in cp.verdict(o)))

    def test_incomplete_catchup(self):
        for name in cp.CLIENTS:
            o = good()
            o["clients"][name]["t_done"] = None
            self.assertTrue(any(name in p and "did not complete" in p for p in cp.verdict(o)), name)

    def test_post_never_accepted(self):
        o = good()
        o["clients"]["go-from-rust"] = {"t_post": None, "posts": [{"code": 400, "body": "x"}]}
        self.assertTrue(any("never accepted" in p for p in cp.verdict(o)))

    def test_log_done(self):
        go = ['{"msg":"starting catching up toward catchpoint ' + LABEL + '","time":"1970-01-01T00:00:01Z"}',
              '{"msg":"Catchup Service: finished catching up, now at round 356 (previously 336). x",'
              '"time":"1970-01-01T00:00:03Z"}']
        self.assertEqual(cp.log_done(go, "go", LABEL), 3.0)
        # the normal catchup before the catchpoint one is not it
        self.assertIsNone(cp.log_done(go[1:], "go", LABEL))
        self.assertIsNone(cp.log_done([go[0], go[1].replace("previously 336", "previously 0")], "go", LABEL))
        rust = ["[2m1970-01-01T00:00:04Z[0m INFO algod_rust::live_catchup: live catchpoint catchup "
                "completed catchpoint=" + LABEL]
        self.assertEqual(cp.log_done(rust, "rust", LABEL), 4.0)
        self.assertIsNone(cp.log_done(rust, "rust", "352#OTHER"))

    def test_every_client_must_log_the_close(self):
        o = good()
        o["clients"]["rust-from-rust"]["closes"] = []
        self.assertTrue(any("rust-from-rust" in p and "closeWithoutStream" in p for p in cp.verdict(o)))

    def test_sync_parity_per_relay(self):
        o = good()
        o["clients"]["rust-from-go"]["t_synced"] = None
        self.assertTrue(any("relay-go" in p for p in cp.verdict(o)))
        o = good()
        for n in cp.CLIENTS:
            o["clients"][n]["t_synced"] = None
        self.assertEqual(cp.verdict(o), [], "neither synced is the same behaviour")

    def test_a_request_lost_on_the_relay_stream_fails(self):
        # run 47680204585: the algod-rust relay reset concurrent streams (#2762)
        o = good()
        o["clients"]["go-from-rust"]["lost_requests"] = [
            'Failed to download block 136 on attempt 1 out of 1000. Get "/v1/x/block/3s": unexpected EOF']
        p = cp.verdict(o)
        self.assertTrue(any(x.startswith("go-from-rust: 1 request(s) to its relay lost on the stream") for x in p), p)

    def test_an_invariant_warning_fails(self):
        # run 47680204585: the false online-totals warning (#2759)
        o = good()
        o["clients"]["rust-from-go"]["invariant_warnings"] = [
            "WARN algo_ledger::sync: invariant check: warning name=accounttotals_online"]
        self.assertIn("rust-from-go: WARN algo_ledger::sync: invariant check: warning name=accounttotals_online",
                      cp.verdict(o))

    def test_order_problems_fail(self):
        o = good()
        o["order"] = ["not exercised: x"]
        self.assertEqual(cp.verdict(o), ["not exercised: x"])

    def test_missing_client(self):
        o = good()
        del o["clients"]["go-from-go"]
        self.assertTrue(any("go-from-go: no catchup record" in p for p in cp.verdict(o)))


class WatchDone(unittest.TestCase):
    """The catchup step keeps watching synced clients until each could have
    logged its closeWithoutStream (issue #2750)."""

    def test_synced_clients_are_watched_until_the_close_wait(self):
        states = {n: {"t_up": 100.0, "t_synced": 130.0} for n in cp.CLIENTS}
        self.assertFalse(cp.watch_done(states, 100.0 + cp.CLOSE_WAIT_SECS - 1))
        self.assertTrue(cp.watch_done(states, 100.0 + cp.CLOSE_WAIT_SECS))

    def test_an_unsynced_client_keeps_the_watch(self):
        states = {n: {"t_up": 100.0, "t_synced": 130.0} for n in cp.CLIENTS}
        states["rust-from-go"]["t_synced"] = None
        self.assertFalse(cp.watch_done(states, 10000.0))

    def test_the_close_wait_covers_gos_mesh_pass(self):
        # 30 s stream setup timeout + one 60 s meshThreadInterval
        self.assertGreaterEqual(cp.CLOSE_WAIT_SECS, 90)


class VerdictCommand(unittest.TestCase):
    def test_end_to_end_from_files(self):
        with tempfile.TemporaryDirectory() as d:
            peers = {"relay-go": RELAY_GO, "relay-rust": RELAY_RUST,
                     "go-from-go": "12D3KooWzz1", "rust-from-go": "12D3KooWzz2",
                     "go-from-rust": "12D3KooWzz3", "rust-from-rust": "12D3KooWzz4"}
            t_close = cp.parse_ts("2026-12-05T08:00:40.123456Z")
            clients = {n: {"t_post": t_close - 20, "catchpoint_seen": True, "t_done": t_close + 20,
                           "t_synced": t_close + 30, "last_round": 400} for n in cp.CLIENTS}
            files = {"peers.json": peers, "labels.json": {"round": 336, "go": LABEL, "rust": LABEL},
                     "catchup.json": {"clients": clients}}
            for name, body in files.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    json.dump(body, f)
            for n in cp.CLIENTS:
                relay = RELAY_GO if n.endswith("-go") else RELAY_RUST
                with open(os.path.join(d, n + ".log"), "w", encoding="utf-8") as f:
                    f.write(GO_LINE.replace(RELAY_GO, relay) + "\n")
            out = os.path.join(d, "v.json")
            self.assertEqual(cp.main(["verdict", "--dir", d, "--out", out]), 0)
            with open(out, encoding="utf-8") as f:
                v = json.load(f)
            self.assertEqual(v["result"], "PASS")
            self.assertTrue(all(c["straddled"] for c in v["clients"].values()))
            self.assertEqual(v["clients"]["go-from-go"]["catchup_secs"], 40.0)

            os.remove(os.path.join(d, "rust-from-go.log"))
            self.assertEqual(cp.main(["verdict", "--dir", d, "--out", out]), 1)


if __name__ == "__main__":
    unittest.main()
