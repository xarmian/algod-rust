#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Unit tests for payload_deferral.py (issue #2602). No cluster needed: the
logs are written from the line shapes go-algorand v5.1.1 (agreement/trace.go)
and algod-rust (tracing fmt) emit."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import payload_deferral as pd  # noqa: E402

RUST = "TENITBN7CPQNDWTEH6K3VSG73DU4ODIOLHKKFVWQRZQ5TZ5YAY3ZNDD4IM"
GO = "ZVGFZEHX2YFMNE46VXXRCCVTKAT3FSIK5LPFEDELI4KUKRWEI4MSWE6JA4"
HASH = "GW66EE7AX6YFZQ3CX5TE4HTGINHEEQ4SETAQ75KXED4K36CPRRNA"


def go_assembled(rnd, period, sender):
    return json.dumps({"Context": "Agreement", "Hash": HASH, "ObjectPeriod": period,
                       "ObjectRound": rnd, "Period": period, "Round": rnd,
                       "Sender": sender, "Type": "BlockAssembled", "level": "info",
                       "msg": "block assembled for %s at (%d, %d)" % (HASH, rnd, period)})


def go_pipelined(rnd, obj_rnd, sender):
    return json.dumps({"Context": "Agreement", "Hash": HASH, "ObjectPeriod": 0,
                       "ObjectRound": obj_rnd, "Period": 0, "Round": rnd,
                       "Sender": sender, "Type": "BlockPipelined", "level": "info",
                       "msg": "pipelined block for (%d, 0): <nil>" % obj_rnd})


def go_debug(text):
    return json.dumps({"Context": "Agreement", "level": "debug",
                       "msg": "emit actions ignore: proposalManager: filtered proposal-vote, ignore: " + text})


def rust_line(level, target, msg, **fields):
    kv = " ".join('%s=%s' % (k, v) for k, v in fields.items())
    return "2026-12-03T01:13:04.050997Z  %s %s: %s %s" % (level, target, msg, kv)


def rust_assembled(rnd, period, sender):
    return rust_line("INFO", "algo_agreement::player",
                     "block assembled for %s at (%d, %d)" % (HASH, rnd, period),
                     kind='"BlockAssembled"', round=rnd, period=period, sender=sender,
                     hash=HASH, object_round=rnd, object_period=period)


def rust_pipelined(rnd, obj_rnd, sender):
    return rust_line("INFO", "algo_agreement::player",
                     "pipelined block for (%d, 0): <nil>" % obj_rnd,
                     kind='"BlockPipelined"', round=rnd, period=0, step=1, sender=sender,
                     hash=HASH, object_round=obj_rnd, object_period=0)


def rust_ignore(err):
    return rust_line("DEBUG", "algo_agreement::service", "ignoring filtered message",
                     event='"message_ignored"', err='"%s"' % err)


class PayloadDeferralTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, lines):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return p

    def soak(self, rust_rounds, go_rounds):
        recs = [{"kind": "block", "round": r, "proposer": RUST} for r in rust_rounds]
        recs += [{"kind": "block", "round": r, "proposer": GO} for r in go_rounds]
        return self.write("soak.jsonl", [json.dumps(r) for r in recs])

    def healthy(self):
        go = [go_assembled(5, 0, RUST), go_assembled(6, 0, GO), go_assembled(2, 1, GO),
              go_pipelined(6, 7, GO), "not json", go_debug(
                  "proposalStore: no proposal-value from period 0 proposer %s wants a payload" % GO)]
        rust = [rust_assembled(6, 0, GO), rust_assembled(5, 0, RUST), rust_pipelined(6, 7, GO),
                rust_ignore("proposalStore: no proposal-value from period 0 proposer %s wants a payload" % GO),
                rust_line("INFO", "algo_agreement::player", "entering non-zero period round=2 old_period=0 new_period=1")]
        return go, rust

    def run_eval(self, go, rust, soak=None, nodes=2):
        go_logs = {"go-%d" % i: self.write("go-%d.log" % i, go) for i in range(nodes)}
        return pd.evaluate(RUST, go_logs, self.write("rust.log", rust), soak)

    def status(self, summary):
        return {c["name"]: c["status"] for c in summary["checks"]}

    def test_healthy_run_passes_every_check(self):
        go, rust = self.healthy()
        s = self.run_eval(go, rust, self.soak([5], [6]))
        self.assertEqual(s["result"], "PASS", s["checks"])
        self.assertEqual(set(self.status(s).values()), {"pass"})
        self.assertEqual(s["rust"]["pipelined_next"], {"go": 1})
        self.assertEqual(s["rust"]["duplicates"], 1)

    def test_go_missing_a_rust_proposed_round_fails(self):
        go, rust = self.healthy()
        s = self.run_eval(go, rust, self.soak([5, 9], [6]))
        self.assertEqual(self.status(s)["go_assembled_rust_payloads"], "fail")
        self.assertIn("9", [c for c in s["checks"] if c["name"] == "go_assembled_rust_payloads"][0]["detail"])

    def test_one_go_node_without_rust_payload_fails(self):
        go, rust = self.healthy()
        go_logs = {"go-0": self.write("a.log", go),
                   "go-1": self.write("b.log", [go_assembled(6, 0, GO)])}
        s = pd.evaluate(RUST, go_logs, self.write("rust.log", rust), None)
        self.assertEqual(self.status(s)["go_assembled_rust_payloads"], "fail")

    def test_rust_decode_drop_fails(self):
        go, rust = self.healthy()
        rust.append(rust_line("WARN", "algo_agreement::demux",
                              "dropping proposal that failed to decode: Unknown field: zzunk", len=10))
        s = self.run_eval(go, rust)
        self.assertEqual(self.status(s)["rust_no_proposal_decode_drops"], "fail")

    def test_each_rust_deferral_failure_text_fails(self):
        for text in pd.DEFERRAL_FAILURES:
            go, rust = self.healthy()
            rust.append(rust_ignore(text))
            s = self.run_eval(go, rust)
            self.assertEqual(self.status(s)["rust_no_deferral_failures"], "fail", text)

    def test_rust_without_debug_lines_is_info_not_pass(self):
        go, rust = self.healthy()
        rust = [l for l in rust if "ignoring filtered message" not in l]
        s = self.run_eval(go, rust)
        self.assertEqual(self.status(s)["rust_no_deferral_failures"], "info")

    def test_go_deferral_failure_fails_and_default_level_is_info(self):
        go, rust = self.healthy()
        s = self.run_eval(go + [go_debug(pd.DEFERRAL_FAILURES[0])], rust)
        self.assertEqual(self.status(s)["go_no_deferral_failures"], "fail")
        go = [l for l in go if "emit actions" not in l]
        s = self.run_eval(go, rust)
        self.assertEqual(self.status(s)["go_no_deferral_failures"], "info")

    def test_same_round_pipelining_is_not_next_round(self):
        go, rust = self.healthy()
        go = [l for l in go if "pipelined" not in l] + [go_pipelined(6, 6, GO)]
        rust = [l for l in rust if "pipelined" not in l] + [rust_pipelined(6, 6, GO)]
        s = self.run_eval(go, rust)
        self.assertEqual(self.status(s)["next_round_pipelined"], "fail")

    def test_next_round_pipelining_of_a_rust_payload_is_attributed(self):
        go, rust = self.healthy()
        go.append(go_pipelined(9, 10, RUST))
        s = self.run_eval(go, rust, nodes=1)
        self.assertEqual(s["go"]["go-0"]["pipelined_next"], {"go": 1, "rust": 1})

    def test_no_period_change_fails(self):
        go, rust = self.healthy()
        go = [l for l in go if '"Period": 1' not in l]
        s = self.run_eval(go, rust)
        self.assertEqual(self.status(s)["period_change_assembled"], "fail")

    def test_rust_without_go_payloads_fails(self):
        go, rust = self.healthy()
        rust = [l for l in rust if "sender=%s" % GO not in l or "assembled" not in l]
        s = self.run_eval(go, rust)
        self.assertEqual(self.status(s)["rust_assembled_go_payloads"], "fail")

    def test_main_writes_json_and_exit_code(self):
        go, rust = self.healthy()
        out = os.path.join(self.dir, "out.json")
        rc = pd.main(["--rust-account", RUST, "--rust-log", self.write("rust.log", rust),
                      "--go-log", self.write("phase6-go-node-1.log", go), "--json-out", out])
        self.assertEqual(rc, 0)
        with open(out, encoding="utf-8") as f:
            self.assertIn("phase6-go-node-1", json.load(f)["go"])


if __name__ == "__main__":
    unittest.main()
