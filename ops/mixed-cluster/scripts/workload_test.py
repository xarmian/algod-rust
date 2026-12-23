#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Unit tests for workload.py (issue #1674).  No Docker, no network.

    python3 ops/mixed-cluster/scripts/workload_test.py
"""

import base64
import io
import json
import os
import re
import sys
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import phase26_probes as p26  # noqa: E402
import workload as wl  # noqa: E402

ADDR = "A" * 58


def txid(n):
    return ("T%051d" % n).replace("0", "A").replace("1", "B").replace("8", "C").replace("9", "D")[:52]


class FakeEnv:
    """Scripted stand-in for Env: every goal command "succeeds" and prints
    what real goal prints; commands whose text contains a key of `fail` exit
    non-zero.  Records every command it saw."""

    def __init__(self, fail=(), post_status=None, rounds=None, balances=None, default_balance=10_000_000):
        self.cmds = []
        # addr -> microAlgos for /v2/accounts; absent addresses report 10 Algo.
        self.balances = balances or {}
        self.default_balance = default_balance
        self.fail = tuple(fail)
        self.n = 0
        self.app = 100
        self.asset = 500
        self.round = 10
        self.post_status = post_status or {"go-node-1": 400, "rust-node-4": 400}
        self.posts = []
        self.accounts = 0
        self.wallet = None
        self.pq_keys = 0
        self.pending_confirmed = True  # /v2/transactions/pending/<id> reports a confirmed round
        self.pending_broken_on = ()  # nodes whose pending endpoint raises
        self.rest_calls = []
        self.min_fee = None  # reported by /v2/transactions/params when set
        self.signed_file_unreadable = False

    def _next_tx(self):
        self.n += 1
        return txid(self.n)

    def sh(self, cmd, timeout=180):
        self.cmds.append(cmd)
        for f in self.fail:
            if f in cmd:
                return 1, "goal: boom ({})".format(f)
        if "algokey salted generate" in cmd:
            self.pq_keys += 1
            return 0, ("Private key mnemonic: a b c\nScheme: falcon-1024\nPublic key: AAAA\n"
                       "Address salt: 0\nAddress: {}\n").format("P" + "A" * 56 + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[self.pq_keys])
        t = self._next_tx()
        if "rawsend" in cmd:
            self.round += 1
            return 0, "Raw transaction ID {} issued\nTransaction {} committed in round {}\n".format(t, t, self.round)
        if " -o " in cmd or "-s -o" in cmd:
            return 0, ""
        return 0, ""

    def goal(self, args, timeout=180):
        cmd = "goal {} -d /algod/data".format(args)
        self.cmds.append(cmd)
        for f in self.fail:
            if f in args:
                return 1, "goal: boom ({})".format(f)
        if args.startswith("clerk send -f " + ADDR + " "):
            # A funding send from the funder lands in the target's balance.
            m = re.search(r"-t (\S+) -a (\d+)", args)
            if m:
                self.balances[m.group(1)] = self.balances.get(m.group(1), self.default_balance) + int(m.group(2))
        if args.startswith("account new"):
            self.accounts += 1
            return 0, "Created new account with address {}\n".format(("B%057d" % self.accounts).replace("0", "A"))
        if args.startswith("account list"):
            return 0, "[online]\t{}\t{}\t1 microAlgos\n".format(ADDR, ADDR)
        t = self._next_tx()
        self.round += 1
        out = "Attempting\nIssued transaction from account X, txid {} (fee 1000)\nTransaction {} committed in round {}\n".format(
            t, t, self.round)
        if args.startswith("app create"):
            self.app += 1
            out += "Created app with app index {}\n".format(self.app)
        if args.startswith("asset create"):
            self.asset += 1
            out += "Created asset with asset index {}\n".format(self.asset)
        return 0, out

    def rest_json(self, path, node="go-node-1"):
        if "/v2/accounts/" in path:
            addr = path.rsplit("/", 1)[-1]
            return {"amount": self.balances.get(addr, self.default_balance), "min-balance": 100000,
                    "created-assets": [{"index": self.asset}], "created-apps": [{"id": self.app}]}
        self.rest_calls.append((node, path))
        if path == "/v2/transactions/params" and self.min_fee is not None:
            return {"min-fee": self.min_fee, "last-round": self.round}
        if "/v2/transactions/pending/" in path:
            if node in self.pending_broken_on:
                raise OSError("pending lookup failed on " + node)
            self.pending_polls = getattr(self, "pending_polls", 0) + 1
            return {"confirmed-round": self.round + 1 if self.pending_confirmed else 0}
        return {"last-round": self.round}

    def post_txn(self, node, raw):
        self.posts.append((node, raw))
        st = self.post_status[node]
        if isinstance(st, list):  # scripted per-call statuses; the last one repeats
            st = st.pop(0) if len(st) > 1 else st[0]
        return st, json.dumps({"txId": txid(900 + len(self.posts))})

    def fetch_file_b64(self, path):
        if self.signed_file_unreadable:
            return 1, ""
        return 0, base64.b64encode(b"signed-bytes").decode()

    def put_file(self, local, remote):
        self.cmds.append("put {} {}".format(local, remote))

    def current_round(self):
        return self.round

    def sleep(self, s):
        pass


class Phase26Env(FakeEnv):
    """FakeEnv for the phase26 scenario (issue #2694): payments built into a
    signed file are admitted (200), the neg.stxn bodies and the hand-built
    groups are refused (400) with the message go v5.1.1 gives; `rust_text`
    overrides the Rust node's message for one op."""

    GO_TEXT = {
        "p26_cross_type_lookup": "TransactionPool.Remember: transaction T: cannot look up X's app {app} as an asset",
        "p26_f5_fee_below_scheme_min": "TransactionPool.Remember: txgroup had 1000 in fees, which is less than 2000",
        "p26_ls_program_rejects": "transaction T: rejected by logic",
        "p26_grouped_heartbeat_appl": "At least one signature didn't pass verification",
        "p26_grouped_heartbeat_empty_seed": "transaction T: tx.HbSeed is empty",
        "p26_duplicate_txn_group": "transactionGroup: duplicate transaction: [1] repeats [0]",
    }

    def __init__(self, rust_text=None, **kw):
        kw.setdefault("post_status", {"go-node-1": 200, "rust-node-4": 200})
        super().__init__(**kw)
        self.last_file = None
        self.rust_text = rust_text or {}
        self.current_op = None
        self.crafted = {}
        # Issue #2698 item 6: the valid grouped heartbeat.
        self.hb_round = None
        self.hb_calls = []
        self.hb_status = {"go-node-1": 200, "rust-node-4": 200}
        self.hb_seen = None  # last-heartbeat the accounts endpoint reports; default: the real one

    HB = {"address": "W" * 58, "address_b64": base64.b64encode(bytes([1]) * 32).decode(),
          "vote_id_b64": base64.b64encode(bytes([2]) * 32).decode(), "key_dilution": 10,
          "seed_b64": base64.b64encode(bytes([3]) * 32).decode(),
          "proof": {k: base64.b64encode(bytes([4]) * n).decode()
                    for k, n in (("s", 64), ("p", 32), ("p2", 32), ("p1s", 64), ("p2s", 64))},
          "sender_b64": base64.b64encode(bytes([5]) * 32).decode(),
          "lsig_program_b64": base64.b64encode(bytes([0x0B, 0x31, 0x20])).decode()}

    def hb_proof(self, last_valid, seed_b64):
        self.hb_calls.append((last_valid, seed_b64))
        return 0, "noise" + chr(10) + json.dumps(self.HB) + chr(10)

    def sh(self, cmd, timeout=180):
        if "goal clerk send --from-program" in cmd and "p26_false" in cmd:
            self.current_op = "p26_ls_program_rejects"
        elif "--fee 1000 -o p26_neg.txn" in cmd:
            self.current_op = "p26_f5_fee_below_scheme_min"
        elif "goal app call" in cmd and "neg.stxn" in cmd:
            self.current_op = "p26_cross_type_lookup"
        return super().sh(cmd, timeout)

    def goal(self, args, timeout=180):
        if args.startswith("clerk compile"):
            self.cmds.append("goal {} -d /algod/data".format(args))
            return 0, "/tmp/w/p26_true.teal: {} (salted: {})\n".format("H" * 58, "S" * 58)
        return super().goal(args, timeout)

    def rest_json(self, path, node="go-node-1"):
        if path == "/v2/transactions/params":
            self.rest_calls.append((node, path))
            return {"min-fee": 1000, "last-round": self.round, "genesis-hash": base64.b64encode(bytes(32)).decode()}
        if path.startswith("/v2/blocks/"):
            self.rest_calls.append((node, path))
            return {"block": {"seed": base64.b64encode(bytes([9]) * 32).decode()}}
        if path.endswith("?exclude=all"):
            seen = self.hb_round if self.hb_seen is None else self.hb_seen.get(node, self.hb_round)
            return {"round": self.round + 10, "last-heartbeat": seen}
        return super().rest_json(path, node)

    def fetch_file_b64(self, path):
        self.last_file = path
        return super().fetch_file_b64(path)

    def post_txn(self, node, raw):
        op = None
        if b"p26_hb_grouped_valid_via_" in raw:
            self.posts.append((node, raw))
            self.hb_round = self.round + 1  # what the pending endpoint reports
            return self.hb_status[node], json.dumps({"txId": txid(900 + len(self.posts))})
        if raw != b"signed-bytes":  # a hand-built phase26_probes group
            if self.round not in self.crafted:
                self.crafted[self.round] = {
                    case["build"](max(self.round, 1), self.round + 500, bytes(32)): name
                    for name, case in p26.CASES.items()}
            op = self.crafted[self.round].get(raw)
        elif self.last_file and self.last_file.endswith("neg.stxn"):
            op = self.current_op
        if op is None:
            return super().post_txn(node, raw)
        self.posts.append((node, raw))
        text = self.GO_TEXT[op].format(app=self.app)
        if node == "rust-node-4" and op in self.rust_text:
            text = self.rust_text[op]
        return 400, json.dumps({"message": text})


def make(env=None, seed=1, **kw):
    out = io.StringIO()
    w = wl.Workload(env or FakeEnv(), out, seed, funder=ADDR, **kw)
    return w, out


def records(out):
    return [json.loads(x) for x in out.getvalue().splitlines()]


class HelpersTest(unittest.TestCase):
    def test_app_address_matches_go_algorand(self):
        # Application account reported by `goal app info --app-id 1079` on a
        # go-algorand v5.1.2-stable node.
        self.assertEqual(wl.app_address(1079), "RUCD7ASCU6TFKMIONZURZO5K5CMY6PCH4PM6BWQYG2NYQ7RNQSGZJ6IDXA")

    def test_parse_goal_output(self):
        t = "Q" * 52
        p = wl.parse_goal_output(
            "Issued transaction from account {a}, txid {t} (fee 1000)\nTransaction {t} committed in round 77\n"
            "Created app with app index 42\n".format(a=ADDR, t=t))
        self.assertEqual(p, {"txids": [t], "round": 77, "app_id": 42, "asset_id": None})

    def test_parse_does_not_mistake_address_for_txid(self):
        self.assertEqual(wl.parse_goal_output("to " + ADDR)["txids"], [])

    def test_genesis_funder(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"alloc": [{"addr": "X", "comment": "FeeSink"}, {"addr": "W1", "comment": "Wallet1"}]}, f)
        try:
            self.assertEqual(wl.genesis_funder(f.name), "W1")
        finally:
            os.unlink(f.name)
        self.assertIsNone(wl.genesis_funder("/nonexistent/genesis.json"))


class PlanTest(unittest.TestCase):
    def test_plan_is_deterministic_for_a_seed(self):
        a, _ = make(seed=7)
        b, _ = make(seed=7)
        self.assertEqual(a.plan(200), b.plan(200))

    def test_plan_differs_between_seeds(self):
        a, _ = make(seed=1)
        b, _ = make(seed=2)
        self.assertNotEqual(a.plan(200), b.plan(200))

    def test_first_pass_covers_every_scenario(self):
        a, _ = make(seed=3)
        self.assertEqual(a.plan(len(wl.SCENARIO_ORDER)), list(wl.SCENARIO_ORDER))
        self.assertEqual(set(wl.SCENARIO_ORDER), set(wl.Workload.SCENARIOS))
        self.assertEqual(set(wl.SCENARIO_WEIGHTS), set(wl.Workload.SCENARIOS))

    def test_plan_prefix_is_stable(self):
        a, _ = make(seed=5)
        self.assertEqual(a.plan(40), a.plan(400)[:40])

    def test_only_restricts_the_mix(self):
        a, _ = make(seed=5, only=["pay", "group"])
        self.assertEqual(set(a.plan(60)), {"pay", "group"})


class ScenarioTest(unittest.TestCase):
    def run_scenario(self, name, env=None, seed=1):
        env = env or FakeEnv()
        w, out = make(env, seed)
        w.actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        w.scenario = name
        wl.Workload.SCENARIOS[name](w)
        return w, env, records(out)

    def test_every_scenario_runs_against_a_cooperative_node(self):
        for name in wl.SCENARIO_ORDER:
            if name == "phase26":
                env = Phase26Env()
            else:
                env = FakeEnv(post_status={"go-node-1": 200, "rust-node-4": 200} if name == "pq" else None)
            w, out = make(env)
            w.actors = {k: ("%s" % k) * 58 for k in "ABCD"}
            w.scenario = name
            if name == "group":
                w.box_app = 1
            try:
                wl.Workload.SCENARIOS[name](w)
            except wl.ScenarioAbort as e:  # pragma: no cover - failure detail
                self.fail("{}: {}".format(name, e))
            steps = [r for r in records(out) if r["kind"] == "workload_step"]
            self.assertTrue(steps, name)

    def test_pay_never_spends_more_than_the_live_spendable_balance(self):
        # Issue #1792: a drained actor made `pay` try to spend 4.27 Algo it
        # no longer had; both nodes rejected it and the scenario aborted.
        actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        for seed in range(40):
            env = FakeEnv(balances={a: 1_200_000 for a in actors.values()})
            w, out = make(env, seed=seed)
            w.actors = dict(actors)
            w.scenario = "pay"
            wl.Workload.SCENARIOS["pay"](w)
            for c in env.cmds:
                if "clerk send" in c and "-f " + w.funder not in c and "-a 0" not in c:
                    amt = int(c.split("-a ")[1].split()[0])
                    sender = c.split("-f ")[1].split()[0]
                    # The fake never debits, so the final balance is the
                    # live one at send time (after any top-up).
                    self.assertLessEqual(amt, env.balances[sender] - 100000 - 1000, c)

    def test_pay_after_top_up_can_use_the_refilled_balance(self):
        # The fake env credits funding sends, so this exercises fund-then-pay:
        # a drained sender is refilled first and the amount then ranges over
        # the refilled balance, not the stale low one.
        actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        amounts = set()
        for seed in range(40):
            env = FakeEnv(balances={a: 150_000 for a in actors.values()})
            w, out = make(env, seed=seed)
            w.actors = dict(actors)
            w.scenario = "pay"
            wl.Workload.SCENARIOS["pay"](w)
            for c in env.cmds:
                if "clerk send" in c and "-f " + w.funder not in c and "-a 0" not in c:
                    amounts.add(int(c.split("-a ")[1].split()[0]))
        self.assertTrue(amounts and max(amounts) > 150_000, amounts)

    def test_top_up_skips_an_actor_whose_balance_cannot_be_read(self):
        actors = {k: ("%s" % k) * 58 for k in "AB"}
        env = FakeEnv(balances={a: 100_000 for a in actors.values()})
        env.rest_json_orig = env.rest_json
        def flaky(path, node="go-node-1"):
            if actors["A"] in path:
                raise OSError("rest down")
            return env.rest_json_orig(path, node)
        env.rest_json = flaky
        w, out = make(env)
        w.actors = dict(actors)
        w.top_up_actors()
        funded = [c for c in env.cmds if "clerk send -f " + ADDR in c]
        self.assertFalse(any("-t " + actors["A"] in c for c in funded), funded)
        self.assertTrue(any("-t " + actors["B"] in c for c in funded), funded)

    def test_underfunded_actor_is_topped_up_from_the_funder_before_pay(self):
        actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        env = FakeEnv(balances={a: 150_000 for a in actors.values()})
        w, out = make(env)
        w.actors = dict(actors)
        w.scenario = "pay"
        wl.Workload.SCENARIOS["pay"](w)
        funds = [c for c in env.cmds if "clerk send -f " + w.funder in c]
        self.assertTrue(funds, env.cmds)

    def test_top_up_actors_refills_only_the_drained_ones(self):
        actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        env = FakeEnv(balances={actors["A"]: 200_000, actors["B"]: 900_000_000})
        w, out = make(env)
        w.actors = dict(actors)
        w.top_up_actors()
        funded = [c for c in env.cmds if "clerk send -f " + ADDR in c]
        self.assertTrue(any("-t " + actors["A"] in c for c in funded), funded)
        self.assertFalse(any("-t " + actors["B"] in c for c in funded), funded)

    def test_run_all_tops_up_before_the_first_scenario(self):
        env = FakeEnv(default_balance=200_000)
        out = io.StringIO()
        ticks = iter(range(0, 100_000, 5))
        w = wl.Workload(env, out, 1, duration_s=100, funder=ADDR, clock=lambda: next(ticks))
        calls = []
        orig = w.top_up_actors
        w.top_up_actors = lambda: (calls.append(w.scenario), orig())[1]
        w.run_all()
        self.assertTrue(calls)
        self.assertNotIn("setup", calls)

    def test_boxes_scenario_exercises_every_box_opcode(self):
        _, env, recs = self.run_scenario("app_boxes")
        ops = [r["op"] for r in recs if r["kind"] == "workload_step"]
        for op in ("box_put", "box_create", "box_get", "box_extract", "box_replace", "box_splice",
                   "box_resize", "box_delete", "app_create", "app_delete"):
            self.assertIn(op, ops)
        joined = "\n".join(env.cmds)
        for arg in ("str:bput", "str:bcreate", "str:bget", "str:bext", "str:brepl", "str:bsplice",
                    "str:bresize", "str:bdel"):
            self.assertIn(arg, joined)

    def test_inner_scenario_exercises_every_inner_txn_kind(self):
        _, env, recs = self.run_scenario("app_inner")
        joined = "\n".join(env.cmds)
        for arg in ("ipay", "iasset", "iopt", "isend", "iaclose", "iappl", "icall", "idel"):
            self.assertIn("str:" + arg, joined)
        self.assertIn("closedel", joined)

    def test_close_delete_scenario_closes_the_app_account(self):
        _, env, recs = self.run_scenario("app_close_delete")
        self.assertTrue(any("app delete" in c and "closedel" in c for c in env.cmds))

    def test_notes_make_every_step_unique(self):
        _, env, _ = self.run_scenario("asset")
        notes = [c.split("--note ")[1].split()[0] for c in env.cmds if "--note " in c]
        self.assertEqual(len(notes), len(set(notes)))

    def test_same_seed_same_command_sequence(self):
        def cmds(seed):
            _, env, _ = self.run_scenario("pay", seed=seed)
            return [c for c in env.cmds if "clerk send" in c]
        self.assertEqual(cmds(9), cmds(9))
        self.assertNotEqual(cmds(9), cmds(10))

    def test_prerequisite_failure_aborts_the_scenario(self):
        env = FakeEnv(fail=("asset create",))
        w, out = make(env)
        w.actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_asset()
        # the failure is still recorded as a step
        self.assertTrue(any(r.get("outcome") == "rejected" for r in records(out)))


ACCEPT = {"go-node-1": 200, "rust-node-4": 200}


class PqScenarioTest(unittest.TestCase):
    """Issue #1958: Falcon-signed (PQ account) payments submitted through a Go
    node and through the Rust node must both commit."""

    def run_pq(self, env):
        w, out = make(env)
        w.actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        w.scenario = "pq"
        return w, out

    def steps(self, out):
        return [r for r in records(out) if r["kind"] == "workload_step"]

    def test_pq_addr_regex_reads_algokey_output(self):
        m = wl.PQ_ADDR_RE.search("Address salt: 0\nAddress: " + ADDR + "\n")
        self.assertEqual(m.group(1), ADDR)

    def test_pq_is_in_the_standard_mix(self):
        self.assertIn("pq", wl.SCENARIO_ORDER)
        self.assertIn("pq", wl.SCENARIO_WEIGHTS)
        self.assertIn("pq", wl.Workload.SCENARIOS)

    def test_one_pq_payment_through_each_node_and_both_confirm(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        w.sc_pq()
        self.assertEqual([n for n, _ in env.posts], ["go-node-1", "rust-node-4"])
        steps = self.steps(out)
        pq = [s for s in steps if s["op"].startswith("pq_pay_via_")]
        self.assertEqual([s["op"] for s in pq], ["pq_pay_via_go-node-1", "pq_pay_via_rust-node-4"])
        for s in pq:
            self.assertEqual((s["outcome"], s["ok"]), ("confirmed", True))
            self.assertEqual(len(s["txids"]), 1)
            self.assertIsNotNone(s["round"])
        # distinct transactions
        self.assertNotEqual(pq[0]["txids"], pq[1]["txids"])
        self.assertEqual(w.counters["unexpected"], 0)

    def test_pq_account_is_created_funded_then_signs_with_algokey(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        w.sc_pq()
        cmds = env.cmds
        gen = [i for i, c in enumerate(cmds) if "algokey salted generate" in c]
        self.assertEqual(len(gen), 1)
        pq_addr = "P" + "A" * 56 + "B"
        fund = [i for i, c in enumerate(cmds) if "clerk send" in c and "-t " + pq_addr in c]
        self.assertTrue(fund, cmds)
        self.assertGreater(fund[0], gen[0])
        builds = [i for i, c in enumerate(cmds) if "clerk send -f " + pq_addr in c and " -o " in c]
        signs = [i for i, c in enumerate(cmds) if "algokey salted sign" in c]
        self.assertEqual(len(builds), 2)
        self.assertEqual(len(signs), 2)
        self.assertGreater(builds[0], fund[0])
        self.assertGreater(signs[0], builds[0])
        # the unsigned build carries an explicit fee: goal does not know the PQ fee contribution
        self.assertTrue(all("--fee" in cmds[i] for i in builds))

    def test_a_node_rejecting_a_pq_payment_is_an_unexpected_step_and_aborts(self):
        env = FakeEnv(post_status={"go-node-1": 200, "rust-node-4": 400})
        w, out = self.run_pq(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_pq()
        bad = [s for s in self.steps(out) if s["op"] == "pq_pay_via_rust-node-4"]
        self.assertEqual(len(bad), 1)
        self.assertEqual((bad[0]["outcome"], bad[0]["ok"]), ("rejected", False))
        self.assertEqual(bad[0]["submissions"][0]["node"], "rust-node-4")
        self.assertEqual(bad[0]["submissions"][0]["status"], 400)
        self.assertEqual(w.counters["unexpected"], 1)

    def test_a_pq_payment_that_never_confirms_is_unexpected(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        env.pending_confirmed = False
        w, out = self.run_pq(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_pq()
        bad = [s for s in self.steps(out) if s["op"].startswith("pq_pay_via_")]
        self.assertEqual((bad[0]["outcome"], bad[0]["ok"]), ("rejected", False))
        self.assertLessEqual(env.pending_polls, wl.PQ_CONFIRM_POLLS)

    def test_the_pq_account_is_created_once_and_reused_across_draws(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        w.sc_pq()
        w.sc_pq()
        self.assertEqual(sum("algokey salted generate" in c for c in env.cmds), 1)
        self.assertEqual(len(env.posts), 4)
        pq_addr = "P" + "A" * 56 + "B"
        funding = [c for c in env.cmds if "clerk send" in c and "-t " + pq_addr in c]
        self.assertEqual(len(funding), 1, "an adequately funded reused account is not funded again")

    def test_a_drained_reused_pq_account_is_topped_up(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        w.sc_pq()
        env.balances["P" + "A" * 56 + "B"] = 1000  # drained (below its min balance)
        w.sc_pq()
        pq_addr = "P" + "A" * 56 + "B"
        funding = [c for c in env.cmds if "clerk send" in c and "-t " + pq_addr in c]
        self.assertEqual(len(funding), 2)

    def test_confirmation_is_polled_on_the_submitting_node(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        w.sc_pq()
        polled = [n for n, p in env.rest_calls if "/v2/transactions/pending/" in p]
        self.assertIn("rust-node-4", polled)
        self.assertIn("go-node-1", polled)

    def test_confirmation_falls_back_to_go_node_when_the_submitter_cannot_answer(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        env.pending_broken_on = ("rust-node-4",)
        w, out = self.run_pq(env)
        w.sc_pq()
        pq = [s for s in self.steps(out) if s["op"].startswith("pq_pay_via_")]
        self.assertTrue(all(s["ok"] for s in pq))

    def test_a_transient_submit_failure_is_retried_once(self):
        env = FakeEnv(post_status={"go-node-1": 200, "rust-node-4": [503, 200]})
        w, out = self.run_pq(env)
        w.sc_pq()
        self.assertEqual([n for n, _ in env.posts], ["go-node-1", "rust-node-4", "rust-node-4"])
        self.assertEqual(w.counters["unexpected"], 0)

    def test_a_connect_error_is_retried_but_a_real_rejection_is_not(self):
        env = FakeEnv(post_status={"go-node-1": [0, 200], "rust-node-4": 400})
        w, out = self.run_pq(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_pq()
        self.assertEqual([n for n, _ in env.posts], ["go-node-1", "go-node-1", "rust-node-4"])

    def test_an_unreadable_signed_file_is_a_recorded_failed_step(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        env.signed_file_unreadable = True
        w, out = self.run_pq(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_pq()
        bad = [s for s in self.steps(out) if s["op"].startswith("pq_pay_via_")]
        self.assertEqual((bad[0]["outcome"], bad[0]["ok"]), ("error", False))
        self.assertEqual(w.counters["unexpected"], 1)
        self.assertEqual(env.posts, [])

    def test_the_fee_scales_with_the_nodes_min_fee(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        env.min_fee = 2000
        w, out = self.run_pq(env)
        w.sc_pq()
        builds = [c for c in env.cmds if "clerk send -f P" in c and " -o " in c]
        self.assertTrue(builds and all("--fee 40000" in c for c in builds), builds)

    def test_the_fee_defaults_to_the_historical_min_fee_when_params_are_unavailable(self):
        env = FakeEnv(post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        w.sc_pq()
        builds = [c for c in env.cmds if "clerk send -f P" in c and " -o " in c]
        self.assertTrue(all("--fee 20000" in c for c in builds), builds)

    def test_key_generation_failure_aborts_before_anything_is_submitted(self):
        env = FakeEnv(fail=("salted generate",), post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_pq()
        self.assertEqual(env.posts, [])

    def test_signing_failure_aborts_without_submitting(self):
        env = FakeEnv(fail=("salted sign",), post_status=dict(ACCEPT))
        w, out = self.run_pq(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.sc_pq()
        self.assertEqual(env.posts, [])
        self.assertTrue(any(s["outcome"] == "error" for s in self.steps(out)))


class RobustnessTest(unittest.TestCase):
    def test_negative_build_failure_is_a_failed_step_with_the_output(self):
        env = FakeEnv(fail=("BUILD",))
        w, out = make(env)
        w.negative("close_account_with_assets", "BUILD me", "/tmp/w/neg.stxn")
        step = [r for r in records(out) if r["kind"] == "workload_step"][0]
        self.assertFalse(step["ok"])
        self.assertEqual(step["outcome"], "error")
        self.assertIn("boom", step["detail"])
        self.assertEqual(env.posts, [])
        self.assertEqual(w.counters["unexpected"], 1)

    def test_setup_abort_returns_nonzero_and_still_writes_summary(self):
        class DeadKmd(FakeEnv):
            def goal(self, args, timeout=180):
                return 1, "Couldn't list wallets: connection refused"

        out = io.StringIO()
        w = wl.Workload(DeadKmd(), out, 1, funder=ADDR)
        self.assertEqual(w.run_all(), 2)
        kinds = [r["kind"] for r in records(out)]
        self.assertIn("workload_abort", kinds)
        self.assertEqual(kinds[-1], "workload_summary")
        self.assertEqual([r for r in records(out) if r["kind"] == "workload_abort"][0]["scenario"], "setup")

    def test_funding_failure_in_setup_returns_nonzero(self):
        env = FakeEnv(fail=("clerk send",))
        out = io.StringIO()
        w = wl.Workload(env, out, 1, funder=ADDR)
        self.assertEqual(w.run_all(), 2)

    def test_unexpected_exception_in_setup_is_recorded(self):
        class Boom(FakeEnv):
            def current_round(self):
                raise RuntimeError("rest exploded")

        out = io.StringIO()
        w = wl.Workload(Boom(), out, 1, funder=ADDR)
        self.assertEqual(w.run_all(), 2)
        self.assertEqual(records(out)[-1]["kind"], "workload_summary")

    def test_rest_error_in_a_scenario_aborts_only_that_scenario(self):
        import urllib.error

        class RestDown(FakeEnv):
            def rest_json(self, path, node="go-node-1"):
                if "/v2/accounts/" in path:
                    raise urllib.error.URLError("connection refused")
                return super().rest_json(path, node)

        out = io.StringIO()
        ticks = iter(range(0, 100_000, 5))
        w = wl.Workload(RestDown(), out, 1, duration_s=3000, funder=ADDR, clock=lambda: next(ticks))
        rc = w.run_all()
        recs = records(out)
        self.assertEqual(rc, 0)
        self.assertEqual(recs[-1]["kind"], "workload_summary")
        aborts = [r for r in recs if r["kind"] == "workload_abort"]
        self.assertTrue(aborts)
        self.assertTrue(any("URLError" in a["reason"] for a in aborts))
        failed = [r for r in recs if r["kind"] == "workload_step" and not r["ok"]]
        self.assertTrue(failed)
        # scenarios that need no account lookup still ran after the failures
        self.assertGreater(len(w.scenario_counts), 1)

    def test_json_error_is_caught_too(self):
        class BadJson(FakeEnv):
            def rest_json(self, path, node="go-node-1"):
                if "/v2/accounts/" in path:
                    return {"unexpected": "shape"}
                return super().rest_json(path, node)

        out = io.StringIO()
        ticks = iter(range(0, 100_000, 5))
        w = wl.Workload(BadJson(), out, 1, only=["min_balance"], duration_s=200, funder=ADDR,
                        clock=lambda: next(ticks))
        w.run_all()
        self.assertEqual(records(out)[-1]["kind"], "workload_summary")
        self.assertTrue([r for r in records(out) if r["kind"] == "workload_abort"])


class NegativeTest(unittest.TestCase):
    def neg(self, post_status):
        env = FakeEnv(post_status=post_status)
        w, out = make(env)
        w.negative("close_account_with_assets", "build", "/tmp/w/neg.stxn")
        return w, env, records(out)

    def test_both_reject_is_expected_and_clean(self):
        w, env, recs = self.neg({"go-node-1": 400, "rust-node-4": 400})
        step = [r for r in recs if r["kind"] == "workload_step"][0]
        self.assertEqual((step["outcome"], step["expect"], step["ok"]), ("rejected", "rejected", True))
        self.assertEqual({n for n, _ in env.posts}, {"go-node-1", "rust-node-4"})
        self.assertEqual(w.counters["submit_divergence"], 0)
        self.assertFalse([r for r in recs if r["kind"] == "workload_divergence"])

    def test_rust_admitting_what_go_rejects_is_a_divergence(self):
        w, _, recs = self.neg({"go-node-1": 400, "rust-node-4": 200})
        self.assertEqual(w.counters["submit_divergence"], 1)
        div = [r for r in recs if r["kind"] == "workload_divergence"]
        self.assertEqual(len(div), 1)
        self.assertEqual(div[0]["op"], "close_account_with_assets")

    def test_go_admitting_what_rust_rejects_is_a_divergence(self):
        w, _, recs = self.neg({"go-node-1": 200, "rust-node-4": 400})
        self.assertEqual(w.counters["submit_divergence"], 1)

    def test_both_admit_is_unexpected_but_not_a_divergence(self):
        w, _, recs = self.neg({"go-node-1": 200, "rust-node-4": 200})
        self.assertEqual(w.counters["submit_divergence"], 0)
        self.assertEqual(w.counters["unexpected"], 1)

    def test_unreachable_node_counts_as_divergence(self):
        w, _, _ = self.neg({"go-node-1": 400, "rust-node-4": 0})
        self.assertEqual(w.counters["submit_divergence"], 1)


class DriverTest(unittest.TestCase):
    def test_run_all_stops_on_duration_and_writes_summary(self):
        env = FakeEnv()
        ticks = iter(range(0, 10_000, 40))
        out = io.StringIO()
        w = wl.Workload(env, out, 1, duration_s=300, funder=ADDR, clock=lambda: next(ticks))
        w.run_all = wl.Workload.run_all.__get__(w)
        # setup() copies TEAL files with docker cp; the fake records it instead.
        w.run_all()
        recs = records(out)
        self.assertEqual(recs[0]["kind"], "workload_kmd")
        kinds = [r["kind"] for r in recs]
        self.assertIn("workload_meta", kinds)
        self.assertEqual(kinds[-1], "workload_summary")
        summary = recs[-1]
        self.assertGreater(summary["steps"], 4)
        self.assertEqual(summary["seed"], 1)

    def test_kmd_warmup_retries_then_switches_user(self):
        class FlakyKmd(FakeEnv):
            users = ("root", "algorand")
            user = "root"

            def goal(self, args, timeout=180):
                if args == "wallet list" and self.user == "root":
                    return 1, "Couldn't list wallets: connection refused"
                return super().goal(args, timeout)

        env = FlakyKmd()
        out = io.StringIO()
        w = wl.Workload(env, out, 1, funder=ADDR)
        w.warm_kmd()
        rec = records(out)[0]
        self.assertEqual((rec["kind"], rec["user"]), ("workload_kmd", "algorand"))

    def test_kmd_warmup_clears_a_stale_kmd_pid_first(self):
        """Issue #2737: `goal kmd start` SIGTERMs the PID in kmd.pid first, so
        the stale file must be dealt with before the first `kmd start`."""
        env = FakeEnv()
        w = wl.Workload(env, io.StringIO(), 1, funder=ADDR)
        w.warm_kmd()
        guard = [i for i, c in enumerate(env.cmds) if c == wl.clear_stale_kmd_pid_cmd()]
        start = [i for i, c in enumerate(env.cmds) if "kmd start" in c]
        self.assertTrue(guard and start, env.cmds)
        self.assertLess(guard[0], start[0])

    @unittest.skipUnless(os.path.isdir("/proc/self") and os.path.exists("/bin/sh"), "needs /proc and /bin/sh")
    def test_stale_kmd_pid_is_dropped_unless_it_names_a_running_kmd(self):
        import shutil
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "kmd-v0.5"))
        pid_file = os.path.join(d, "kmd-v0.5", "kmd.pid")

        def run(pid):
            if pid is None:
                if os.path.exists(pid_file):
                    os.remove(pid_file)
            else:
                with open(pid_file, "w") as f:
                    f.write("{}\n".format(pid))
            rc = subprocess.run(["/bin/sh", "-c", wl.clear_stale_kmd_pid_cmd(d)], check=False).returncode
            return rc, os.path.exists(pid_file)

        # a live process that is not kmd (this test), e.g. algod after a restart
        self.assertEqual(run(os.getpid()), (0, False))
        # no such process
        self.assertEqual(run(2 ** 22 + 12345), (0, False))
        # no file at all
        self.assertEqual(run(None), (0, False))
        # a running kmd keeps its file
        kmd = os.path.join(d, "kmd")
        shutil.copy(shutil.which("sleep"), kmd)
        p = subprocess.Popen([kmd, "30"])
        try:
            self.assertEqual(run(p.pid), (0, True))
        finally:
            p.kill()
            p.wait()
            shutil.rmtree(d, ignore_errors=True)

    def test_kmd_never_ready_aborts_setup_with_a_record(self):
        class DeadKmd(FakeEnv):
            def goal(self, args, timeout=180):
                return 1, "Couldn't list wallets: connection refused"

        out = io.StringIO()
        w = wl.Workload(DeadKmd(), out, 1, funder=ADDR)
        w.run_all()
        kinds = [r["kind"] for r in records(out)]
        self.assertIn("workload_abort", kinds)
        self.assertEqual(kinds[-1], "workload_summary")

    def test_scenario_abort_is_recorded_and_run_continues(self):
        env = FakeEnv(fail=("asset create",))
        out = io.StringIO()
        ticks = iter(range(0, 100_000, 5))
        w = wl.Workload(env, out, 1, duration_s=2000, funder=ADDR, clock=lambda: next(ticks))
        w.run_all()
        aborts = [r for r in records(out) if r["kind"] == "workload_abort"]
        self.assertTrue(aborts)
        self.assertGreater(len(w.scenario_counts), 1)

    def test_round_budget_stops_mid_scenario_and_still_writes_summary(self):
        class Advancing(FakeEnv):
            def current_round(self):
                self.round += 1  # every poll moves the chain forward
                return self.round

        env = Advancing()
        out = io.StringIO()
        w = wl.Workload(env, out, 1, rounds=wl.STOP_MARGIN_ROUNDS + 12, funder=ADDR)
        w.run_all()
        recs = records(out)
        self.assertEqual(recs[-1]["kind"], "workload_summary")
        # cut short: the first pass of scenarios (9) cannot have completed
        self.assertLess(sum(w.scenario_counts.values()), len(wl.SCENARIO_ORDER))

    def test_stops_when_round_budget_is_spent(self):
        env = FakeEnv()
        out = io.StringIO()
        w = wl.Workload(env, out, 1, rounds=5, funder=ADDR)
        w.start_round = env.round
        env.round += 10
        self.assertTrue(w.should_stop())


TIMEOUT_OUT = (
    "Attempting to send\nIssued transaction from account X, txid {t} (fee 1000)\n"
    "Transaction {t} still pending as of round 2\n"
    "Error processing command: timeout waiting for round\n"
)


class WaitTimeoutEnv(FakeEnv):
    """goal sends fail with goal's wait timeout (the transaction itself was
    submitted), the way a young chain makes goal give up at round 2 (issue
    #2192).  Whether it is committed is what /v2/transactions/pending says."""

    def goal(self, args, timeout=180):
        if args.startswith("clerk send"):
            self.cmds.append("goal {} -d /algod/data".format(args))
            return 1, TIMEOUT_OUT.format(t=self._next_tx())
        return super().goal(args, timeout)

    def sh(self, cmd, timeout=180):
        if "rawsend" in cmd:
            self.cmds.append(cmd)
            return 1, TIMEOUT_OUT.format(t=self._next_tx())
        return super().sh(cmd, timeout)


class WaitTimeoutTest(unittest.TestCase):
    """Issue #2192: a goal wait timeout is not a rejection when the ledger
    has the transaction."""

    def test_a_timed_out_wait_for_a_committed_txn_is_recorded_confirmed(self):
        env = WaitTimeoutEnv()
        w, out = make(env)
        w.funder = ADDR
        w.run("fund", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), must=True)
        rec = [r for r in records(out) if r["kind"] == "workload_step"][0]
        self.assertEqual((rec["outcome"], rec["ok"]), ("confirmed", True))
        self.assertEqual(rec["round"], env.round + 1)
        self.assertIn("ledger-confirmed", rec["detail"])
        self.assertEqual(w.counters["unexpected"], 0)
        self.assertTrue(any("/v2/transactions/pending/" in p for _, p in env.rest_calls))

    def test_a_timed_out_wait_for_an_uncommitted_txn_is_still_rejected(self):
        env = WaitTimeoutEnv()
        env.pending_confirmed = False
        w, out = make(env)
        with self.assertRaises(wl.ScenarioAbort):
            w.run("fund", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), must=True)
        rec = [r for r in records(out) if r["kind"] == "workload_step"][0]
        self.assertEqual((rec["outcome"], rec["ok"]), ("rejected", False))
        self.assertLessEqual(env.pending_polls, wl.WAIT_TIMEOUT_CONFIRM_POLLS)

    def test_a_real_rejection_is_not_looked_up_nor_confirmed(self):
        # goal reports the node's refusal: no "still pending"/timeout text, so
        # the pending endpoint must not even be asked (a txid is in the text).
        class Refused(FakeEnv):
            def goal(self, args, timeout=180):
                if args.startswith("clerk send"):
                    self.cmds.append("goal " + args)
                    return 1, "Issued transaction, txid {}\ntransaction rejected: overspend\n".format(self._next_tx())
                return super().goal(args, timeout)

        env = Refused()
        w, out = make(env)
        parsed, rec = w.run("send", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), expect="rejected")
        self.assertEqual((rec["outcome"], rec["ok"]), ("rejected", True))
        self.assertEqual([c for c in env.rest_calls if "/v2/transactions/pending/" in c[1]], [])

    def test_a_group_confirms_only_when_every_txid_is_committed(self):
        class GroupTimeout(WaitTimeoutEnv):
            commit = (True, True)  # which of the group's txids the ledger has

            def sh(self, cmd, timeout=180):
                if "rawsend" in cmd:
                    self.cmds.append(cmd)
                    a, b = self._next_tx(), self._next_tx()
                    self.group = (a, b)
                    return 1, (
                        "Issued transaction, txid {a}\nIssued transaction, txid {b}\n"
                        "Transaction {a} still pending as of round 2\n"
                        "Error processing command: timeout waiting for round\n"
                    ).format(a=a, b=b)
                return FakeEnv.sh(self, cmd, timeout)

            def rest_json(self, path, node="go-node-1"):
                if "/v2/transactions/pending/" in path:
                    self.rest_calls.append((node, path))
                    i = self.group.index(path.rsplit("/", 1)[-1])
                    return {"confirmed-round": 11 + i if self.commit[i] else 0}
                return super().rest_json(path, node)

        for commit, outcome, rnd in (((True, True), "confirmed", 12), ((True, False), "rejected", None)):
            env = GroupTimeout()
            env.commit = commit
            w, out = make(env)
            parsed, rec = w.run_shell("grp", "goal clerk rawsend -f g.stx")
            self.assertEqual(rec["outcome"], outcome, commit)
            self.assertEqual(rec["round"], rnd, commit)

    def test_run_shell_applies_the_same_rule(self):
        env = WaitTimeoutEnv()
        w, out = make(env)
        parsed, rec = w.run_shell("grp", "goal clerk rawsend -f g.stx", must=True)
        self.assertEqual((rec["outcome"], rec["ok"]), ("confirmed", True))


class LeftoversTest(unittest.TestCase):
    """Issue #2268: review leftovers of the wait-timeout handling."""

    def _timeout_env(self, info, goal_prefix=("clerk send",), rc=1, header=None):
        """An env whose goal commands matching `goal_prefix` time out with the
        transaction submitted, and whose pending endpoint answers `info`."""

        class E(FakeEnv):
            sleeps = 0

            def goal(self, args, timeout=180):
                if args.startswith(goal_prefix):
                    self.cmds.append("goal {} -d /algod/data".format(args))
                    t = self._next_tx()
                    body = TIMEOUT_OUT.format(t=t)
                    if header:
                        body = header + body
                    return rc, body
                return super().goal(args, timeout)

            def rest_json(self, path, node="go-node-1"):
                if "/v2/transactions/pending/" in path:
                    self.rest_calls.append((node, path))
                    if callable(info):
                        return info(path)
                    return dict(info)
                return super().rest_json(path, node)

            def sleep(self, s):
                self.sleeps += 1

        return E()

    def test_a_created_asset_after_a_goal_timeout_still_has_its_id(self):
        env = self._timeout_env({"confirmed-round": 11, "asset-index": 777}, goal_prefix=("asset create",))
        w, out = make(env)
        parsed, rec = w.run("asset create", "asset create --creator {} --total 1 --unitname X".format(ADDR), must=True)
        self.assertEqual((rec["outcome"], rec["ok"]), ("confirmed", True))
        self.assertEqual(parsed["asset_id"], 777)
        self.assertEqual(parsed["round"], 11)

    def test_a_created_app_after_a_goal_timeout_still_has_its_id(self):
        env = self._timeout_env({"confirmed-round": 11, "application-index": 888}, goal_prefix=("app create",))
        w, out = make(env)
        parsed, rec = w.run("app create", "app create --creator {} --approval-prog a --clear-prog c".format(ADDR), must=True)
        self.assertEqual(parsed["app_id"], 888)

    def test_the_hard_shell_timeout_looks_up_the_txids_goal_had_printed(self):
        class T(FakeEnv):
            def goal(self, args, timeout=180):
                if args.startswith("clerk send"):
                    t = self._next_tx()
                    return 124, "timeout after 180s: goal clerk send\nIssued transaction, txid {}\n".format(t)
                return super().goal(args, timeout)

        env = T()
        w, out = make(env)
        parsed, rec = w.run("fund", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), must=True)
        self.assertEqual((rec["outcome"], rec["ok"]), ("confirmed", True))

    def test_the_hard_shell_timeout_with_no_txid_printed_is_rejected_without_a_lookup(self):
        class T(FakeEnv):
            def goal(self, args, timeout=180):
                if args.startswith("clerk send"):
                    return 124, "timeout after 180s: goal clerk send -f {}".format(ADDR)
                return super().goal(args, timeout)

        env = T()
        w, out = make(env)
        parsed, rec = w.run("fund", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), expect="rejected")
        self.assertEqual(rec["outcome"], "rejected")
        self.assertEqual([c for c in env.rest_calls if "/pending/" in c[1]], [])

    def test_env_sh_keeps_the_partial_output_of_a_timed_out_command(self):
        import subprocess

        def fake_run(*a, **k):
            raise subprocess.TimeoutExpired(a[0], 5, output=b"Issued transaction, txid " + b"A" * 52 + b"\n")

        real = wl.subprocess.run
        wl.subprocess.run = fake_run
        try:
            rc, out = wl.Env().sh("goal clerk send", timeout=5)
        finally:
            wl.subprocess.run = real
        self.assertEqual(rc, 124)
        self.assertIn("timeout after 5s", out)
        self.assertIn("A" * 52, out)

    def test_the_timeout_phrase_with_no_txid_is_rejected_without_a_lookup(self):
        class E(FakeEnv):
            def goal(self, args, timeout=180):
                if args.startswith("clerk send"):
                    return 1, "Error processing command: timeout waiting for round\n"
                return super().goal(args, timeout)

        env = E()
        w, out = make(env)
        parsed, rec = w.run("fund", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), expect="rejected")
        self.assertEqual(rec["outcome"], "rejected")
        self.assertEqual([c for c in env.rest_calls if "/pending/" in c[1]], [])

    def test_a_url_error_during_the_lookup_is_a_rejection_not_a_crash(self):
        def boom(path):
            raise urllib.error.URLError("connection refused")

        env = self._timeout_env(boom)
        w, out = make(env)
        parsed, rec = w.run("fund", "clerk send -f {} -t {} -a 1".format(ADDR, ADDR), expect="rejected")
        self.assertEqual(rec["outcome"], "rejected")

    def test_the_lookup_budget_is_shared_by_the_whole_group_and_never_sleeps_after_the_last_poll(self):
        class G(FakeEnv):
            sleeps = 0

            def sh(self, cmd, timeout=180):
                if "rawsend" in cmd:
                    self.cmds.append(cmd)
                    ids = [self._next_tx() for _ in range(3)]
                    return 1, "".join("Issued transaction, txid {}\n".format(i) for i in ids) + (
                        "Transaction {} still pending as of round 2\nError processing command: timeout waiting for round\n".format(ids[0])
                    )
                return super().sh(cmd, timeout)

            def rest_json(self, path, node="go-node-1"):
                if "/v2/transactions/pending/" in path:
                    self.rest_calls.append((node, path))
                    return {"confirmed-round": 0}
                return super().rest_json(path, node)

            def sleep(self, s):
                self.sleeps += 1

        env = G()
        w, out = make(env)
        parsed, rec = w.run_shell("grp", "goal clerk rawsend -f g.stx", expect="rejected")
        self.assertEqual(rec["outcome"], "rejected")
        lookups = [c for c in env.rest_calls if "/pending/" in c[1]]
        self.assertLessEqual(len(lookups), wl.WAIT_TIMEOUT_CONFIRM_POLLS * 3)
        self.assertEqual(env.sleeps, wl.WAIT_TIMEOUT_CONFIRM_POLLS - 1)

    def test_pq_confirmation_does_not_sleep_after_its_last_poll(self):
        env = FakeEnv()
        env.pending_confirmed = False
        env.sleeps = 0
        env.sleep = lambda s: setattr(env, "sleeps", env.sleeps + 1)
        w, out = make(env)
        self.assertIsNone(w.pq_confirmed_round(txid(1), "go-node-1", polls=4))
        self.assertEqual(env.sleeps, 3)


class Phase26ScenarioTest(unittest.TestCase):
    """Issue #2694: the phase-26 live checks on the `future` cluster."""

    def run_p26(self, env):
        w, out = make(env)
        w.actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        w.scenario = "phase26"
        w.sc_phase26()
        recs = records(out)
        steps = {}
        for r in recs:
            if r["kind"] == "workload_step":
                steps.setdefault(r["op"], []).append(r)
        return w, recs, steps

    def test_runs_once_in_the_first_pass_and_never_in_the_random_mix(self):
        self.assertEqual(wl.SCENARIO_ORDER[-1], "phase26")
        self.assertEqual(wl.SCENARIO_WEIGHTS["phase26"], 0)
        a, _ = make(seed=9)
        plan = a.plan(300)
        self.assertEqual(plan.count("phase26"), 1)

    def test_phase26_alone_can_still_be_planned(self):
        a, _ = make(seed=9, only=["phase26"])
        self.assertEqual(a.plan(3), ["phase26"] * 3)

    def test_every_check_runs_and_passes_against_cooperative_nodes(self):
        env = Phase26Env()
        w, recs, steps = self.run_p26(env)
        self.assertEqual([r for r in recs if r["kind"] in ("workload_abort", "workload_divergence")], [])
        for op in list(p26.CASES) + ["p26_cross_type_lookup", "p26_f5_fee_below_scheme_min",
                                     "p26_m8_fee_below_scheme_min", "p26_ls_program_rejects"]:
            self.assertEqual([(s["outcome"], s["ok"]) for s in steps[op]], [("rejected", True)], op)
            for sub in steps[op][0]["submissions"]:
                self.assertIn("message", sub)
        for prefix in ("p26_f5", "p26_ed", "p26_m4", "p26_m6", "p26_m8", "p26_dl_f1", "p26_dl_f5", "p26_dl_ed",
                       "p26_dl_m4", "p26_dl_m6", "p26_dl_m8", "p26_ls", "p26_ls_headers"):
            for node in ("go-node-1", "rust-node-4"):
                op = "{}_pay_via_{}".format(prefix, node)
                self.assertEqual([(s["outcome"], s["ok"]) for s in steps[op]], [("confirmed", True)], op)
        self.assertEqual([(s["outcome"], s["ok"]) for s in steps["p26_cross_type_control"]], [("confirmed", True)])
        self.assertEqual(w.counters["unexpected"], 0)

    def test_commands_use_the_scheme_tools(self):
        env = Phase26Env()
        self.run_p26(env)
        cmds = "\n".join(env.cmds)
        for scheme in ("falcon-512", "ed25519", "falcon-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
            self.assertIn("algokey salted generate -S " + scheme, cmds)
        self.assertEqual(cmds.count("algokey salted sign-program"), 6)
        self.assertEqual(cmds.count(" -L /tmp/w/p26_dl_"), 12)
        # ml-dsa-87 needs 5 min fees in all
        self.assertEqual(cmds.count("-a 1 --fee 4000 -o p26_neg.txn"), 1)
        self.assertIn("--from-program /tmp/w/p26_true.teal --salted", cmds)
        # the ls account is funded at the address goal clerk compile printed
        self.assertIn("-t " + "S" * 58, cmds)
        self.assertIn("--foreign-asset 101", cmds)

    def test_a_different_rust_message_is_a_divergence(self):
        env = Phase26Env(rust_text={"p26_cross_type_lookup": "TransactionPool.Remember: something else"})
        w, recs, steps = self.run_p26(env)
        divs = [r for r in recs if r["kind"] == "workload_divergence"]
        self.assertEqual([d["op"] for d in divs], ["p26_cross_type_lookup"])
        self.assertIn("message go=", divs[0]["problems"][0])
        self.assertEqual(w.counters["submit_divergence"], 1)

    def test_valid_grouped_heartbeat_is_committed_through_each_node(self):
        env = Phase26Env()
        w, recs, steps = self.run_p26(env)
        for node in ("go-node-1", "rust-node-4"):
            op = "p26_hb_grouped_valid_via_" + node
            self.assertEqual([(s["outcome"], s["ok"]) for s in steps[op]], [("confirmed", True)], op)
            self.assertEqual(len(steps[op][0]["txids"]), 2)
        self.assertEqual([(s["outcome"], s["ok"]) for s in steps["p26_hb_last_heartbeat"]], [("confirmed", True)])
        # signed for last-valid = first-valid + 10, with the first-valid block's seed
        self.assertEqual(len(env.hb_calls), 2)
        self.assertEqual(env.hb_calls[0][1], base64.b64encode(bytes([9]) * 32).decode())
        hb_posts = [n for n, raw in env.posts if b"p26_hb_grouped_valid_via_" in raw]
        self.assertEqual(hb_posts, ["go-node-1", "rust-node-4"])

    def test_a_heartbeat_refused_by_the_rust_node_fails_the_step(self):
        env = Phase26Env()
        env.hb_status = {"go-node-1": 200, "rust-node-4": 400}
        w, recs, steps = self.run_p26(env)
        self.assertEqual([(s["outcome"], s["ok"]) for s in steps["p26_hb_grouped_valid_via_rust-node-4"]],
                         [("rejected", False)])
        aborts = [r for r in recs if r["kind"] == "workload_abort"]
        self.assertEqual([a["scenario"] for a in aborts], ["phase26/p26_valid_heartbeat"])

    def test_a_different_last_heartbeat_is_a_divergence(self):
        env = Phase26Env()
        env.hb_seen = {"rust-node-4": 3}
        w, recs, steps = self.run_p26(env)
        divs = [r for r in recs if r["kind"] == "workload_divergence"]
        self.assertEqual([d["op"] for d in divs], ["p26_hb_last_heartbeat"])
        self.assertIn("rust-node-4 reports last-heartbeat 3", divs[0]["problems"][0])

    def test_go_not_reaching_the_rule_is_a_divergence_even_when_both_agree(self):
        # A protocol without AllowGroupedHeartbeats: both refuse the grouping.
        env = Phase26Env()
        env.GO_TEXT = dict(Phase26Env.GO_TEXT, p26_grouped_heartbeat_appl=p26.HEARTBEAT_IN_RESOURCE_GROUP)
        _, recs, _ = self.run_p26(env)
        divs = [r for r in recs if r["kind"] == "workload_divergence"]
        self.assertEqual([d["op"] for d in divs], ["p26_grouped_heartbeat_appl"])

    def test_an_aborted_part_does_not_skip_the_others(self):
        env = Phase26Env(fail=("app create",))
        _, recs, steps = self.run_p26(env)
        aborts = [r for r in recs if r["kind"] == "workload_abort"]
        self.assertEqual([a["scenario"] for a in aborts], ["phase26/p26_cross_type"])
        self.assertIn("p26_ls_pay_via_rust-node-4", steps)
        self.assertIn("p26_duplicate_txn_group", steps)


class PoolRetryEnv(FakeEnv):
    """Issue #2698 item 8: a small-block cluster. The oversized group is
    refused with ErrNoSpace, measuring payments are admitted, and each
    refused group raises a node's pending-block count when `leaky` names it
    (go's pool before v5.1.1), which shows in the fee it reports."""

    def __init__(self, limit=4096, leaky=(), round_steps=None, **kw):
        super().__init__(**kw)
        self.limit = limit
        self.leaky = set(leaky)
        self.count = {"go-node-1": 0, "rust-node-4": 0}
        self.fee = {"go-node-1": 0, "rust-node-4": 0}
        # current_round() answers, consumed one per call; then constant.
        self.round_steps = list(round_steps or [])

    def sh(self, cmd, timeout=180):
        if cmd.startswith("cat ") and cmd.endswith("/consensus.json"):
            self.cmds.append(cmd)
            if self.limit is None:
                return 1, "cat: no such file"
            return 0, json.dumps({"future": {"MaxTxnBytesPerBlock": self.limit}})
        return super().sh(cmd, timeout)

    def rest_json(self, path, node="go-node-1"):
        if path == "/v2/status":
            return {"last-round": self.round, "last-version": "future"}
        if path == "/v2/transactions/params":
            return {"min-fee": 1000, "fee": self.fee[node], "last-round": self.round}
        return super().rest_json(path, node)

    def fetch_file_b64(self, path):
        return 0, base64.b64encode(path.encode()).decode()

    def post_txn(self, node, raw):
        self.posts.append((node, raw))
        if raw.endswith(b"_big.stxn"):
            if node in self.leaky:
                self.count[node] += 1
            return 400, json.dumps({"message": "TransactionPool.Remember: " + p26.NO_SPACE})
        c = self.count[node]
        self.fee[node] = 2 ** (c - 1) if c > 1 else 0
        return 200, json.dumps({"txId": txid(900 + len(self.posts))})

    def current_round(self):
        if self.round_steps:
            self.round = self.round_steps.pop(0)
        return self.round


class PoolRetryTest(unittest.TestCase):
    def run_probe(self, env):
        w, out = make(env)
        w.actors = {k: ("%s" % k) * 58 for k in "ABCD"}
        w.scenario = "phase26"
        w.p26_pool_retry()
        return w, records(out)

    def test_go_like_nodes_pass(self):
        env = PoolRetryEnv(round_steps=[10, 10, 11])
        w, recs = self.run_probe(env)
        steps = [r for r in recs if r["kind"] == "workload_step" and r["op"] == "p26_pool_retry_undo"]
        self.assertEqual([(s["outcome"], s["ok"]) for s in steps], [("confirmed", True)])
        self.assertEqual([r for r in recs if r["kind"] == "workload_divergence"], [])
        obs = [r for r in recs if r["kind"] == "workload_p26_pool_retry"][0]
        self.assertEqual(obs["group_size"], 4)
        self.assertEqual(len(obs["attempts"]), 3)
        # 3 oversized posts + 2 measuring payments, to each node
        self.assertEqual(sum(1 for n, raw in env.posts if raw.endswith(b"_big.stxn")), 6)
        self.assertEqual(len(env.posts), 10)
        build = [c for c in env.cmds if "goal clerk group" in c][0]
        self.assertEqual(build.count("--note p26-pool-retry-"), 4)
        self.assertEqual(build.count(" -s -o "), 4)

    def test_a_leaky_rust_pool_is_a_divergence(self):
        env = PoolRetryEnv(leaky=("rust-node-4",), round_steps=[10, 10, 11])
        w, recs = self.run_probe(env)
        divs = [r for r in recs if r["kind"] == "workload_divergence"]
        self.assertEqual([d["op"] for d in divs], ["p26_pool_retry_undo"])
        self.assertTrue(any("rust-node-4 is 4" in p for p in divs[0]["problems"]), divs[0]["problems"])
        self.assertEqual(w.counters["unexpected"], 1)

    def test_a_try_that_straddles_a_block_is_repeated(self):
        env = PoolRetryEnv(round_steps=[10, 11, 12, 12, 13])
        w, recs = self.run_probe(env)
        tries = [r for r in recs if r["kind"] == "workload_p26_pool_retry"]
        self.assertEqual([t["try"] for t in tries], [0, 1])
        self.assertEqual(tries[0]["straddled"], [10, 11])
        self.assertEqual(w.counters["unexpected"], 0)

    def test_every_try_straddling_is_a_failed_step(self):
        env = PoolRetryEnv(round_steps=list(range(10, 40)))
        w, recs = self.run_probe(env)
        steps = [r for r in recs if r["kind"] == "workload_step"]
        self.assertEqual([(s["op"], s["ok"]) for s in steps if s["op"] == "p26_pool_retry_undo"],
                         [("p26_pool_retry_undo", False)])

    def test_skipped_without_a_small_block_override(self):
        for limit in (None, 5 * 1024 * 1024):
            env = PoolRetryEnv(limit=limit)
            w, recs = self.run_probe(env)
            self.assertEqual([r["part"] for r in recs if r["kind"] == "workload_skip"], ["p26_pool_retry"])
            self.assertEqual(env.posts, [])
            self.assertEqual(w.seq, 0)


if __name__ == "__main__":
    unittest.main()
