#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Unit tests for phase26_probes.py (issue #2694).  No cluster needed.

    python3 ops/mixed-cluster/scripts/phase26_probes_test.py
"""
import base64
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519_py as ed  # noqa: E402
import phase26_probes as p26  # noqa: E402

GH = bytes([3]) * 32


def split_msgpack_maps(data):
    """Split back-to-back top-level SignedTxn maps (only the shapes enc()
    writes) into [(key, raw value bytes)] lists."""
    out, i = [], 0

    def skip(i):
        b = data[i]
        if b < 0x80:
            return i + 1
        if 0x80 <= b <= 0x8F:
            n, i = b - 0x80, i + 1
            for _ in range(2 * n):
                i = skip(i)
            return i
        if 0x90 <= b <= 0x9F:
            n, i = b - 0x90, i + 1
            for _ in range(n):
                i = skip(i)
            return i
        if 0xA0 <= b <= 0xBF:
            return i + 1 + (b - 0xA0)
        if b in (0xC2, 0xC3):
            return i + 1
        if b == 0xC4:
            return i + 2 + data[i + 1]
        if b == 0xC5:
            return i + 3 + int.from_bytes(data[i + 1:i + 3], "big")
        if b == 0xCC:
            return i + 2
        if b == 0xCD:
            return i + 3
        if b == 0xCE:
            return i + 5
        if b == 0xCF:
            return i + 9
        raise ValueError("unexpected byte 0x{:02x}".format(b))

    while i < len(data):
        j = skip(i)
        out.append(data[i:j])
        i = j
    return out


class Encoding(unittest.TestCase):
    def test_integers_use_the_shortest_form(self):
        self.assertEqual(p26.enc(0), b"\x00")
        self.assertEqual(p26.enc(127), b"\x7f")
        self.assertEqual(p26.enc(128), b"\xcc\x80")
        self.assertEqual(p26.enc(1000), b"\xcd\x03\xe8")
        self.assertEqual(p26.enc(70000), b"\xce\x00\x01\x11\x70")
        self.assertEqual(p26.enc(1 << 40), b"\xcf" + (1 << 40).to_bytes(8, "big"))

    def test_maps_are_sorted_by_key(self):
        self.assertEqual(p26.enc({"snd": 1, "amt": 2}), b"\x82\xa3amt\x02\xa3snd\x01")

    def test_bytes_and_bool(self):
        self.assertEqual(p26.enc(b"ab"), b"\xc4\x02ab")
        self.assertEqual(p26.enc(True), b"\xc3")
        self.assertEqual(p26.enc([1, 2]), b"\x92\x01\x02")

    def test_payment_encoding_matches_the_hand_written_one_in_sig_failure_parity(self):
        # sig_failure_parity.py's payment (amt 1000, fee 1000, fv 1, lv 1000,
        # rcv 2*32, snd 1*32, gh 3*32) was checked against go on the live
        # cluster (issue #1969); the generic encoder must produce the same bytes.
        import sig_failure_parity as sfp  # noqa: PLC0415
        txn = {"amt": 1000, "fee": 1000, "fv": 1, "gh": GH, "lv": 1000, "rcv": bytes([2]) * 32,
               "snd": bytes([1]) * 32, "type": "pay"}
        self.assertEqual(p26.enc(txn), sfp._txn_msgpack())


class Groups(unittest.TestCase):
    def test_txid_is_sha512_256_of_tx_prefix(self):
        txn = p26.payment(5, 10, GH)
        self.assertEqual(p26.txid(txn), hashlib.new("sha512_256", b"TX" + p26.enc(txn)).digest())

    def test_group_id_hashes_the_group_less_txids(self):
        a, b = p26.payment(5, 10, GH), p26.app_call(5, 10, GH)
        want = hashlib.new("sha512_256", b"TG" + p26.enc({"txlist": [p26.txid(a), p26.txid(b)]})).digest()
        self.assertEqual(p26.group_id([a, b]), want)
        grouped = p26.with_group([a, b])
        self.assertTrue(all(t["grp"] == want for t in grouped))
        # with_group is idempotent: the id ignores an existing grp
        self.assertEqual(p26.group_id(grouped), want)

    def test_every_body_is_validly_signed_and_grouped(self):
        for name, case in p26.CASES.items():
            raw = case["build"](5, 10, GH)
            parts = split_msgpack_maps(raw)
            self.assertEqual(len(parts), 2, name)
            gids = set()
            for part in parts:
                # map {"sig": bin64, "txn": map}: re-encode the txn the builder signed
                self.assertTrue(part.startswith(b"\x82\xa3sig\xc4\x40"), name)
                sig = part[7:71]
                self.assertEqual(part[71:75], b"\xa3txn", name)
                txn_bytes = part[75:]
                expected_sig = ed.sign(p26.SENDER_SEED, b"TX" + txn_bytes)
                self.assertEqual(sig, expected_sig, name)
                i = txn_bytes.index(b"\xa3grp\xc4\x20") + 6
                gids.add(txn_bytes[i:i + 32])
            self.assertEqual(len(gids), 1, name)

    def test_grouped_heartbeat_pairs_an_app_call_with_a_heartbeat(self):
        raw = p26.grouped_heartbeat_appl(5, 10, GH)
        self.assertIn(b"\xa4type\xa4appl", raw)
        self.assertIn(b"\xa4type\xa2hb", raw)
        self.assertIn(b"\xa2sd\xc4\x20", raw)

    def test_empty_seed_heartbeat_has_no_seed(self):
        self.assertNotIn(b"\xa2sd", p26.grouped_heartbeat_empty_seed(5, 10, GH))

    def test_duplicate_group_repeats_the_same_signed_txn(self):
        parts = split_msgpack_maps(p26.duplicate_group(5, 10, GH))
        self.assertEqual(parts[0], parts[1])


class Compare(unittest.TestCase):
    def answer(self, status, message):
        return status, json.dumps({"message": message})

    def test_identical_answers_pass(self):
        case = p26.CASES["p26_grouped_heartbeat_appl"]
        a = self.answer(400, p26.BATCH_FAILED)
        self.assertEqual(p26.compare(a, a, case["go_check"], case["go_want"]), [])

    def test_the_round_of_the_pending_block_is_ignored(self):
        self.assertEqual(p26.compare(self.answer(400, "x round 12 y"), self.answer(400, "x round 13 y")), [])

    def test_a_different_status_or_message_is_a_problem(self):
        self.assertEqual(len(p26.compare(self.answer(400, "a"), self.answer(200, "a"))), 1)
        self.assertEqual(len(p26.compare(self.answer(400, "a"), self.answer(400, "b"))), 1)

    def test_go_refusing_the_grouping_means_the_probe_did_not_reach_the_rule(self):
        # On a protocol without AllowGroupedHeartbeats both nodes would answer
        # errHeartbeatInResourceGroup: identical, but not the vFuture rule.
        case = p26.CASES["p26_grouped_heartbeat_appl"]
        a = self.answer(400, p26.HEARTBEAT_IN_RESOURCE_GROUP)
        problems = p26.compare(a, a, case["go_check"], case["go_want"])
        self.assertEqual(len(problems), 1)
        self.assertIn("expected", problems[0])

    def test_go_checks_accept_the_wrapped_go_texts(self):
        seed = p26.CASES["p26_grouped_heartbeat_empty_seed"]["go_check"]
        dup = p26.CASES["p26_duplicate_txn_group"]["go_check"]
        self.assertTrue(seed("transaction ABC: tx.HbSeed is empty"))
        self.assertTrue(dup("transactionGroup: duplicate transaction: [1] repeats [0]"))
        self.assertFalse(dup("transactionGroup: incomplete group: X != Y"))

    def test_message_of_reads_the_json_message_or_the_raw_text(self):
        self.assertEqual(p26.message_of('{"message":"m"}'), "m")
        self.assertEqual(p26.message_of(" plain \n"), "plain")


class ValidHeartbeat(unittest.TestCase):
    """Issue #2698 item 6: [app create, heartbeat from algo-hb-proof]."""

    HB = {"address": "X", "address_b64": base64.b64encode(bytes([1]) * 32).decode(),
          "vote_id_b64": base64.b64encode(bytes([2]) * 32).decode(), "key_dilution": 10,
          "seed_b64": base64.b64encode(bytes([3]) * 32).decode(),
          "proof": {k: base64.b64encode(bytes([4]) * n).decode()
                    for k, n in (("s", 64), ("p", 32), ("p2", 32), ("p1s", 64), ("p2s", 64))},
          "sender_b64": base64.b64encode(bytes([5]) * 32).decode(),
          "lsig_program_b64": base64.b64encode(bytes([0x0B, 0x31, 0x20])).decode()}
    LSIG_HEAD = bytes([0x82, 0xA4]) + b"lsig" + bytes([0x81, 0xA1]) + b"l" + bytes([0xC4, 3, 0x0B, 0x31, 0x20,
                                                                                    0xA3]) + b"txn"

    def test_address_matches_go(self):
        # go basics.Address{}.String()
        self.assertEqual(p26.address(bytes(32)), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ")

    def test_heartbeat_fields_come_from_the_proof_json_and_carry_no_fee(self):
        hb = p26.heartbeat_from_proof(5, 15, GH, self.HB)
        self.assertNotIn("fee", hb)
        self.assertEqual(hb["snd"], bytes([5]) * 32)
        self.assertEqual(hb["hb"]["a"], bytes([1]) * 32)
        self.assertEqual(hb["hb"]["vid"], bytes([2]) * 32)
        self.assertEqual(hb["hb"]["sd"], bytes([3]) * 32)
        self.assertEqual(hb["hb"]["kd"], 10)
        self.assertEqual(sorted(hb["hb"]["prf"]), ["p", "p1s", "p2", "p2s", "s"])

    def test_the_group_is_signed_grouped_and_its_txids_reported(self):
        raw, txids = p26.valid_grouped_heartbeat(5, 15, GH, self.HB, 20000, b"note")
        parts = split_msgpack_maps(raw)
        self.assertEqual(len(parts), 2)
        appl = parts[0]
        self.assertTrue(appl.startswith(bytes([0x82, 0xA3]) + b"sig" + bytes([0xC4, 0x40])))
        txn_bytes = appl[75:]
        self.assertEqual(appl[7:71], ed.sign(p26.HB_APPL_SEED, b"TX" + txn_bytes))
        self.assertIn(bytes([0xA4]) + b"apap" + bytes([0xC4, 3, 0x0A, 0x81, 0x01]), txn_bytes)
        self.assertIn(bytes([0xA4]) + b"note" + bytes([0xC4, 4]) + b"note", txn_bytes)
        # the heartbeat is authorized by the LogicSig, not a signature
        self.assertTrue(parts[1].startswith(self.LSIG_HEAD))
        hb_bytes = parts[1][len(self.LSIG_HEAD):]
        grp = bytes([0xA3]) + b"grp" + bytes([0xC4, 0x20])
        gids = {b[b.index(grp) + 6:][:32] for b in (txn_bytes, hb_bytes)}
        self.assertEqual(len(gids), 1)
        want = [base64.b32encode(hashlib.new("sha512_256", b"TX" + b).digest()).decode().rstrip("=")
                for b in (txn_bytes, hb_bytes)]
        self.assertEqual(txids, want)


class PoolRetry(unittest.TestCase):
    """Issue #2698 item 8: the pool failed-retry undo probe."""

    NS = json.dumps({"message": "TransactionPool.Remember: " + p26.NO_SPACE})
    OK = (200, json.dumps({"txId": "T"}))

    def clean(self):
        attempts = [((400, self.NS), (400, self.NS))] * p26.POOL_RETRY_ATTEMPTS
        admitted = {st: {n: self.OK for n in p26.POOL_RETRY_NODES} for st in ("after", "next_block")}
        fees = {st: {n: 0 for n in p26.POOL_RETRY_NODES} for st in ("after", "next_block")}
        return attempts, admitted, fees

    def test_block_limit_reads_the_protocol(self):
        text = json.dumps({"future": {"MaxTxnBytesPerBlock": 4096}})
        self.assertEqual(p26.block_limit(text, "future"), 4096)
        self.assertIsNone(p26.block_limit(text, "other"))
        self.assertIsNone(p26.block_limit("", "future"))
        self.assertIsNone(p26.block_limit("not json", "future"))

    def test_the_vfuture_override_allows_an_oversized_group(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..",
                            "docker", "config", "vfuture-consensus.json")
        with open(path, encoding="utf-8") as f:
            limit = p26.block_limit(f.read(), "future")
        k = p26.oversized_group_size(limit)
        self.assertEqual(k, 4)
        self.assertGreater(k * p26.MIN_NOTED_PAY_BYTES, limit)

    def test_group_size_bounds(self):
        self.assertIsNone(p26.oversized_group_size(None))
        self.assertIsNone(p26.oversized_group_size(0))
        # go's built-in 5 MB blocks: no 16-member group of noted payments fills one.
        self.assertIsNone(p26.oversized_group_size(5 * 1024 * 1024))
        self.assertEqual(p26.oversized_group_size(500), 2)
        self.assertEqual(p26.oversized_group_size(2200), 3)

    def test_notes_are_distinct_and_within_go_limits(self):
        notes = [p26.oversized_note(i) for i in range(16)]
        self.assertEqual(len(set(notes)), 16)
        self.assertTrue(all(len(n) == p26.OVERSIZED_NOTE_LEN for n in notes))
        self.assertLessEqual(p26.OVERSIZED_NOTE_LEN, 1024)  # MaxTxnNoteBytes

    def test_clean_run_has_no_problem(self):
        self.assertEqual(p26.pool_retry_problems(*self.clean()), [])

    def test_a_leaked_pending_block_count_is_caught(self):
        attempts, admitted, fees = self.clean()
        fees["after"]["rust-node-4"] = 4  # count 3 left behind: 2^(3-1)
        problems = p26.pool_retry_problems(attempts, admitted, fees)
        self.assertTrue(any("after: fee-per-byte on rust-node-4 is 4" in p for p in problems), problems)
        self.assertTrue(any("go=0 rust=4" in p for p in problems), problems)

    def test_a_leak_seen_only_after_the_block_is_caught(self):
        attempts, admitted, fees = self.clean()
        fees["next_block"] = {"go-node-1": 1, "rust-node-4": 1}  # multiplier grew on both
        problems = p26.pool_retry_problems(attempts, admitted, fees)
        self.assertEqual(len(problems), 2, problems)

    def test_an_unreadable_fee_is_a_problem(self):
        attempts, admitted, fees = self.clean()
        fees["after"]["go-node-1"] = None
        self.assertTrue(p26.pool_retry_problems(attempts, admitted, fees))

    def test_a_refused_measuring_payment_is_a_problem(self):
        attempts, admitted, fees = self.clean()
        admitted["after"]["go-node-1"] = (400, json.dumps({"message": "fee too small"}))
        problems = p26.pool_retry_problems(attempts, admitted, fees)
        self.assertEqual(problems, ["after: measuring payment via go-node-1 not admitted: 400 fee too small"])

    def test_answers_must_match_and_be_no_space(self):
        attempts, admitted, fees = self.clean()
        other = json.dumps({"message": "overspend"})
        attempts[1] = ((400, self.NS), (400, other))
        attempts[2] = ((400, other), (400, other))
        problems = p26.pool_retry_problems(attempts, admitted, fees)
        self.assertTrue(problems[0].startswith("attempt 1: message go="), problems)
        self.assertTrue(problems[-1].startswith("attempt 2: go answered 'overspend'"), problems)


if __name__ == "__main__":
    unittest.main()
