#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Hand-built transaction groups for the phase-26 live checks (issue #2694).

go-algorand v5.1.1 changed how a submitted group is screened before its
signatures are checked (`transactions.CheckTxnGroup`, data/transactions/
checks.go):

  * a heartbeat may share a group with an application call once
    `AllowGroupedHeartbeats` is on (vFuture), otherwise the group is refused
    with `heartbeat transaction may not be grouped with an application call
    or asset creation`;
  * a group that carries the same transaction twice is refused with
    `transactionGroup: duplicate transaction: [i] repeats [j]`.

`goal` cannot build a heartbeat or a duplicate group, so the groups are
encoded here (canonical msgpack, standard library only) and signed with
`ed25519_py`. workload.py posts each body to a Go node and to the Rust node
of the `future` cluster and requires the same status and message from both
(`compare`), plus a go-side check that the probe exercised the rule it is
named after (`CASES[name]["go_check"]`). Pure functions: no cluster needed,
see phase26_probes_test.py.
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519_py as ed  # noqa: E402

# go's crypto.ErrBatchHasFailedSigs, answered when a group passed
# CheckTxnGroup and wellFormed and one signature (here the heartbeat proof)
# fails the batch verifier.
BATCH_FAILED = "At least one signature didn't pass verification"
# go's errHeartbeatInResourceGroup: what a protocol without
# AllowGroupedHeartbeats answers for the grouped-heartbeat body.
HEARTBEAT_IN_RESOURCE_GROUP = "heartbeat transaction may not be grouped with an application call or asset creation"
SENDER_SEED = bytes([0x26]) * 32


# -- canonical msgpack (the subset these bodies need) ---------------------

def enc(v):
    """Canonical msgpack: maps with sorted keys, shortest integer form."""
    if isinstance(v, bool):
        return b"\xc3" if v else b"\xc2"
    if isinstance(v, int):
        if v < 0:
            raise ValueError("negative integers are not used")
        if v < 0x80:
            return bytes([v])
        if v <= 0xFF:
            return b"\xcc" + bytes([v])
        if v <= 0xFFFF:
            return b"\xcd" + v.to_bytes(2, "big")
        if v <= 0xFFFFFFFF:
            return b"\xce" + v.to_bytes(4, "big")
        return b"\xcf" + v.to_bytes(8, "big")
    if isinstance(v, str):
        b = v.encode()
        if len(b) < 32:
            return bytes([0xA0 + len(b)]) + b
        if len(b) <= 0xFF:
            return b"\xd9" + bytes([len(b)]) + b
        raise ValueError("string too long")
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
        if len(b) <= 0xFF:
            return b"\xc4" + bytes([len(b)]) + b
        if len(b) <= 0xFFFF:
            return b"\xc5" + len(b).to_bytes(2, "big") + b
        raise ValueError("bytes too long")
    if isinstance(v, list):
        if len(v) >= 16:
            raise ValueError("array too long")
        return bytes([0x90 + len(v)]) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        if len(v) >= 16:
            raise ValueError("map too long")
        return bytes([0x80 + len(v)]) + b"".join(enc(k) + enc(v[k]) for k in sorted(v))
    raise TypeError("cannot encode {!r}".format(type(v)))


def sha512_256(b):
    return hashlib.new("sha512_256", b).digest()


def txid(txn):
    """go Transaction.ID(): sha512/256 of "TX" + the canonical encoding."""
    return sha512_256(b"TX" + enc(txn))


def group_id(txns):
    """go crypto.HashObj(TxGroup{TxGroupHashes: ids of the group-less txns})."""
    ids = [txid({k: v for k, v in t.items() if k != "grp"}) for t in txns]
    return sha512_256(b"TG" + enc({"txlist": ids}))


def with_group(txns):
    gid = group_id(txns)
    return [dict(t, grp=gid) for t in txns]


def sign(txn, seed=SENDER_SEED):
    return {"sig": ed.sign(seed, b"TX" + enc(txn)), "txn": txn}


def body(txns, seed=SENDER_SEED):
    """POST /v2/transactions body: the signed transactions back to back."""
    return b"".join(enc(sign(t, seed)) for t in txns)


# -- the transactions -----------------------------------------------------

def header(kind, first, last, genesis_hash, seed=SENDER_SEED, fee=1000):
    return {"fee": fee, "fv": first, "gh": genesis_hash, "lv": last, "snd": ed.public_key(seed), "type": kind}


def app_call(first, last, genesis_hash, app_id=1):
    return dict(header("appl", first, last, genesis_hash), apid=app_id)


def payment(first, last, genesis_hash, amount=1000):
    return dict(header("pay", first, last, genesis_hash), amt=amount, rcv=bytes([2]) * 32)


def heartbeat(first, last, genesis_hash, seed_value=bytes([9]) * 32):
    """A heartbeat whose proof is well-formed in shape but not a real
    one-time signature, so it fails only the batch verifier."""
    proof = {"p": bytes([4]) * 32, "p1s": bytes([5]) * 64, "p2": bytes([6]) * 32, "p2s": bytes([7]) * 64,
             "s": bytes([8]) * 64}
    hb = {"a": ed.public_key(SENDER_SEED), "kd": 10000, "prf": proof, "vid": bytes([10]) * 32}
    if seed_value:
        hb["sd"] = seed_value
    return dict(header("hb", first, last, genesis_hash), hb=hb)


def grouped_heartbeat_appl(first, last, genesis_hash):
    """[appl, hb]: refused by CheckTxnGroup without AllowGroupedHeartbeats,
    else it reaches the batch verifier, where the fake proof fails."""
    return body(with_group([app_call(first, last, genesis_hash), heartbeat(first, last, genesis_hash)]))


def grouped_heartbeat_empty_seed(first, last, genesis_hash):
    """[appl, hb without HbSeed]: past CheckTxnGroup, refused by the
    heartbeat's wellFormed (`tx.HbSeed is empty`)."""
    return body(with_group([app_call(first, last, genesis_hash), heartbeat(first, last, genesis_hash, None)]))


def duplicate_group(first, last, genesis_hash):
    """The same payment twice in one group (the group id commits to both)."""
    pay = payment(first, last, genesis_hash)
    return body(with_group([pay, pay]))


CASES = {
    "p26_grouped_heartbeat_appl": {
        "build": grouped_heartbeat_appl,
        # AllowGroupedHeartbeats (vFuture): CheckTxnGroup lets it through.
        "go_check": lambda m: m == BATCH_FAILED,
        "go_want": BATCH_FAILED,
    },
    "p26_grouped_heartbeat_empty_seed": {
        "build": grouped_heartbeat_empty_seed,
        "go_check": lambda m: "tx.HbSeed is empty" in m,
        "go_want": "... tx.HbSeed is empty ...",
    },
    "p26_duplicate_txn_group": {
        "build": duplicate_group,
        "go_check": lambda m: "duplicate transaction: [1] repeats [0]" in m,
        "go_want": "... duplicate transaction: [1] repeats [0] ...",
    },
}


# -- comparing the two answers -------------------------------------------

def message_of(text):
    try:
        return json.loads(text)["message"]
    except (ValueError, KeyError, TypeError):
        return (text or "").strip()


def normalise(message):
    """Drop what legitimately differs between two nodes answering the same
    body: the round of each node's pending block."""
    return re.sub(r"\bround \d+", "round N", message)


def compare(go, rust, go_check=None, go_want=""):
    """Problems (a list of strings) between go's and the Rust node's
    (status, body) answers to one body. `go_check(message)` must hold for
    go's message: it proves the probe reached the rule it is named after."""
    problems = []
    if go[0] != rust[0]:
        problems.append("status go={} rust={}".format(go[0], rust[0]))
    g, r = normalise(message_of(go[1])), normalise(message_of(rust[1]))
    if g != r:
        problems.append("message go={!r} rust={!r}".format(g[:300], r[:300]))
    if go_check is not None and not go_check(message_of(go[1])):
        problems.append("go answered {!r}, expected {}".format(message_of(go[1])[:300], go_want))
    return problems
