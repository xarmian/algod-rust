#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Verdict of the hostile P2P peer stage, go v5.1.1 vs algod-rust (issue #2698 item 1).

hostile-p2p.sh runs `algo-p2p-hostile` against a go P2P node and an algod-rust
P2P node of the same cluster and saves its reports; this compares them:

  streams   3 gossip streams (`/algorand-ws/2.2.0`, go
            `gossipStreamsInboundPerPeer` = 2) and 33 HTTP streams
            (`/http/1.1`, `httpStreamsInboundPerPeer` = 32) opened at once and
            never used. Each stream is classed by when the node ended it:
            refused (at once), deadline (the 10 s handshake / request read
            timeout), alive (still open at the end) or other. Both nodes must
            give the same classes, refuse at least one stream (the cap) and
            keep none alive (the stalled handshake / request is closed).
  no-stream Both nodes dial two hostile peers that speak no gossip protocol
            (go network/p2p/streams.go, issue #2739):
            low   has a lower peer ID than both nodes, so the node waits for it
                  to open the gossip stream and makes no attempt itself; the
                  connection stays protected and closeWithoutStream closes it
                  after `streamSetupTimeout` (30 s), with its log line. The
                  node dials it again only at a later mesh pass (go
                  `meshThread`: a minute later, or after the 2 s .. 1 min
                  jitter backoff when the pass ended with no outgoing peer),
                  never right after the close (issue #2742).
            high  has a higher peer ID, so the node opens the stream; the
                  attempt fails, `endPeerAttempt` unprotects the peer and the
                  connection is kept (the mesh pass retries the stream).
            The peer-ID order is checked: a run where it does not hold did not
            exercise the case and fails.

Usage: hostile_p2p.py --dir <reports> --out verdict.json
  (<reports>/peers.json names the go, rust, low and high peer IDs)
"""

import argparse
import json
import os
import sys

REFUSED_MS = 2_000
DEADLINE_MS = (7_000, 16_000)
SETUP_TIMEOUT_MS = 30_000
# go's mesh pass runs at most a minute apart, with jitter; the second pass that
# sees the connection without a stream closes it
CLOSE_BY_MS = 160_000
# go dials a closed phonebook peer again only at a later mesh pass: not sooner
# than the backoff's 2 s minimum, not later than a minute (plus slack)
REDIAL_GAP_MS = (2_000, 70_000)
NODES = ("go", "rust")
ROLES = ("low", "high")
STREAM_CASES = (("gossip", 3), ("http", 33))


def stream_class(s):
    if not s.get("opened"):
        return "refused"
    end = s.get("ended_ms")
    if end is None:
        return "alive"
    life = end - (s.get("opened_ms") or 0)
    if life < REFUSED_MS:
        return "refused"
    if DEADLINE_MS[0] <= life <= DEADLINE_MS[1]:
        return "deadline"
    return "other"


def stream_summary(report):
    out = {"refused": 0, "deadline": 0, "alive": 0, "other": 0}
    for s in report.get("streams", []):
        out[stream_class(s)] += 1
    return out


def connection_lives(report, peer):
    """[(open_ms, close_ms or None)] of the connections `peer` dialed to us."""
    opened = {}
    lives = []
    for e in report.get("events", []):
        if e.get("peer") != peer:
            continue
        if e.get("event") == "open" and not e.get("we_dialed"):
            opened[e.get("connection")] = e.get("t_ms")
        elif e.get("event") == "close" and e.get("connection") in opened:
            lives.append((opened.pop(e.get("connection")), e.get("t_ms")))
    lives.extend((t, None) for t in opened.values())
    return sorted(lives, key=lambda x: x[0])


def peer_order_problems(peers):
    """Same-length base58 peer IDs order like their bytes (go compares
    `peer.ID` byte strings, `streamManager.Connected`)."""
    problems = []
    for node in NODES:
        if not peers.get("low", "") < peers.get(node, ""):
            problems.append("not exercised: low peer {} is not below {} {}".format(
                peers.get("low"), node, peers.get(node)))
        if not peers.get("high", "") > peers.get(node, ""):
            problems.append("not exercised: high peer {} is not above {} {}".format(
                peers.get("high"), node, peers.get(node)))
    return problems


def verdict(obs):
    """Problems of one run. obs:
      streams: {"gossip": {"go": summary, "rust": summary}, "http": {...}}
      no_stream: {"low": {"go": [(open, close)], "rust": [...]}, "high": {...}}
      close_logged: {"low": {"go": bool, "rust": bool}, "high": {...}}
      window_ms: how long the low hostile peer listened
      order: peer_order_problems(...)
    """
    problems = []
    for proto, count in STREAM_CASES:
        per = obs.get("streams", {}).get(proto, {})
        for node in NODES:
            s = per.get(node)
            if s is None:
                problems.append("{} {}: no report".format(proto, node))
                continue
            if sum(s.values()) != count:
                problems.append("{} {}: {} streams in the report, {} opened".format(
                    proto, node, sum(s.values()), count))
            if s["refused"] < 1:
                problems.append("{} {}: no stream refused over the per-peer cap ({})".format(proto, node, s))
            if s["alive"]:
                problems.append("{} {}: {} stalled stream(s) never closed ({})".format(proto, node, s["alive"], s))
            if s["deadline"] < 1:
                problems.append("{} {}: no stream closed at the 10 s deadline ({})".format(proto, node, s))
        if per.get("go") is not None and per.get("rust") is not None and per["go"] != per["rust"]:
            problems.append("{}: go {} != rust {}".format(proto, per["go"], per["rust"]))
    problems.extend(obs.get("order", []))
    for node in NODES:
        # low: the node waits for the stream, closeWithoutStream closes
        lives = obs.get("no_stream", {}).get("low", {}).get(node) or []
        if not lives:
            problems.append("no-stream low {}: never dialed the hostile peer".format(node))
        else:
            first_open, first_close = lives[0]
            if first_close is None:
                problems.append("no-stream low {}: kept the connection without a gossip stream".format(node))
            else:
                life = first_close - first_open
                if life < SETUP_TIMEOUT_MS:
                    problems.append("no-stream low {}: closed after {} ms, before the 30 s setup timeout".format(
                        node, life))
                elif life > CLOSE_BY_MS:
                    problems.append("no-stream low {}: closed only after {} ms".format(node, life))
                # the next mesh pass dials it again (issue #2742)
                if first_close is not None and first_close + REDIAL_GAP_MS[1] <= obs.get("window_ms", 0):
                    if len(lives) < 2:
                        problems.append("no-stream low {}: not dialed again within {} ms of the close".format(
                            node, REDIAL_GAP_MS[1]))
                    else:
                        gap = lives[1][0] - first_close
                        if gap < REDIAL_GAP_MS[0]:
                            problems.append("no-stream low {}: dialed again {} ms after the close, not at a "
                                            "later mesh pass".format(node, gap))
                        elif gap > REDIAL_GAP_MS[1]:
                            problems.append("no-stream low {}: dialed again only {} ms after the close".format(
                                node, gap))
            if not obs.get("close_logged", {}).get("low", {}).get(node):
                problems.append("no-stream low {}: no 'no gossip stream ... closing the connection' log line".format(
                    node))
        # high: the node's own attempt failed, so the peer is unprotected and kept
        lives = obs.get("no_stream", {}).get("high", {}).get(node) or []
        if not lives:
            problems.append("no-stream high {}: never dialed the hostile peer".format(node))
        elif lives[0][1] is not None:
            problems.append("no-stream high {}: closed the connection after {} ms; its own stream attempt "
                            "failed, so go keeps it".format(node, lives[0][1] - lives[0][0]))
        if obs.get("close_logged", {}).get("high", {}).get(node):
            problems.append("no-stream high {}: logged closing the connection for a failed attempt".format(node))
    return problems


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def logged_close(log_path, peer):
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if "no gossip stream" in line and "closing the connection" in line and peer in line:
                    return True
    except OSError:
        pass
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", required=True, help="the reports hostile-p2p.sh wrote")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    obs = {"issue": 2698, "item": 1, "streams": {}, "no_stream": {}, "close_logged": {}}
    peers = load(os.path.join(a.dir, "peers.json"))
    obs["peers"] = peers
    obs["order"] = peer_order_problems(peers)
    for proto, _ in STREAM_CASES:
        obs["streams"][proto] = {}
        for node in NODES:
            path = os.path.join(a.dir, "streams-{}-{}.json".format(proto, node))
            if os.path.exists(path):
                obs["streams"][proto][node] = stream_summary(load(path))
    for role in ROLES:
        ns_path = os.path.join(a.dir, "no-stream-{}.json".format(role))
        ns = load(ns_path) if os.path.exists(ns_path) else {}
        if role == "low":
            # how long the hostile peer listened: a redial is due only if the
            # window outlasts a close by a mesh pass
            obs["window_ms"] = int(ns.get("secs") or 0) * 1000
        obs["no_stream"][role] = {}
        obs["close_logged"][role] = {}
        for node in NODES:
            obs["no_stream"][role][node] = connection_lives(ns, peers[node])
            # the node names the hostile peer in its log line
            obs["close_logged"][role][node] = logged_close(
                os.path.join(a.dir, "{}.log".format(node)), peers[role])
    obs["problems"] = verdict(obs)
    obs["result"] = "FAIL" if obs["problems"] else "PASS"
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(obs, f, indent=2)
    print(json.dumps({"result": obs["result"], "streams": obs["streams"],
                      "no_stream": obs["no_stream"], "problems": obs["problems"]}), flush=True)
    return 1 if obs["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
