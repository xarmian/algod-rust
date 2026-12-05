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
  no-stream Both nodes dial the hostile peer, which never takes a gossip
            stream. Each must close that connection after go's
            `streamSetupTimeout` (30 s) and log why.

Usage: hostile_p2p.py --dir <reports> --go-peer <id> --rust-peer <id> --out verdict.json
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
NODES = ("go", "rust")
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


def verdict(obs):
    """Problems of one run. obs:
      streams: {"gossip": {"go": summary, "rust": summary}, "http": {...}}
      no_stream: {"go": [(open, close)], "rust": [...]}
      close_logged: {"go": bool, "rust": bool}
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
        if per.get("go") is not None and per.get("rust") is not None and per["go"] != per["rust"]:
            problems.append("{}: go {} != rust {}".format(proto, per["go"], per["rust"]))
    for node in NODES:
        lives = obs.get("no_stream", {}).get(node) or []
        if not lives:
            problems.append("no-stream {}: never dialed the hostile peer".format(node))
            continue
        first_open, first_close = lives[0]
        if first_close is None:
            problems.append("no-stream {}: kept the connection without a gossip stream".format(node))
            continue
        life = first_close - first_open
        if life < SETUP_TIMEOUT_MS:
            problems.append("no-stream {}: closed after {} ms, before the 30 s setup timeout".format(node, life))
        elif life > CLOSE_BY_MS:
            problems.append("no-stream {}: closed only after {} ms".format(node, life))
        if not obs.get("close_logged", {}).get(node):
            problems.append("no-stream {}: no 'no gossip stream ... closing the connection' log line".format(node))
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
    ap.add_argument("--hostile-peer", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    obs = {"issue": 2698, "item": 1, "streams": {}, "no_stream": {}, "close_logged": {}}
    for proto, _ in STREAM_CASES:
        obs["streams"][proto] = {}
        for node in NODES:
            path = os.path.join(a.dir, "streams-{}-{}.json".format(proto, node))
            if os.path.exists(path):
                obs["streams"][proto][node] = stream_summary(load(path))
    ns_path = os.path.join(a.dir, "no-stream.json")
    ns = load(ns_path) if os.path.exists(ns_path) else {}
    peers = load(os.path.join(a.dir, "peers.json"))
    for node in NODES:
        obs["no_stream"][node] = connection_lives(ns, peers[node])
        # the node names the hostile peer in its log line
        obs["close_logged"][node] = logged_close(os.path.join(a.dir, "{}.log".format(node)), a.hostile_peer)
    obs["problems"] = verdict(obs)
    obs["result"] = "FAIL" if obs["problems"] else "PASS"
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(obs, f, indent=2)
    print(json.dumps({"result": obs["result"], "streams": obs["streams"],
                      "no_stream": obs["no_stream"], "problems": obs["problems"]}), flush=True)
    return 1 if obs["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
