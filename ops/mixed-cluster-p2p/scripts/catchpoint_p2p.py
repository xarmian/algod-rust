#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""P2P catchpoint catchup from a relay without gossip, go v5.1.1 vs algod-rust
(issue #2698 item 4, issue #2707's live item).

catchpoint-p2p.sh starts a go and an algod-rust catchpoint relay (P2P,
EnableGossipService false) and, once both have a catchpoint, four fresh nodes
that each bootstrap from one relay and catch up from its catchpoint. This
script has three steps:

  label    wait until both relays report a catchpoint (`last-catchpoint`) for
           the same round; the two labels must be equal.
  catchup  POST /v2/catchup/<label> to each client (the label of its relay)
           and follow its /v2/status until the catchpoint catchup is done (the
           status showed the catchpoint, then cleared it with `last-round` at
           or past the catchpoint round; the verdict also reads the client's
           log, `log_done`) and it is synced to the tip.
  verdict  compare. Every client must complete its catchpoint catchup (so
           algod-rust fetched a catchpoint and blocks over /http/1.1 from the
           go relay, and served them to the go client). Each relay has a lower
           peer ID than its clients and never opens a gossip stream on an
           inbound connection, so every client waits for a stream and
           closeWithoutStream closes its bootstrap connection after the 30 s
           setup timeout (go network/p2p/streams.go): every client must log
           that close for its relay. The go and algod-rust clients of one
           relay must agree on whether they synced to the tip. Whether a close
           fell inside a client's catchup (`straddled`) is reported, not
           judged: it depends on how long the catchup takes.

Usage:
  catchpoint_p2p.py label --relay go=URL --relay rust=URL --token T --secs S --out labels.json
  catchpoint_p2p.py catchup --client NAME=URL=RELAY ... --labels labels.json --tip URL
                            --token T --secs S --out catchup.json
  catchpoint_p2p.py verdict --dir OUT --out verdict.json
"""

import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RELAYS = ("go", "rust")
CLIENTS = ("go-from-go", "rust-from-go", "go-from-rust", "rust-from-rust")
# the tip is followed this closely once synced
SYNC_SLACK = 3
POST_AFTER_UP_SECS = 10
# closeWithoutStream fires in go's mesh pass (every meshThreadInterval, 60 s)
# once a connection has waited STREAM_SETUP_TIMEOUT (30 s) for its stream, so
# a client logs its first close within about 90 s of coming up. A client that
# syncs sooner is still watched until then (issue #2750: once algod-rust
# clients followed the tip, the step ended before any close was logged).
CLOSE_WAIT_SECS = 120
ANSI = re.compile(r"\x1b\[[0-9;]*m")
GO_TIME = re.compile(r'"time":"([^"]+)"')


# -- helpers -------------------------------------------------------------------

def http_json(url, token, method="GET", timeout=5):
    req = urllib.request.Request(url, method=method, headers={"X-Algo-API-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        return None, str(e)


def status(url, token):
    code, body = http_json(url + "/v2/status", token)
    if code != 200:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def label_round(label):
    """`<round>#<hash>` -> round, or None."""
    try:
        return int(str(label).split("#", 1)[0])
    except ValueError:
        return None


def parse_ts(text):
    """An RFC 3339 UTC time (go's up to nanoseconds, tracing's micro) -> epoch s."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$", text.strip())
    if not m:
        return None
    frac = (m.group(2) or ".0")[:7]
    tz = m.group(3) or "Z"
    tz = "+00:00" if tz == "Z" else tz
    try:
        return datetime.datetime.fromisoformat(m.group(1) + frac + tz).timestamp()
    except ValueError:
        return None


def line_time(line):
    """The time of a go (JSON, "time") or algod-rust (tracing, leading) log line."""
    line = ANSI.sub("", line)
    m = GO_TIME.search(line)
    if m:
        return parse_ts(m.group(1))
    first = line.split(" ", 1)[0] if line else ""
    return parse_ts(first)


def close_times(log_lines, relay_peer):
    """Times of the closeWithoutStream log lines naming `relay_peer`
    (go: `<self>: no gossip stream with <peer> after 30s, closing the
    connection`; algod-rust: `P2P: no gossip stream after 30s, closing the
    connection peer_id=<peer>`)."""
    out = []
    for line in log_lines:
        clean = ANSI.sub("", line)
        if "no gossip stream" in clean and "closing the connection" in clean and relay_peer in clean:
            out.append(line_time(clean))
    return out


# A block request the relay's stream lost: go's client sees `unexpected EOF` /
# `stream reset`, algod-rust's `... over P2P stream` (issue #2762). go-from-go
# loses none.
LOST_REQUEST_MARKERS = ("stream reset", "unexpected EOF", "over P2P stream")


def lost_requests(log_lines):
    """Lines of a client log where an HTTP block / catchpoint request to its
    relay was lost on the stream (issue #2762)."""
    out = []
    for line in log_lines:
        clean = ANSI.sub("", line)
        if any(m in clean for m in LOST_REQUEST_MARKERS) and (
                "block" in clean or "catchpoint" in clean):
            out.append(clean.strip())
    return out


def invariant_warnings(log_lines):
    """algod-rust's post-sync `invariant check: warning` lines (issue #2759)."""
    return [ANSI.sub("", line).strip() for line in log_lines if "invariant check: warning" in ANSI.sub("", line)]


def log_done(log_lines, kind, label):
    """When the client's log shows its catchpoint catchup completed, or None.
    The status poll can miss a catchup this short (a few accounts, under a
    second), so the logs decide too. go logs nothing on success
    (`catchpointService.processStageSwitch`), but its catchup service then
    restarts from the catchpoint round: `Catchup Service: finished catching
    up, now at round N (previously <round>)`. algod-rust logs `live
    catchpoint catchup completed catchpoint=<label>`."""
    rnd = label_round(label)
    started = kind == "rust"
    for line in log_lines:
        clean = ANSI.sub("", line)
        if kind == "go":
            if "starting catching up toward catchpoint " + label in clean:
                started = True
            elif started and "Catchup Service: finished catching up" in clean                     and "(previously {})".format(rnd) in clean:
                return line_time(clean)
        elif "live catchpoint catchup completed" in clean and label in clean:
            return line_time(clean)
    return None


def common_label_round(history):
    """history: {relay: {round: label}} -> the highest round both relays have."""
    rounds = None
    for relay in RELAYS:
        r = set(history.get(relay, {}))
        rounds = r if rounds is None else rounds & r
    return max(rounds) if rounds else None


# -- label ---------------------------------------------------------------------

def cmd_label(a):
    relays = dict(r.split("=", 1) for r in a.relay)
    history = {r: {} for r in RELAYS}
    deadline = time.time() + a.secs
    result = {"history": history}
    while time.time() < deadline:
        for relay, url in relays.items():
            st = status(url, a.token) or {}
            label = st.get("last-catchpoint") or ""
            rnd = label_round(label) if label else None
            if rnd:
                history[relay][rnd] = label
        rnd = common_label_round(history)
        if rnd is not None:
            result.update({"round": rnd, "go": history["go"][rnd], "rust": history["rust"][rnd]})
            break
        time.sleep(5)
    # json keys must be strings
    result["history"] = {r: {str(k): v for k, v in h.items()} for r, h in history.items()}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != "history"}), flush=True)
    return 0 if "round" in result else 1


# -- catchup -------------------------------------------------------------------

def follow(state, st, now, tip_round):
    """Advance one client's state with a status sample."""
    if st is None:
        return
    cp = st.get("catchpoint") or ""
    last = st.get("last-round") or 0
    state["last_round"] = last
    if cp:
        state["catchpoint_seen"] = True
        state["max_acquired_blocks"] = max(state.get("max_acquired_blocks", 0),
                                           st.get("catchpoint-acquired-blocks") or 0)
    elif state.get("catchpoint_seen") and state.get("t_done") is None and last >= state["round"]:
        state["t_done"] = now
    # follow runs only after the POST; a catchup this short can end between
    # two polls, so syncing to the tip does not wait for t_done
    if state.get("t_synced") is None and tip_round and last >= state["round"] \
            and last >= tip_round - SYNC_SLACK:
        state["t_synced"] = now


def watch_done(states, now):
    """Every client synced to the tip and up long enough to have logged its
    closeWithoutStream (CLOSE_WAIT_SECS)."""
    return all(s.get("t_synced") is not None and s.get("t_up") is not None
               and now - s["t_up"] >= CLOSE_WAIT_SECS for s in states.values())


def cmd_catchup(a):
    with open(a.labels, encoding="utf-8") as f:
        labels = json.load(f)
    states = {}
    for spec in a.client:
        name, rest = spec.split("=", 1)
        url, relay = rest.rsplit("=", 1)
        states[name] = {"url": url, "relay": relay, "label": labels[relay],
                        "round": label_round(labels[relay]), "posts": []}
    deadline = time.time() + a.secs
    while time.time() < deadline:
        tip = status(a.tip, a.token) or {}
        tip_round = tip.get("last-round") or 0
        now = time.time()
        for name, s in states.items():
            if s.get("t_up") is None:
                if status(s["url"], a.token) is not None:
                    s["t_up"] = now
                continue
            if s.get("t_post") is None:
                # give the node time to connect to its relay first
                if now - s["t_up"] < POST_AFTER_UP_SECS:
                    continue
                path = "/v2/catchup/" + urllib.parse.quote(s["label"], safe="")
                code, body = http_json(s["url"] + path, a.token, method="POST")
                s["posts"] = s["posts"][-19:] + [{"t": now, "code": code, "body": body[:300]}]
                if code in (200, 201):
                    s["t_post"] = now
                continue
            follow(s, status(s["url"], a.token), now, tip_round)
        if watch_done(states, now):
            break
        time.sleep(2)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump({"clients": states}, f, indent=2)
    print(json.dumps({n: {k: s.get(k) for k in ("t_post", "t_done", "t_synced", "last_round")}
                      for n, s in states.items()}), flush=True)
    return 0 if all(s.get("t_done") is not None for s in states.values()) else 1


# -- verdict -------------------------------------------------------------------

def peer_order_problems(peers):
    """Every relay must sort below its clients (go compares `peer.ID` byte
    strings, `streamManager.Connected`; same-length base58 orders the same)."""
    problems = []
    for client in CLIENTS:
        relay = "relay-" + client.split("-from-")[1]
        if not peers.get(relay, "") < peers.get(client, ""):
            problems.append("not exercised: {} {} is not below {} {}".format(
                relay, peers.get(relay), client, peers.get(client)))
    return problems


def verdict(obs):
    """Problems of one run. obs:
      labels: label step output; clients: {name: catchup state + "closes": [t]}
      order: peer_order_problems(...)
    """
    problems = list(obs.get("order", []))
    labels = obs.get("labels", {})
    if "round" not in labels:
        problems.append("no catchpoint on both relays for one round: {}".format(labels.get("history")))
    elif labels.get("go") != labels.get("rust"):
        problems.append("round {}: go relay label {} != algod-rust relay label {}".format(
            labels["round"], labels.get("go"), labels.get("rust")))
    clients = obs.get("clients", {})
    for name in CLIENTS:
        c = clients.get(name)
        if c is None:
            problems.append("{}: no catchup record".format(name))
            continue
        if c.get("t_post") is None:
            problems.append("{}: POST /v2/catchup never accepted ({})".format(
                name, (c.get("posts") or [{}])[-1]))
            continue
        if c.get("t_done") is None:
            problems.append("{}: catchpoint catchup did not complete (last round {})".format(
                name, c.get("last_round")))
        if c.get("lost_requests"):
            problems.append("{}: {} request(s) to its relay lost on the stream (go-from-go loses none): {}".format(
                name, len(c["lost_requests"]), c["lost_requests"][0][:300]))
        if c.get("invariant_warnings"):
            problems.append("{}: {}".format(name, c["invariant_warnings"][0][:300]))
        if not c.get("closes"):
            problems.append("{}: no closeWithoutStream log line for its relay: it never waited out a "
                            "gossip stream the relay could not open".format(name))
    for relay in RELAYS:
        g, r = clients.get("go-from-" + relay, {}), clients.get("rust-from-" + relay, {})
        if (g.get("t_synced") is None) != (r.get("t_synced") is None):
            problems.append("relay-{}: go client synced to the tip: {}, algod-rust client: {}".format(
                relay, g.get("t_synced") is not None, r.get("t_synced") is not None))
    return problems


def straddled(c):
    """A close between the POST and the end of the catchpoint catchup."""
    start, end = c.get("t_post"), c.get("t_done")
    if start is None:
        return False
    end = end if end is not None else float("inf")
    return any(t is not None and start <= t <= end for t in c.get("closes", []))


def cmd_verdict(a):
    def load(name, default):
        path = os.path.join(a.dir, name)
        if not os.path.exists(path):
            return default
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    peers = load("peers.json", {})
    obs = {"issue": 2698, "item": 4, "peers": peers, "order": peer_order_problems(peers),
           "labels": load("labels.json", {}), "clients": load("catchup.json", {}).get("clients", {})}
    for name in CLIENTS:
        c = obs["clients"].get(name)
        if c is None:
            continue
        relay_peer = peers.get("relay-" + name.split("-from-")[1], "")
        try:
            with open(os.path.join(a.dir, name + ".log"), encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            lines = []
        c["closes"] = close_times(lines, relay_peer) if relay_peer else []
        c["lost_requests"] = lost_requests(lines)
        c["invariant_warnings"] = invariant_warnings(lines)
        if c.get("t_done") is None and c.get("label"):
            c["t_done"] = log_done(lines, name.split("-from-")[0], c["label"])
        c["straddled"] = straddled(c)
        if c.get("t_post") is not None and c.get("t_done") is not None:
            c["catchup_secs"] = round(c["t_done"] - c["t_post"], 1)
    obs["problems"] = verdict(obs)
    obs["result"] = "FAIL" if obs["problems"] else "PASS"
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(obs, f, indent=2)
    summary = {n: {k: c.get(k) for k in ("catchup_secs", "straddled", "last_round")} |
               {"closes": len(c.get("closes", [])), "lost_requests": len(c.get("lost_requests", [])),
                "invariant_warnings": len(c.get("invariant_warnings", []))}
               for n, c in obs["clients"].items()}
    print(json.dumps({"result": obs["result"], "label": obs["labels"].get("go"), "clients": summary,
                      "problems": obs["problems"]}), flush=True)
    return 1 if obs["problems"] else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("label")
    p.add_argument("--relay", action="append", required=True, help="go=URL / rust=URL")
    p.add_argument("--token", required=True)
    p.add_argument("--secs", type=int, default=2700)
    p.add_argument("--out", required=True)
    p = sub.add_parser("catchup")
    p.add_argument("--client", action="append", required=True, help="NAME=URL=RELAY")
    p.add_argument("--labels", required=True)
    p.add_argument("--tip", required=True)
    p.add_argument("--token", required=True)
    p.add_argument("--secs", type=int, default=900)
    p.add_argument("--out", required=True)
    p = sub.add_parser("verdict")
    p.add_argument("--dir", required=True)
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    return {"label": cmd_label, "catchup": cmd_catchup, "verdict": cmd_verdict}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
