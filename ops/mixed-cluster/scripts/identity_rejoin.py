#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""netidentity exchange on, peers dropping and redialing (issue #2698 item 3, #2704).

With `PHASE6_PUBLIC_ADDRESS=1` (start.sh) every Go relay and the algod-rust
node have a PublicAddress, so go's netidentity exchange runs (go
`wsNetwork.setup`, `network/netidentity.go`): the dialer attaches a
challenge naming the address it dialed, the dialed node answers when that
is its PublicAddress, and each side keeps one live peer per verified
identity, refusing a second one ("peer identity already in use" /
"peer deduplicated before adding because the identity is already known" in
go, "duplicate identity detected on ..." in algod-rust). go v5.1.1 releases
a peer's identity on every way it leaves (#2554 / PR #2617).

This stage, on the running cluster:

  0. the algod-rust node logged that the exchange is on, and completed it
     with the Go relays it dials;
  1. go-node-1 is restarted: algod-rust must redial it and complete the
     exchange again (its claim on go-node-1's old identity was released);
  2. algod-rust is restarted: it must redial and complete the exchange
     with the relays, which released its old identity;
  3. no node, go or algod-rust, logged a duplicate-identity refusal, and
     the four nodes are in lockstep after each step.

Usage (cluster running with PHASE6_PUBLIC_ADDRESS=1): identity_rejoin.py --out identity.json
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

GO = ("phase6-go-node-1", "phase6-go-node-2", "phase6-go-node-3")
RUST = "phase6-rust-node-4"
ENABLED = "netidentity exchange enabled"
SUCCEEDED = "identity challenge exchange succeeded"
DUPLICATES = ("peer identity already in use", "peer deduplicated before adding because the identity is already known",
              "duplicate identity detected on")


# -- pure helpers --------------------------------------------------------------

def exchanges_with(log_text, relay):
    """algod-rust's completed exchanges with `relay` (go-node-N) in a log."""
    return sum(1 for line in log_text.splitlines() if SUCCEEDED in line and relay in line)


GO_RELAY_REMOTE = re.compile(r'"remote":"go-node-[0-9]:4161"')


def duplicate_lines(log_text):
    """Duplicate-identity refusals, except go relays deduplicating each other:
    two relays that list each other both dial, and go keeps one of the two
    connections ("peer deduplicated before adding ...", remote a go relay) -
    that is the dedup working between go nodes, not a stale identity."""
    return [line.strip()[:300] for line in log_text.splitlines()
            if any(d in line for d in DUPLICATES) and not GO_RELAY_REMOTE.search(line)]


def lockstep(rounds, tolerance=5):
    vals = list(rounds.values())
    return all(isinstance(r, int) for r in vals) and max(vals) - min(vals) <= tolerance


def verdict(obs):
    out = []
    if not obs.get("enabled"):
        out.append("algod-rust did not log '{}' (PublicAddress not picked up)".format(ENABLED))
    if not obs.get("go_public_address"):
        out.append("go-node-1 has no PublicAddress: the exchange is off on the go side")
    if not any(obs.get("initial", {}).values()):
        out.append("0: algod-rust completed no identity exchange with any Go relay")
    if not obs.get("after_go_restart", {}).get("go-node-1"):
        out.append("1: no identity exchange with go-node-1 after its restart")
    if not any(obs.get("after_rust_restart", {}).values()):
        out.append("2: no identity exchange after the algod-rust restart")
    for name, lines in sorted(obs.get("duplicates", {}).items()):
        for line in lines[:3]:
            out.append("3: {} refused a duplicate identity: {}".format(name, line))
    for step in ("initial", "after_go_restart", "after_rust_restart"):
        if not obs.get("lockstep", {}).get(step):
            out.append("{}: the four nodes are not in lockstep: {}".format(step, obs.get("rounds", {}).get(step)))
    return out


# -- cluster I/O ---------------------------------------------------------------

def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def logs(container, since):
    p = subprocess.run(["docker", "logs", "--since", since, container], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, check=False)
    return p.stdout.decode("utf-8", "replace")


def rounds():
    import workload as wl  # noqa: PLC0415
    env = wl.Env()
    out = {}
    for node in ("go-node-1", "go-node-2", "go-node-3", "rust-node-4"):
        try:
            out[node] = int(env.rest_json("/v2/status", node=node)["last-round"])
        except Exception:  # noqa: BLE001 - a node restarting cannot answer
            out[node] = None
    return out


def wait_rejoin(since, relays, timeout_s):
    """Until algod-rust completed an exchange with each of `relays` after
    `since` and the nodes are in lockstep; the counts and rounds."""
    deadline = time.time() + timeout_s
    while True:
        text = logs(RUST, since)
        counts = {r: exchanges_with(text, r) for r in relays}
        rs = rounds()
        if (all(counts.values()) and lockstep(rs)) or time.time() > deadline:
            return counts, rs
        time.sleep(5)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout-s", type=int, default=300)
    a = ap.parse_args(argv)

    t0 = "1970-01-01T00:00:00Z"
    obs = {"issue": 2698, "item": 3, "rounds": {}, "lockstep": {}}
    obs["enabled"] = ENABLED in logs(RUST, t0)
    p = subprocess.run(["docker", "exec", GO[0], "cat", "/algod/data/config.json"], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, check=False)
    try:
        obs["go_public_address"] = json.loads(p.stdout.decode()).get("PublicAddress", "")
    except ValueError:
        obs["go_public_address"] = ""
    relays = ("go-node-1", "go-node-2", "go-node-3")
    counts, rs = wait_rejoin(t0, relays, a.timeout_s)
    obs["initial"], obs["rounds"]["initial"], obs["lockstep"]["initial"] = counts, rs, lockstep(rs)

    t1 = now()
    subprocess.run(["docker", "restart", GO[0]], check=False, stdout=subprocess.DEVNULL)
    counts, rs = wait_rejoin(t1, ("go-node-1",), a.timeout_s)
    obs["after_go_restart"], obs["rounds"]["after_go_restart"] = counts, rs
    obs["lockstep"]["after_go_restart"] = lockstep(rs)

    t2 = now()
    subprocess.run(["docker", "restart", RUST], check=False, stdout=subprocess.DEVNULL)
    counts, rs = wait_rejoin(t2, relays, a.timeout_s)
    obs["after_rust_restart"], obs["rounds"]["after_rust_restart"] = counts, rs
    obs["lockstep"]["after_rust_restart"] = lockstep(rs)

    obs["duplicates"] = {c: duplicate_lines(logs(c, t0)) for c in GO + (RUST,)}
    obs["problems"] = verdict(obs)
    obs["result"] = "FAIL" if obs["problems"] else "PASS"
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(obs, f, indent=2)
    print(json.dumps({"result": obs["result"], "problems": obs["problems"][:6]}), flush=True)
    return 1 if obs["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
