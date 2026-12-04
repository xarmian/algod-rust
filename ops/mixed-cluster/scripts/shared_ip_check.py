#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Proposal-queue source of two peers behind one IP (issue #2698 item 2, #2705).

In the `shared-ip` topology go-node-2 and go-node-3 share one network
namespace (one IP) and both relay proposal payloads to the algod-rust node,
which dials them as go-node-2:4161 and go-node-2:4162. go v5.1.1 keys its
proposal queue by the connection IP (`agreement/gossip/network.go`
`proposalSource` = `wsPeer.RoutingAddr()`), so the two are ONE source; go-node-1
(go's own receiver of the same two relays) does the same by construction.
algod-rust logs every queued payload ("proposal payload queued source=<hex>
sender=<addr>", algo_network debug). Pass when payloads from all three
senders were queued, both go-node-2:* senders have the same single source
and it is go-node-2's IP, and go-node-1's source is go-node-1's IP.

Usage: shared_ip_check.py <rust log> --go1-ip A.B.C.D --go2-ip A.B.C.D [--out f.json]
"""

import argparse
import json
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
QUEUED = re.compile(r"proposal payload queued.*?\bsource=([0-9a-f]*)\s+sender=(\S+)")
SENDERS = ("go-node-1:4161", "go-node-2:4161", "go-node-2:4162")


def ip_hex(ip):
    return "".join("{:02x}".format(int(x)) for x in ip.split("."))


def sources_by_sender(log_text):
    out = {}
    for line in log_text.splitlines():
        m = QUEUED.search(ANSI.sub("", line))
        if m:
            out.setdefault(m.group(2), {}).setdefault(m.group(1), 0)
            out[m.group(2)][m.group(1)] += 1
    return out


def verdict(by_sender, go1_ip, go2_ip):
    problems = []
    for s in SENDERS:
        if not by_sender.get(s):
            problems.append("no proposal payload queued from {}".format(s))
    want = {"go-node-1:4161": ip_hex(go1_ip), "go-node-2:4161": ip_hex(go2_ip), "go-node-2:4162": ip_hex(go2_ip)}
    for s, src in want.items():
        got = sorted(by_sender.get(s, {}))
        if got and got != [src]:
            problems.append("{} queued under source(s) {}, want {} (its connection IP)".format(s, got, src))
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("log")
    ap.add_argument("--go1-ip", required=True)
    ap.add_argument("--go2-ip", required=True)
    ap.add_argument("--out", default="")
    a = ap.parse_args(argv)
    with open(a.log, encoding="utf-8", errors="replace") as f:
        by_sender = sources_by_sender(f.read())
    problems = verdict(by_sender, a.go1_ip, a.go2_ip)
    res = {"issue": 2698, "item": 2, "by_sender": by_sender, "go1_ip": a.go1_ip, "go2_ip": a.go2_ip,
           "problems": problems, "result": "FAIL" if problems else "PASS"}
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
    print(json.dumps({"result": res["result"], "by_sender": {s: sorted(v) for s, v in by_sender.items()},
                      "problems": problems}))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
