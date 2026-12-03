#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Payload-deferral evidence of a mixed-cluster soak (issue #2602).

go-algorand v5.1.1 decodes a proposal payload only once a proposal-value in
its round's proposalStore waits for that payload's encoding digest
(agreement/payloadDeferral.go, player.decodePayloadIfWanted); algod-rust ports
it (payload_deferral.rs, Player::decode_payload_if_wanted). This reads the
logs a consensus-conformance.sh soak captured and checks, with both sides'
own log lines:

  go_assembled_rust_payloads   every Go node logged "block assembled for" with
                               the Rust account as Sender (go decoded Rust
                               payloads, so their encoding digest matched the
                               proposal-vote's), for every Rust-proposed block
                               the soak committed
  rust_assembled_go_payloads   the Rust node logged "block assembled for" for
                               Go-proposed payloads (algod-rust decoded go's)
  rust_no_proposal_decode_drops  no "dropping proposal that failed to decode"
                               (algod-rust demux, WARN) in the Rust log
  rust_no_deferral_failures    no payload the Rust node dropped for a deferral
                               failure: "payload encoding matches no
                               proposal-value waiting for a payload", "payload
                               fields differ from its prefix", "proposal
                               payload carries a malformed transaction" (the
                               ignore lines are DEBUG: needs RUST_LOG with
                               algo_agreement=debug, else info)
  go_no_deferral_failures      the same texts in the Go logs (DEBUG there too:
                               0 is only informative at go's default level)
  next_round_pipelined         a payload pipelined for the NEXT round
                               ("pipelined block for (r+1, p)" logged in round
                               r) on any node, split by which side logged it
                               and whose payload it was
  period_change_assembled      a block assembled at a period > 0 on a Go node
                               or the Rust node (a forced period change)

The duplicates of an honest payload get "no proposal-value ... wants a
payload" on both implementations, so those are counted and reported, not
gated.

Usage:
  payload_deferral.py --rust-account ADDR --rust-log rust-node-4.log \
      --go-log phase6-go-node-1.log [--go-log ...] [--soak soak.jsonl] \
      [--json-out payload_deferral.json]

Exit status 0 when no check failed, 1 otherwise.
"""

import argparse
import collections
import json
import re
import sys

DEFERRAL_FAILURES = (
    "payload encoding matches no proposal-value waiting for a payload",
    "payload fields differ from its prefix",
    "proposal payload carries a malformed transaction",
)
DUPLICATE_TEXT = "wants a payload"
DECODE_DROP = "dropping proposal that failed to decode"
RUST_IGNORE = "ignoring filtered message"

# go: `pipelined block for (R, P): <nil>`; Rust: the same message
PIPELINED_RE = re.compile(r"pipelined block for \((\d+), (\d+)\)")
ASSEMBLED_RE = re.compile(r"block assembled for ([A-Z2-7]+) at \((\d+), (\d+)\)")
KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


def go_records(path):
    """The JSON records of a go-algorand node log (non-JSON lines skipped)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def rust_fields(line):
    """The key=value fields of a tracing-fmt line, quotes stripped."""
    out = {}
    for k, v in KV_RE.findall(line):
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1]
        out[k] = v
    return out


def scan_go(path, rust_account):
    s = {
        "assembled_rust_rounds": set(),
        "assembled_go": 0,
        "assembled_period_gt0": set(),
        "pipelined_next": collections.Counter(),
        "pipelined_total": 0,
        "deferral_failures": collections.Counter(),
        "duplicates": 0,
    }
    for r in go_records(path):
        msg = r.get("msg", "")
        if msg.startswith("block assembled for"):
            if r.get("Sender") == rust_account:
                s["assembled_rust_rounds"].add(r.get("Round"))
            else:
                s["assembled_go"] += 1
            if (r.get("Period") or 0) > 0:
                s["assembled_period_gt0"].add((r.get("Round"), r.get("Period")))
        elif msg.startswith("pipelined block for"):
            s["pipelined_total"] += 1
            if r.get("ObjectRound") == (r.get("Round") or 0) + 1:
                who = "rust" if r.get("Sender") == rust_account else "go"
                s["pipelined_next"][who] += 1
        for text in DEFERRAL_FAILURES:
            if text in msg:
                s["deferral_failures"][text] += msg.count(text)
        if DUPLICATE_TEXT in msg:
            s["duplicates"] += msg.count(DUPLICATE_TEXT)
    return s


def scan_rust(path, rust_account):
    s = {
        "decode_drops": 0,
        "decode_drop_samples": [],
        "ignore_lines": 0,
        "deferral_failures": collections.Counter(),
        "deferral_failure_samples": [],
        "duplicates": 0,
        "assembled_go": 0,
        "assembled_rust": 0,
        "assembled_period_gt0": set(),
        "pipelined_next": collections.Counter(),
        "pipelined_total": 0,
        "non_zero_period": 0,
    }
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if DECODE_DROP in line:
                s["decode_drops"] += 1
                if len(s["decode_drop_samples"]) < 5:
                    s["decode_drop_samples"].append(line.strip()[:400])
            if RUST_IGNORE in line:
                s["ignore_lines"] += 1
                for text in DEFERRAL_FAILURES:
                    if text in line:
                        s["deferral_failures"][text] += 1
                        if len(s["deferral_failure_samples"]) < 5:
                            s["deferral_failure_samples"].append(line.strip()[:400])
                if DUPLICATE_TEXT in line:
                    s["duplicates"] += 1
            if "entering non-zero period" in line:
                s["non_zero_period"] += 1
            m = ASSEMBLED_RE.search(line)
            if m:
                fields = rust_fields(line[m.end():])
                if fields.get("sender") == rust_account:
                    s["assembled_rust"] += 1
                else:
                    s["assembled_go"] += 1
                if int(m.group(3)) > 0:
                    s["assembled_period_gt0"].add((int(m.group(2)), int(m.group(3))))
                continue
            m = PIPELINED_RE.search(line)
            if m:
                s["pipelined_total"] += 1
                fields = rust_fields(line[m.end():])
                try:
                    rnd = int(fields.get("round", ""))
                except ValueError:
                    continue
                if int(m.group(1)) == rnd + 1:
                    who = "rust" if fields.get("sender") == rust_account else "go"
                    s["pipelined_next"][who] += 1
    return s


def rust_proposed_rounds(soak_path, rust_account):
    rounds = set()
    with open(soak_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("kind") == "block" and rec.get("proposer") == rust_account:
                rounds.add(rec.get("round"))
    return rounds


def evaluate(rust_account, go_logs, rust_log, soak=None):
    """go_logs: {name: path}. Returns the summary dict (checks + counts)."""
    go = {name: scan_go(path, rust_account) for name, path in go_logs.items()}
    rust = scan_rust(rust_log, rust_account)
    checks = []

    def check(name, status, detail):
        checks.append({"name": name, "status": status, "detail": detail})

    # go decoded Rust payloads
    want = rust_proposed_rounds(soak, rust_account) if soak else None
    missing = {}
    for name, s in go.items():
        if want is not None:
            gap = sorted(r for r in want if r not in s["assembled_rust_rounds"])
            if gap:
                missing[name] = gap
    counts = {n: len(s["assembled_rust_rounds"]) for n, s in go.items()}
    if not go or any(c == 0 for c in counts.values()):
        check("go_assembled_rust_payloads", "fail",
              "a Go node logged no 'block assembled for' a Rust payload: %s" % counts)
    elif missing:
        check("go_assembled_rust_payloads", "fail",
              "Rust-proposed committed rounds without a Go 'block assembled for': %s"
              % {n: g[:10] for n, g in missing.items()})
    else:
        extra = "" if want is None else ", covering all %d Rust-proposed committed rounds" % len(want)
        check("go_assembled_rust_payloads", "pass",
              "Go nodes assembled Rust payloads in %s rounds%s" % (counts, extra))

    if rust["assembled_go"] > 0:
        check("rust_assembled_go_payloads", "pass",
              "algod-rust assembled %d Go-proposed payloads (%d of its own)"
              % (rust["assembled_go"], rust["assembled_rust"]))
    else:
        check("rust_assembled_go_payloads", "fail",
              "algod-rust logged no 'block assembled for' a Go payload")

    if rust["decode_drops"] == 0:
        check("rust_no_proposal_decode_drops", "pass",
              "no '%s' in the Rust log" % DECODE_DROP)
    else:
        check("rust_no_proposal_decode_drops", "fail",
              "%d '%s' line(s), e.g. %s" % (rust["decode_drops"], DECODE_DROP,
                                            rust["decode_drop_samples"][:1]))

    rust_fail = sum(rust["deferral_failures"].values())
    if rust_fail:
        check("rust_no_deferral_failures", "fail",
              "%d payload(s) dropped for a deferral failure: %s, e.g. %s"
              % (rust_fail, dict(rust["deferral_failures"]),
                 rust["deferral_failure_samples"][:1]))
    elif rust["ignore_lines"] == 0:
        check("rust_no_deferral_failures", "info",
              "no 'ignoring filtered message' lines: run with "
              "RUST_LOG=...,algo_agreement=debug to see payload ignores")
    else:
        check("rust_no_deferral_failures", "pass",
              "0 deferral failures among %d ignored messages (%d honest "
              "duplicates: '%s')" % (rust["ignore_lines"], rust["duplicates"],
                                    DUPLICATE_TEXT))

    go_fail = collections.Counter()
    go_dups = 0
    for s in go.values():
        go_fail.update(s["deferral_failures"])
        go_dups += s["duplicates"]
    if sum(go_fail.values()):
        check("go_no_deferral_failures", "fail",
              "Go nodes dropped payloads for a deferral failure: %s" % dict(go_fail))
    elif go_dups == 0:
        check("go_no_deferral_failures", "info",
              "Go debug 'emit actions' lines absent (default log level): no evidence either way")
    else:
        check("go_no_deferral_failures", "pass",
              "0 deferral failures in the Go logs (%d honest duplicates)" % go_dups)

    go_next = collections.Counter()
    for s in go.values():
        go_next.update(s["pipelined_next"])
    rust_next = rust["pipelined_next"]
    detail = ("next-round pipelined payloads: logged by Go nodes %s, by algod-rust %s "
              "(keys: whose payload)" % (dict(go_next), dict(rust_next)))
    if sum(go_next.values()) + sum(rust_next.values()) > 0:
        check("next_round_pipelined", "pass", detail)
    else:
        check("next_round_pipelined", "fail", detail)

    go_p = set()
    for s in go.values():
        go_p |= s["assembled_period_gt0"]
    if go_p or rust["assembled_period_gt0"]:
        check("period_change_assembled", "pass",
              "blocks assembled at period > 0: Go %s, algod-rust %s; Rust entered a "
              "non-zero period %d time(s)" % (sorted(go_p)[:10],
                                             sorted(rust["assembled_period_gt0"])[:10],
                                             rust["non_zero_period"]))
    else:
        check("period_change_assembled", "fail",
              "no block assembled at a period > 0 on any node")

    def plain(s):
        out = {}
        for k, v in s.items():
            if isinstance(v, set):
                out[k] = sorted(v) if len(v) < 50 else len(v)
            elif isinstance(v, collections.Counter):
                out[k] = dict(v)
            else:
                out[k] = v
        return out

    return {
        "issue": 2602,
        "rust_account": rust_account,
        "rust_proposed_rounds": None if want is None else len(want),
        "go": {n: plain(s) for n, s in go.items()},
        "rust": plain(rust),
        "checks": checks,
        "result": "FAIL" if any(c["status"] == "fail" for c in checks) else "PASS",
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rust-account", required=True)
    ap.add_argument("--rust-log", required=True)
    ap.add_argument("--go-log", action="append", required=True,
                    help="a Go node log; repeat per node (name = file name)")
    ap.add_argument("--soak", help="soak.jsonl, for the Rust-proposed committed rounds")
    ap.add_argument("--json-out")
    a = ap.parse_args(argv)
    go_logs = {}
    for p in a.go_log:
        name = re.sub(r"\.log$", "", p.replace("\\", "/").rsplit("/", 1)[-1])
        go_logs[name] = p
    summary = evaluate(a.rust_account, go_logs, a.rust_log, a.soak)
    for c in summary["checks"]:
        print("    [%s] %s: %s" % (c["status"].upper(), c["name"], c["detail"]))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=1, sort_keys=True)
    return 1 if summary["result"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
