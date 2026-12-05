#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Participation key registered on the running algod-rust node (issue #2698 item 7).

go-algorand v5.1.1's pool skips `generate_block` unless the node holds a
valid participation key for the round (#2551 / PR #2623), and the agreement
service picks keys up from the registry per round. The stock cluster only
shows keys present at boot. This stage registers a NEW key on the running
algod-rust node and follows it past the balance lookback:

  1. a new account is created in go-node-1's kmd and funded with --percent
     of the supply;
  2. `algokey part generate` makes a participation key for it, which is
     installed on the algod-rust node only (POST /v2/participation); no go
     node holds it (go-node-1's GET /v2/participation must not list it);
  3. a keyreg built from `algokey part info` (`goal account
     changeonlinestatus` would look the key up in go-node-1's own registry),
     fee 2000000, signed by go-node-1's wallet, takes the account online and
     IncentiveEligible (go's Payouts.GoOnlineFee), so
     go's absenteeism and expiry rules watch it (LastHeartbeat = keyreg round
     + lookback);
  4. once the chain is --margin rounds past the activation round (keyreg +
     2 * SeedRefreshInterval * SeedLookback, 320), every block from the keyreg
     round on is read from go-node-1.

Pass when: blocks proposed by the new account (header `prp`) were committed
after activation (go validated proposals made with the new key, which only
algod-rust holds); no header lists the new account or the node's boot
account as absent (`partupdabs`) or expired (`partupdrmv`); go-node-1 and the
algod-rust node report the same account state (online, IncentiveEligible,
LastProposed, LastHeartbeat, voting key) at the same round; and both nodes
have the same block hash at the final round. The algod-rust key record
(GET /v2/participation/<id>) is recorded, not judged: no go node holds the
key to compare it with.

Usage (cluster running): midrun_partkey.py --out midrun_partkey.json
    [--rust-account ADDR] [--percent 10] [--margin 150]
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import late_join as lj  # noqa: E402
import phase26_probes as p26  # noqa: E402

GO_ONLINE_FEE = 2_000_000  # go config Payouts.GoOnlineFee (IncentiveEligible)
GO_NODE = "go-node-1"
RUST_NODE = "rust-node-4"
# Account fields both nodes must agree on (v2 Account JSON).
ACCOUNT_FIELDS = ("status", "incentive-eligible", "last-proposed", "last-heartbeat")
PART_FIELDS = ("vote-participation-key", "selection-participation-key", "vote-first-valid",
               "vote-last-valid", "vote-key-dilution")


# -- pure helpers (unit-tested in midrun_partkey_test.py) -------------------

def parse_part_info(text):
    """`algokey part info` output -> the keyreg fields, or None."""
    want = {"VRF public key": "selkey", "Voting public key": "votekey", "State proof key": "sprfkey",
            "First round": "votefst", "Last round": "votelst", "Key dilution": "votekd"}
    out = {}
    for line in text.splitlines():
        name, _, val = line.partition(":")
        key = want.get(name.strip())
        if key:
            val = val.strip()
            out[key] = int(val) if key in ("votefst", "votelst", "votekd") else val
    need = ("selkey", "votekey", "votefst", "votelst", "votekd")
    return out if all(k in out for k in need) else None


def address_bytes(addr):
    """The 32 public-key bytes of an Algorand address."""
    raw = base64.b32decode(addr + "=" * (-len(addr) % 8))
    if len(raw) != 36:
        raise ValueError("not an address: " + addr)
    return raw[:32]


def keyreg_txn(info, sender, first, last, genesis_hash, fee):
    """An online keyreg for the keys in `info` (parse_part_info)."""
    txn = {"fee": fee, "fv": first, "gh": genesis_hash, "lv": last, "snd": sender, "type": "keyreg",
           "selkey": base64.b64decode(info["selkey"]), "votekey": base64.b64decode(info["votekey"]),
           "votefst": info["votefst"], "votelst": info["votelst"], "votekd": info["votekd"]}
    if info.get("sprfkey"):
        txn["sprfkey"] = base64.b64decode(info["sprfkey"])
    return txn


def scan_headers(headers, watched):
    """headers: [(round, block header dict from /v2/blocks/<r>)].
    Rounds proposed by each watched account, and every absent / expired
    entry naming one of them."""
    proposed = {a: [] for a in watched}
    absent, expired = [], []
    for rnd, h in headers:
        prp = h.get("prp")
        if prp in proposed:
            proposed[prp].append(rnd)
        for a in h.get("partupdabs") or []:
            if a in proposed:
                absent.append([rnd, a])
        for a in h.get("partupdrmv") or []:
            if a in proposed:
                expired.append([rnd, a])
    return {"proposed": proposed, "absent": absent, "expired": expired}


def account_view(info):
    """The compared slice of a v2 Account response."""
    view = {k: info.get(k) for k in ACCOUNT_FIELDS}
    part = info.get("participation") or {}
    view.update({k: part.get(k) for k in PART_FIELDS})
    return view


def problems_of(s):
    """Verdict over the summary main() writes."""
    out = []
    act = s["activation_round"]
    after = [r for r in s["scan"]["proposed"].get(s["account"], []) if r >= act]
    if not after:
        out.append("no committed block proposed by {} at or after activation round {}".format(s["account"], act))
    for rnd, a in s["scan"]["absent"]:
        out.append("round {}: {} marked absent".format(rnd, a))
    for rnd, a in s["scan"]["expired"]:
        out.append("round {}: {} marked expired".format(rnd, a))
    if s.get("go_holds_key"):
        out.append("go-node-1 lists a participation key for {}: the proposals would not prove algod-rust's".format(
            s["account"]))
    views = s.get("views") or {}
    go, rust = views.get(GO_NODE), views.get(RUST_NODE)
    if not go or not rust or views.get("round") is None:
        out.append("no account view of both nodes at one round: {}".format(views))
    else:
        for k in sorted(set(go) | set(rust)):
            if go.get(k) != rust.get(k):
                out.append("account {}: go={!r} rust={!r} at round {}".format(k, go.get(k), rust.get(k),
                                                                             views["round"]))
        if go.get("status") != "Online":
            out.append("account status {!r}, want Online".format(go.get("status")))
        if go.get("incentive-eligible") is not True:
            out.append("account not IncentiveEligible: the keyreg did not pay GoOnlineFee")
        if (go.get("last-proposed") or 0) < act:
            out.append("last-proposed {} < activation {}".format(go.get("last-proposed"), act))
    hashes = s.get("final_hashes") or {}
    if not hashes.get(GO_NODE) or hashes.get(GO_NODE) != hashes.get(RUST_NODE):
        out.append("block hash at round {}: {}".format(s.get("final_round"), hashes))
    return out


# -- cluster I/O ------------------------------------------------------------

def confirmed_round(env, goal_output, polls=30):
    """goal gave up waiting ("still pending as of round N" / "timeout waiting
    for round") although it submitted: the round the transaction it printed
    was committed in, polled on go-node-1, else None."""
    import workload as wl  # noqa: PLC0415
    ids = wl.TXID_RE.findall(goal_output or "")
    if not ids or not wl.WAIT_TIMEOUT_RE.search(goal_output):
        return None
    for _ in range(polls):
        try:
            info = env.rest_json("/v2/transactions/pending/{}".format(ids[-1]))
            if int(info.get("confirmed-round") or 0) > 0:
                return int(info["confirmed-round"])
        except Exception:  # noqa: BLE001 - keep polling
            pass
        time.sleep(2)
    return None


def http(node, path, data=None, ports=None, token=None):
    """(status, body text) of one REST call; status 0 on a connect error."""
    import workload as wl  # noqa: PLC0415 - sibling; keeps the pure helpers importable alone
    url = "http://127.0.0.1:{}{}".format((ports or wl.NODE_PORTS)[node], path)
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"X-Algo-API-Token": token or wl.TOKEN,
                                          "Content-Type": "application/x-binary"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        return 0, "connect error: {}".format(e)


def get_json(node, path):
    status, body = http(node, path)
    if status != 200:
        raise RuntimeError("GET {} on {}: {} {}".format(path, node, status, body[:300]))
    return json.loads(body)


def same_round_views(account, tries=20):
    """Both nodes' account view at the same round (retried; blocks land
    every few seconds)."""
    last = {}
    for _ in range(tries):
        go = get_json(GO_NODE, "/v2/accounts/{}?exclude=all".format(account))
        rust = get_json(RUST_NODE, "/v2/accounts/{}?exclude=all".format(account))
        last = {"round": None, GO_NODE: account_view(go), RUST_NODE: account_view(rust),
                "rounds": [go.get("round"), rust.get("round")]}
        if go.get("round") == rust.get("round"):
            last["round"] = go.get("round")
            return last
        time.sleep(0.5)
    return last


def main(argv=None):
    import workload as wl  # noqa: PLC0415

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--rust-account", default="", help="the algod-rust node's boot participation account")
    ap.add_argument("--percent", type=int, default=10, help="slice of the supply the new account holds")
    ap.add_argument("--margin", type=int, default=150, help="rounds to follow after activation")
    ap.add_argument("--stall-s", type=int, default=300, help="fail when the chain does not advance this long")
    ap.add_argument("--netroot", default=os.path.join(os.path.dirname(HERE), "netroot"))
    a = ap.parse_args(argv)

    env = wl.Env()
    summary = {"issue": 2698, "item": 7}

    def finish(problems):
        summary["problems"] = problems
        summary["result"] = "FAIL" if problems else "PASS"
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        print(json.dumps({"result": summary["result"], "problems": problems[:5]}), flush=True)
        return 1 if problems else 0

    rc, out = env.sh("chmod 700 {}/kmd-v0.5; mkdir -p {}".format(wl.DATA_DIR, wl.WORK_DIR))
    wl.clear_stale_kmd_pid(env)  # issue #2737
    for _ in range(30):  # a cold kmd can refuse the first calls
        env.goal("kmd start -t 0")
        if env.goal("wallet list")[0] == 0:
            break
        time.sleep(2)
    # Wallet1, the genesis funder: after a rich workload go-node-1's wallet
    # also lists drained actor accounts, and `account list` order is not fixed
    funder = wl.genesis_funder(os.path.join(a.netroot, "genesis.json"))
    if not funder:
        m = wl.ADDR_RE.search(env.goal("account list")[1])
        if not m:
            return finish(["cannot discover the funder in go-node-1's wallet"])
        funder = m.group(0)
    rc, out = env.goal("account new")
    mm = wl.NEW_ACCOUNT_RE.search(out)
    if rc != 0 or not mm:
        return finish(["goal account new failed: " + out[-300:]])
    account = mm.group(1)
    summary.update({"account": account, "funder": funder, "rust_boot_account": a.rust_account or None})
    supply = env.rest_json("/v2/ledger/supply")
    amount = lj.stake_amount(supply["total-money"], a.percent)
    rc, out = env.goal("clerk send -f {} -t {} -a {}".format(funder, account, amount))
    summary["fund_round"] = lj.committed_round(out) or confirmed_round(env, out)
    if summary["fund_round"] is None:
        return finish(["funding the new account failed: " + out[-300:]])

    # 2. the key, installed on the algod-rust node only
    first = env.current_round()
    keyfile = "{}/midrun.partkey".format(wl.WORK_DIR)
    rc, out = env.sh("rm -f {k} && algokey part generate --first {f} --last {l} --parent {p} --keyfile {k} 2>&1".format(
        k=keyfile, f=first, l=first + 100000, p=account), timeout=600)
    if rc != 0:
        return finish(["algokey part generate failed: " + out[-300:]])
    with tempfile.TemporaryDirectory() as tmp:
        local = os.path.join(tmp, "midrun.partkey")
        subprocess.run(["docker", "cp", "{}:{}".format(env.container, keyfile), local], check=True)
        with open(local, "rb") as f:
            key_bytes = f.read()
    status, body = http(RUST_NODE, "/v2/participation", data=key_bytes)
    summary["install"] = {"status": status, "body": body[:300], "round": env.current_round()}
    if status != 200:
        return finish(["POST /v2/participation on the algod-rust node: {} {}".format(status, body[:300])])
    part_id = json.loads(body)["partId"]
    summary["part_id"] = part_id
    go_keys = get_json(GO_NODE, "/v2/participation") or []
    summary["go_holds_key"] = any(k.get("address") == account for k in go_keys)

    # 3. online + IncentiveEligible, with the key file's keys. `goal account
    # changeonlinestatus` looks the key up in go-node-1's own registry, which
    # must not hold it, so the keyreg is built from `algokey part info` and
    # signed by go-node-1's wallet (the account's spending key).
    rc, info_text = env.sh("algokey part info --keyfile {} 2>&1".format(keyfile))
    info = parse_part_info(info_text) if rc == 0 else None
    if info is None:
        return finish(["algokey part info failed: " + info_text[-300:]])
    summary["key"] = info
    params = env.rest_json("/v2/transactions/params")
    cur = int(params["last-round"])
    txn = keyreg_txn(info, address_bytes(account), cur, cur + 500, base64.b64decode(params["genesis-hash"]),
                     GO_ONLINE_FEE)
    unsigned = "{}/midrun-keyreg.txn".format(wl.WORK_DIR)
    # goal reads a file of SignedTxn records: the unsigned one is {"txn": ...}
    b64 = base64.b64encode(p26.enc({"txn": txn})).decode()
    rc, out = env.sh("echo {} | base64 -d > {u} && goal clerk sign -i {u} -o {u}.s -d {dd} && "
                     "goal clerk rawsend -f {u}.s -d {dd} 2>&1".format(b64, u=unsigned, dd=wl.DATA_DIR))
    keyreg_round = lj.committed_round(out) or confirmed_round(env, out)
    if keyreg_round is None:
        return finish(["going online failed: " + out[-300:]])
    lookback = lj.balance_lookback(lj.consensus_params(a.netroot))
    activation = lj.activation_round(keyreg_round, lookback)
    summary.update({"keyreg_round": keyreg_round, "lookback": lookback, "activation_round": activation})
    print("{} online at round {} with a key only algod-rust holds; it may propose from round {}".format(
        account, keyreg_round, activation), flush=True)

    # 4. follow past activation
    target = activation + a.margin
    last, last_t = None, time.time()
    while True:
        cur = env.current_round()
        if cur is not None and cur >= target:
            break
        if cur != last:
            last, last_t = cur, time.time()
        elif time.time() - last_t > a.stall_s:
            summary["stalled_at"] = cur
            return finish(["chain stalled at round {} for {} s before round {}".format(cur, a.stall_s, target)])
        time.sleep(10)

    final = env.current_round()
    headers = [(r, get_json(GO_NODE, "/v2/blocks/{}".format(r))["block"]) for r in range(keyreg_round, final + 1)]
    watched = [account] + ([a.rust_account] if a.rust_account else [])
    summary["final_round"] = final
    summary["scan"] = scan_headers(headers, watched)
    summary["views"] = same_round_views(account)
    summary["rust_key"] = get_json(RUST_NODE, "/v2/participation/{}".format(part_id))
    summary["final_hashes"] = {n: get_json(n, "/v2/blocks/{}/hash".format(final)).get("blockHash")
                               for n in (GO_NODE, RUST_NODE)}
    summary["proposals_after_activation"] = len([r for r in summary["scan"]["proposed"][account] if r >= activation])
    return finish(problems_of(summary))


if __name__ == "__main__":
    sys.exit(main())
