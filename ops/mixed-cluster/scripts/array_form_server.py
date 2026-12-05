#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Server-side array-form injection, go v5.1.1 vs algod-rust (issue #2698 item 5).

#2694 showed both node types refusing the array form of a struct on the
gossip entry points. The response side needs a server: this stage puts
`array_form_proxy.py` (a container on the cluster network, relaying to
go-node-1) in front of two FRESH client nodes, a go v5.1.1 one and an
algod-rust one, whose only peer is the proxy:

  A. blocks: array. Every catchup block (`{"block","cert"}`) arrives as the
     array of its values. Both clients must stay at round 0 although each
     fetched such a block (proxy log).
  B. blocks: pass, txsync: array. Both clients must catch up to go-node-1
     (the control: the same proxy serves usable blocks); then each one's
     tx-sync request is answered with a one-element txSyncResponse whose
     transaction is in array form (a valid payment signed for that client
     only, never submitted elsewhere). It must not reach the client's pool.
  C. txsync: map. Another valid payment per client, in map form: it must
     reach that client's pool (the control for B).

Verdict: the same outcome for both clients in every phase (pure function
`verdict`, unit-tested in array_form_server_test.py).

Usage (cluster running from start.sh): array_form_server.py --out afp-server.json
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

TOKEN = "a" * 64
PROXY = "phase6-afp-proxy"
GO_NODE = "phase6-go-node-1"
CLIENTS = {"go": "phase6-afp-go", "rust": "phase6-afp-rust"}
GO_IMAGE = "algorand/algod:5.1.1-stable"
RUST_IMAGE = "algod-rust-phase6:local"
PROXY_IMAGE = "python:3.12-alpine"
TXSYNC_INTERVAL_S = 5


# -- pure verdict --------------------------------------------------------------

def requests_by(log, client_ip, action):
    return sum(1 for r in log if r.get("client") == client_ip and r.get("action") == action)


def verdict(obs):
    """Problems of one run. obs:
      phase_a: {client: {"round": int, "array_blocks": n}}
      phase_b: {client: {"caught_up": bool, "txsync_array": n, "in_pool": bool}}
      phase_c: {client: {"txsync_map": n, "in_pool": bool}}
    """
    out = []
    for c in CLIENTS:
        a = obs.get("phase_a", {}).get(c, {})
        if not a.get("array_blocks"):
            out.append("A: {} fetched no array-form block (the check did not run)".format(c))
        if a.get("round") != 0:
            out.append("A: {} reached round {} from array-form blocks".format(c, a.get("round")))
        b = obs.get("phase_b", {}).get(c, {})
        if not b.get("caught_up"):
            out.append("B: {} did not catch up through the proxy in pass mode".format(c))
        if not b.get("txsync_array"):
            out.append("B: {} made no tx-sync request answered in array form".format(c))
        if b.get("in_pool") is not False:
            out.append("B: {} took the array-form tx-sync transaction ({})".format(c, b.get("in_pool")))
        cc = obs.get("phase_c", {}).get(c, {})
        if not cc.get("txsync_map"):
            out.append("C: {} made no tx-sync request answered in map form".format(c))
        if cc.get("in_pool") is not True:
            out.append("C: {} did not take the map-form tx-sync transaction ({})".format(c, cc.get("in_pool")))
    # issue #2737: the payments are built with goal inside go-node-1
    g = obs.get("go_node_1")
    if g is not None:
        if g.get("up_before_payments") is False:
            out.append("go-node-1 did not answer `goal node status` before the payments were built")
        if g.get("before") != g.get("after"):
            out.append("go-node-1's container restarted during the step ({} -> {})".format(g.get("before"),
                                                                                         g.get("after")))
    return out


# -- cluster I/O ---------------------------------------------------------------

def sh(cmd, check=False, timeout=300):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    out = p.stdout.decode("utf-8", "replace")
    if check and p.returncode != 0:
        raise RuntimeError("{} -> {}: {}".format(" ".join(cmd), p.returncode, out[-400:]))
    return p.returncode, out


def curl_json(container, path):
    rc, out = sh(["docker", "exec", container, "curl", "-s", "-m", "5", "-H", "X-Algo-API-Token: " + TOKEN,
                  "http://localhost:8080" + path])
    if rc != 0:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def last_round(container):
    j = curl_json(container, "/v2/status")
    return int(j["last-round"]) if j and "last-round" in j else None


def in_pool(container, txid):
    """True when the node knows the txid (pending or committed), False when it
    answers 404, None when it cannot answer."""
    rc, out = sh(["docker", "exec", container, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5",
                  "-H", "X-Algo-API-Token: " + TOKEN, "http://localhost:8080/v2/transactions/pending/" + txid])
    code = out.strip()[-3:]
    if code == "200":
        return True
    if code == "404":
        return False
    return None


def container_state(container):
    """`StartedAt RestartCount` of a container: changes when it restarts."""
    rc, out = sh(["docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", container])
    return out.strip() if rc == 0 else None


def go_node_up():
    """go-node-1 answers goal (its algod.net is there and algod serves)."""
    rc, _ = sh(["docker", "exec", GO_NODE, "goal", "node", "status", "-d", "/algod/data"], timeout=30)
    return rc == 0


class GoNodeDown(Exception):
    pass


def ip_of(container):
    rc, out = sh(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container])
    return out.strip()


def network_of(container):
    rc, out = sh(["docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}",
                  container], check=True)
    return out.strip()


def read_log(directory):
    try:
        with open(os.path.join(directory, "requests.jsonl"), encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]
    except OSError:
        return []


def set_mode(directory, **mode):
    with open(os.path.join(directory, "mode.json"), "w", encoding="utf-8") as f:
        json.dump(mode, f)


def make_payments(n, tag):
    """n valid signed payments from go-node-1's wallet, never submitted:
    [(txid, signed bytes)]."""
    import workload as wl  # noqa: PLC0415
    env = wl.Env()
    env.sh("chmod 700 {}/kmd-v0.5; mkdir -p {}".format(wl.DATA_DIR, wl.WORK_DIR))
    wl.clear_stale_kmd_pid(env)  # issue #2737
    for _ in range(30):
        env.goal("kmd start -t 0")
        if env.goal("wallet list")[0] == 0:
            break
        time.sleep(2)
    # Wallet1, the genesis funder (see midrun_partkey.py), else the first listed
    funder = (wl.genesis_funder(os.path.join(ROOT, "netroot", "genesis.json"))
              or wl.ADDR_RE.search(env.goal("account list")[1]).group(0))
    out = []
    for i in range(n):
        f = "{}/afp-{}-{}.stxn".format(wl.WORK_DIR, tag, i)
        rc, text = env.goal("clerk send -f {a} -t {a} -a {amt} --note afp-{t}-{i} --validrounds 900 -s -o {f}".format(
            a=funder, amt=1000 + i, t=tag, i=i, f=f))
        if rc != 0:
            raise RuntimeError("goal clerk send failed: " + text[-300:])
        rc, b64 = env.fetch_file_b64(f)
        import base64  # noqa: PLC0415
        import phase26_probes as p26  # noqa: PLC0415
        raw = base64.b64decode(b64)
        txn_raw = dict(_map_items(raw))[b"\xa3txn"]
        out.append((_b32(p26.sha512_256(b"TX" + txn_raw)), raw))
    return out


def _map_items(raw):
    import array_form_proxy as afp  # noqa: PLC0415
    return afp.map_entries(raw)


def _b32(digest):
    import base64  # noqa: PLC0415
    return base64.b32encode(digest).decode().rstrip("=")


def wait(pred, timeout_s, every=3):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(every)
    return pred()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--phase-a-s", type=int, default=90)
    ap.add_argument("--catchup-s", type=int, default=600)
    ap.add_argument("--txsync-s", type=int, default=90)
    ap.add_argument("--keep", action="store_true", help="leave the three containers running")
    a = ap.parse_args(argv)

    netroot = os.path.join(ROOT, "netroot")
    work = os.path.join(netroot, "afp")
    obs = {"issue": 2698, "item": 5, "go_node_1": {"before": container_state(GO_NODE)}}
    net = network_of("phase6-go-node-1")
    genesis_id = open(os.path.join(netroot, ".phase6-genesis-id"), encoding="utf-8").read().strip()
    params = curl_json("phase6-go-node-1", "/v2/transactions/params")
    # algod-rust's --genesis-hash is hex; REST gives base64
    genesis_hash = base64.b64decode(params["genesis-hash"]).hex()
    for c in [PROXY] + list(CLIENTS.values()):
        sh(["docker", "rm", "-f", c])
    shutil.rmtree(work, ignore_errors=True)
    for d in (work, os.path.join(work, "go"), os.path.join(work, "rust")):
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o777)
    for name in ("genesis.json", "consensus.json", "config.json"):
        src = os.path.join(netroot, "Node5Go", name)
        if os.path.exists(src):
            shutil.copy(src, os.path.join(work, "go", name))
    with open(os.path.join(work, "go", "config.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.update({"TxSyncIntervalSeconds": TXSYNC_INTERVAL_S, "DNSBootstrapID": "", "NetAddress": ""})
    with open(os.path.join(work, "go", "config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    with open(os.path.join(work, "rust", "config.json"), "w", encoding="utf-8") as f:
        json.dump({"TxSyncIntervalSeconds": TXSYNC_INTERVAL_S}, f)
    # algod-rust reads its REST tokens from --data-dir (start.sh does the same
    # for rust-node-4); without them it makes random ones
    for name in ("algod.token", "algod.admin.token"):
        with open(os.path.join(work, "rust", name), "w", encoding="utf-8") as f:
            f.write(TOKEN)
    if os.path.exists(os.path.join(netroot, "Node5Go", "consensus.json")):
        shutil.copy(os.path.join(netroot, "Node5Go", "consensus.json"), os.path.join(work, "rust", "consensus.json"))
    set_mode(work, blocks="array", txsync="pass")

    def host(p):
        return os.path.abspath(p).replace("\\", "/")

    try:
        sh(["docker", "run", "-d", "--name", PROXY, "--network", net, "-v", host(HERE) + ":/s:ro",
            "-v", host(work) + ":/afp", PROXY_IMAGE, "python3", "/s/array_form_proxy.py", "--listen",
            "0.0.0.0:4161", "--upstream", "go-node-1:4161", "--dir", "/afp"], check=True)
        sh(["docker", "run", "-d", "--name", CLIENTS["go"], "--network", net, "-e", "ALGORAND_DATA=/algod/data",
            "-e", "ALGOD_PORT=8080", "-e", "TOKEN=" + TOKEN, "-e", "ADMIN_TOKEN=" + TOKEN,
            "-e", "PEER_ADDRESS={}:4161".format(PROXY), "-v", host(os.path.join(work, "go")) + ":/algod/data",
            GO_IMAGE], check=True)
        sh(["docker", "run", "-d", "--name", CLIENTS["rust"], "--network", net, "-e", "RUST_LOG=info,algo_network=debug",
            "-v", host(netroot) + ":/netroot:ro", "-v", host(os.path.join(work, "rust")) + ":/data",
            "--entrypoint", "algod-rust", RUST_IMAGE, "participate", "--ledger-path=/data/ledger",
            "--partkey-path=/data/partkeys.sqlite", "--genesis-json=/netroot/genesis.json",
            "--genesis-path=/netroot/genesis.json", "--genesis-id=" + genesis_id, "--genesis-hash=" + genesis_hash,
            "--network=phase6net", "--peers={}:4161".format(PROXY), "--rest-listen=0.0.0.0:8080",
            "--data-dir=/data"], check=True)
        ips = {c: ip_of(name) for c, name in CLIENTS.items()}
        obs["client_ips"] = ips

        # A. array-form blocks
        time.sleep(a.phase_a_s)
        log = read_log(work)
        obs["phase_a"] = {c: {"round": last_round(CLIENTS[c]),
                              "array_blocks": requests_by(log, ips[c], "block-array")
                              + requests_by(log, ips[c], "ws-block-array"),
                              "http_array_blocks": requests_by(log, ips[c], "block-array"),
                              "ws_array_blocks": requests_by(log, ips[c], "ws-block-array")}
                          for c in CLIENTS}
        print("A:", json.dumps(obs["phase_a"]), flush=True)

        # B. pass blocks (control), array-form tx sync
        up = bool(wait(go_node_up, 60))
        obs["go_node_1"]["up_before_payments"] = up
        if not up:
            raise GoNodeDown()
        pays = make_payments(4, "x")
        files = {"go": pays[0], "rust": pays[1]}  # array phase
        maps = {"go": pays[2], "rust": pays[3]}  # map phase
        obs["txids"] = {"array": {c: t for c, (t, _) in files.items()}, "map": {c: t for c, (t, _) in maps.items()}}
        set_mode(work, blocks="pass", txsync="pass")

        # the control: in pass mode both clients get past the tip of the
        # moment the proxy was switched (the chain keeps moving meanwhile)
        tip0 = last_round("phase6-go-node-1") or 0
        obs["pass_mode_tip"] = tip0

        def caught_up():
            return all((last_round(CLIENTS[c]) or 0) >= tip0 for c in CLIENTS)
        caught = bool(wait(caught_up, a.catchup_s))
        for c, (_, raw) in files.items():
            with open(os.path.join(work, "txsync.{}.stxn".format(ips[c])), "wb") as f:
                f.write(raw)
        mark = len(read_log(work))
        set_mode(work, blocks="pass", txsync="array")
        time.sleep(a.txsync_s)
        log = read_log(work)[mark:]
        obs["phase_b"] = {c: {"caught_up": caught, "round": last_round(CLIENTS[c]),
                              "txsync_array": requests_by(log, ips[c], "txsync-array"),
                              "in_pool": in_pool(CLIENTS[c], files[c][0])} for c in CLIENTS}
        print("B:", json.dumps(obs["phase_b"]), flush=True)

        # C. map-form tx sync (control)
        for c, (_, raw) in maps.items():
            with open(os.path.join(work, "txsync.{}.stxn".format(ips[c])), "wb") as f:
                f.write(raw)
        mark = len(read_log(work))
        set_mode(work, blocks="pass", txsync="map")
        time.sleep(a.txsync_s)
        log = read_log(work)[mark:]
        obs["phase_c"] = {c: {"txsync_map": requests_by(log, ips[c], "txsync-map"),
                              "in_pool": in_pool(CLIENTS[c], maps[c][0])} for c in CLIENTS}
        # the array-phase txns still unknown afterwards
        obs["phase_c_array_txn_known"] = {c: in_pool(CLIENTS[c], files[c][0]) for c in CLIENTS}
        print("C:", json.dumps(obs["phase_c"]), flush=True)
    except GoNodeDown:
        print("go-node-1 does not answer goal: phases B and C not run", flush=True)
    finally:
        obs["go_node_1"]["after"] = container_state(GO_NODE)
        for c, name in CLIENTS.items():
            sh(["sh", "-c", "docker logs {} > {} 2>&1".format(name, host(os.path.join(work, c + ".log")))])
        sh(["sh", "-c", "docker logs {} > {} 2>&1".format(PROXY, host(os.path.join(work, "proxy.log")))])
        if not a.keep:
            for c in [PROXY] + list(CLIENTS.values()):
                sh(["docker", "rm", "-f", c])

    obs["problems"] = verdict(obs)
    obs["result"] = "FAIL" if obs["problems"] else "PASS"
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(obs, f, indent=2)
    print(json.dumps({"result": obs["result"], "problems": obs["problems"][:6]}), flush=True)
    return 1 if obs["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
