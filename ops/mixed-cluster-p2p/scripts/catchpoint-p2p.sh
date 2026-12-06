#!/usr/bin/env bash
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

# P2P catchpoint catchup from a relay without gossip, go v5.1.1 vs algod-rust
# (issue #2698 item 4, issue #2707's live item).
#
# Against a RUNNING P2P cluster (start.sh), starts two catchpoint relays on the
# cluster network, each a P2P listen server with EnableGossipService false and
# CatchpointInterval 16 / CatchpointTracking 2:
#
#   relay-go    go v5.1.1 (its NetAddress turns the ledger and block services
#               on, go config/config.go enrichNetworkingConfig)
#   relay-rust  algod-rust participate (EnableLedgerService, CatchpointDir)
#
# Both sync from go-node-1. Once both have a catchpoint for the same round
# (their labels must be equal), four fresh nodes each bootstrap from one relay
# only and POST /v2/catchup/<label> to it:
#
#   go-from-go, rust-from-go, go-from-rust, rust-from-rust
#
# so algod-rust fetches a catchpoint and blocks over /http/1.1 from a go P2P
# node, and serves them to one. Every relay has a lower peer ID than every
# client (keys made with `algo-p2p-hostile peer-id --grind`, go's in its PEM
# format), and a relay without gossip never opens a gossip stream on an
# inbound connection (go network/p2p/streams.go), so each client waits for a
# stream that never comes and closeWithoutStream closes its bootstrap
# connection 30 s or more after it connected, whether or not a download runs
# on it. catchpoint_p2p.py compares what the go and algod-rust clients of each
# relay did.
#
# Env: HOSTILE_BIN (default target/debug/algo-p2p-hostile), OUT_DIR,
#      LABEL_SECS (default 2700), CATCHUP_SECS (default 900),
#      RUST_IMG (default algod-rust-p2pinterop:local).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
NETROOT="$ROOT/netroot"
OUT_DIR="${OUT_DIR:-$ROOT/catchpoint-$(date +%Y%m%d-%H%M%S)}"
HOSTILE_BIN="${HOSTILE_BIN:-$REPO/target/debug/algo-p2p-hostile}"
LABEL_SECS="${LABEL_SECS:-2700}"
CATCHUP_SECS="${CATCHUP_SECS:-900}"
GO_IMG="${GO_IMG:-algorand/algod:5.1.1-stable}"
RUST_IMG="${RUST_IMG:-algod-rust-p2pinterop:local}"
TOKEN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
INTERVAL=16
NODE_PORT=4160
PY="python3 $HERE/catchpoint_p2p.py"

# name ip kind
NODES="relay-go:172.28.0.31:go relay-rust:172.28.0.32:rust
go-from-go:172.28.0.33:go rust-from-go:172.28.0.34:rust
go-from-rust:172.28.0.35:go rust-from-rust:172.28.0.36:rust"

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
WORK="$NETROOT/catchpoint"

container() { echo "p2pinterop-cp-$1"; }
node_ip() { for n in $NODES; do [ "${n%%:*}" = "$1" ] && { n="${n#*:}"; echo "${n%%:*}"; return; }; done; }

cleanup() {
    # The relays' catchpoint files, to diff go's against algod-rust's (#2748).
    mkdir -p "$OUT_DIR/files/go" "$OUT_DIR/files/rust"
    # go's files are not readable from the host: copy them out of the container.
    docker exec "$(container relay-go)" sh -c 'find /algod/data -name "*.catchpoint" | tar -cf - -T -' \
        2>/dev/null | tar -xf - -C "$OUT_DIR/files/go" 2>/dev/null || true
    find "$WORK/relay-rust" -name '*.catchpoint.tar.gz' -exec cp {} "$OUT_DIR/files/rust/" \; 2>/dev/null || true
    for n in $NODES; do
        name="${n%%:*}"
        docker logs "$(container "$name")" > "$OUT_DIR/$name.log" 2>&1 || true
        docker rm -f "$(container "$name")" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

[ -x "$HOSTILE_BIN" ] || { echo "error: $HOSTILE_BIN not built (cargo build -p algo-agreement-fuzz --bin algo-p2p-hostile)" >&2; exit 2; }
# shellcheck disable=SC1091
. "$NETROOT/.p2pinterop-env"
NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' p2pinterop-go-node-1)"
echo "==> network $NET, genesis $P2PINTEROP_GENESIS_ID"
GENESIS="$NETROOT/genesis.json"
[ -f "$GENESIS" ] || GENESIS="$NETROOT/Node1/genesis.json"

# -- identities: relays the lowest, clients the highest of 4096 random keys ----
rm -rf "$WORK"
declare -A PEER
for n in $NODES; do
    name="${n%%:*}"; kind="${n##*:}"
    mkdir -p "$WORK/$name"
    case "$name" in relay-*) order=--lowest ;; *) order=--highest ;; esac
    if [ "$kind" = go ]; then fmt=--pem; else fmt=; fi
    PEER[$name]="$("$HOSTILE_BIN" peer-id --dir "$WORK/$name" --grind 4096 $order $fmt)"
done
{
    printf '{'
    sep=
    for n in $NODES; do name="${n%%:*}"; printf '%s"%s": "%s"' "$sep" "$name" "${PEER[$name]}"; sep=', '; done
    printf '}\n'
} > "$OUT_DIR/peers.json"
cat "$OUT_DIR/peers.json"
relay_addr() { echo "/ip4/$(node_ip "$1")/tcp/$NODE_PORT/p2p/${PEER[$1]}"; }

start_go() { # name bootstrap-multiaddr listen(yes/no)
    local name=$1 dir="$WORK/$1" ip
    ip="$(node_ip "$1")"
    cp "$GENESIS" "$dir/genesis.json"
    python3 - "$dir/config.json" "$ip:$NODE_PORT" "$3" "$INTERVAL" <<'EOF'
import json, sys
path, net_address, listen, interval = sys.argv[1:5]
# "Version": go migrates a config without one from version 0, and that turns
# EnableGossipService (new in version 33, default true) back on.
cfg = {"Version": 38, "EnableP2P": True, "EndpointAddress": "0.0.0.0:8080", "DNSBootstrapID": "",
       "IncomingConnectionsLimit": 100}
if listen == "yes":
    cfg.update({"NetAddress": net_address, "EnableGossipService": False,
                "CatchpointInterval": int(interval), "CatchpointTracking": 2})
json.dump(cfg, open(path, "w"))
EOF
    printf '%s' "$TOKEN" > "$dir/algod.token"
    printf '%s' "$TOKEN" > "$dir/algod.admin.token"
    chmod -R a+rwX "$dir"
    # algod directly, not the image's run.sh: its `algocfg set` rewrites
    # config.json, and the relay came back with EnableGossipService true
    # (run 47505612347)
    docker run -d --name "$(container "$name")" --network "$NET" --ip "$ip" \
        -v "$dir:/algod/data" --entrypoint algod "$GO_IMG" -o -d /algod/data -p "$2" >/dev/null
}

start_rust() { # name bootstrap-multiaddr listen(yes/no)
    local name=$1 dir="$WORK/$1" ip listen_flag=()
    ip="$(node_ip "$1")"
    cp "$GENESIS" "$dir/genesis.json"
    printf '%s' "$TOKEN" > "$dir/algod.token"
    printf '%s' "$TOKEN" > "$dir/algod.admin.token"
    if [ "$3" = yes ]; then
        python3 - "$dir/config.json" "$INTERVAL" <<'EOF'
import json, sys
json.dump({"Version": 38, "EnableGossipService": False, "EnableLedgerService": True,
           "CatchpointInterval": int(sys.argv[2]), "CatchpointTracking": 2,
           "CatchpointDir": "/data/catchpoints"}, open(sys.argv[1], "w"))
EOF
        listen_flag=(--p2p-listen-address="/ip4/0.0.0.0/tcp/$NODE_PORT")
    fi
    chmod -R a+rwX "$dir"
    docker run -d --name "$(container "$name")" --network "$NET" --ip "$ip" \
        -e RUST_LOG="info,algod_rust=debug,algo_p2p=debug,libp2p_stream=debug" \
        -v "$dir:/data" \
        --entrypoint algod-rust "$RUST_IMG" participate \
        --ledger-path=/data/ledger --partkey-path=/data/partkeys.sqlite \
        --genesis-json=/data/genesis.json --genesis-path=/data/genesis.json \
        --genesis-id="$P2PINTEROP_GENESIS_ID" --genesis-hash="$P2PINTEROP_GENESIS_HASH" \
        --network=p2pinterop --enable-p2p "${listen_flag[@]}" \
        --p2p-bootstrap-peers="$2" \
        --rest-listen=0.0.0.0:8080 --data-dir=/data >/dev/null
}

for n in $NODES; do docker rm -f "$(container "${n%%:*}")" >/dev/null 2>&1 || true; done

# -- relays --------------------------------------------------------------------
start_go relay-go "$P2PINTEROP_GO1_MULTIADDR" yes
start_rust relay-rust "$P2PINTEROP_GO1_MULTIADDR" yes
echo "==> relays up; waiting for a catchpoint on both (round >= 336 at interval $INTERVAL)"
$PY label --relay "go=http://$(node_ip relay-go):8080" --relay "rust=http://$(node_ip relay-rust):8080" \
    --token "$TOKEN" --secs "$LABEL_SECS" --out "$OUT_DIR/labels.json"

# -- clients: each bootstraps from one relay only --------------------------------
start_go go-from-go "$(relay_addr relay-go)" no
start_rust rust-from-go "$(relay_addr relay-go)" no
start_go go-from-rust "$(relay_addr relay-rust)" no
start_rust rust-from-rust "$(relay_addr relay-rust)" no
CLIENTS=()
for name in go-from-go rust-from-go go-from-rust rust-from-rust; do
    CLIENTS+=(--client "$name=http://$(node_ip "$name"):8080=${name##*-from-}")
done
$PY catchup "${CLIENTS[@]}" --labels "$OUT_DIR/labels.json" --tip "http://$(node_ip relay-go):8080" \
    --token "$TOKEN" --secs "$CATCHUP_SECS" --out "$OUT_DIR/catchup.json" || echo "    (catchup watch exit $?)"

cleanup
trap - EXIT

$PY verdict --dir "$OUT_DIR" --out "$OUT_DIR/catchpoint-p2p.json"
