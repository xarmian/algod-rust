#!/usr/bin/env bash
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

# Hostile P2P peer, go v5.1.1 vs algod-rust (issue #2698 item 1).
#
# Against a RUNNING P2P cluster (start.sh), starts two extra non-participating
# nodes on the cluster network, a go v5.1.1 one (hostile-go) and an algod-rust
# one (hostile-rust), each listening for P2P and bootstrapped from go-node-1
# and from `algo-p2p-hostile`, which listens on the runner and never takes a
# gossip stream. Then:
#
#   no-stream  both nodes dial the hostile peer; go's closeWithoutStream
#              (network/p2p/streams.go) closes a connection dialed for gossip
#              that has no gossip stream after 30 s; algod-rust must too.
#   streams    the hostile peer dials each node and opens 3 gossip streams and
#              33 HTTP streams at once, never sending a byte: the per-peer
#              caps (2 / 32, network/p2p/p2p.go) refuse the extra ones and the
#              10 s handshake / request deadlines close the rest.
#
# hostile_p2p.py compares the two nodes' answers.
#
# Env: HOSTILE_BIN (default target/debug/algo-p2p-hostile), OUT_DIR,
#      NOSTREAM_SECS (default 200), RUST_IMG (default algod-rust-p2pinterop:local).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
NETROOT="$ROOT/netroot"
OUT_DIR="${OUT_DIR:-$ROOT/hostile-$(date +%Y%m%d-%H%M%S)}"
HOSTILE_BIN="${HOSTILE_BIN:-$REPO/target/debug/algo-p2p-hostile}"
NOSTREAM_SECS="${NOSTREAM_SECS:-200}"
GO_IMG="${GO_IMG:-algorand/algod:5.1.1-stable}"
RUST_IMG="${RUST_IMG:-algod-rust-p2pinterop:local}"
TOKEN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
GO_C=p2pinterop-hostile-go
RUST_C=p2pinterop-hostile-rust
GO_IP=172.28.0.21
RUST_IP=172.28.0.22
NODE_PORT=4160
HOSTILE_PORT=5170

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
WORK="$NETROOT/hostile"

cleanup() {
    docker logs "$GO_C" > "$OUT_DIR/go.log" 2>&1 || true
    docker logs "$RUST_C" > "$OUT_DIR/rust.log" 2>&1 || true
    docker rm -f "$GO_C" "$RUST_C" >/dev/null 2>&1 || true
    [ -n "${NOSTREAM_PID:-}" ] && kill "$NOSTREAM_PID" 2>/dev/null || true
}
trap cleanup EXIT

[ -x "$HOSTILE_BIN" ] || { echo "error: $HOSTILE_BIN not built (cargo build -p algo-agreement-fuzz --bin algo-p2p-hostile)" >&2; exit 2; }
# shellcheck disable=SC1091
. "$NETROOT/.p2pinterop-env"
NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' p2pinterop-go-node-1)"
GW="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "$NET")"
[ -n "$GW" ] || GW=172.28.0.1
echo "==> network $NET (gateway $GW), genesis $P2PINTEROP_GENESIS_ID"

# -- identities: the hostile peer's and the Rust node's, made here so their
#    peer IDs are known before anything dials -----------------------------
rm -rf "$WORK"
mkdir -p "$WORK/hostile" "$WORK/rust" "$WORK/go"
HOSTILE_ID="$("$HOSTILE_BIN" peer-id --dir "$WORK/hostile")"
RUST_ID="$("$HOSTILE_BIN" peer-id --dir "$WORK/rust")"
HOSTILE_ADDR="/ip4/$GW/tcp/$HOSTILE_PORT/p2p/$HOSTILE_ID"
echo "==> hostile peer $HOSTILE_ADDR, hostile-rust peer $RUST_ID"

# -- the hostile listener, up before the nodes dial it ------------------------
"$HOSTILE_BIN" no-stream --listen "/ip4/0.0.0.0/tcp/$HOSTILE_PORT" --dir "$WORK/hostile" \
    --genesis-id "$P2PINTEROP_GENESIS_ID" --secs "$NOSTREAM_SECS" --out "$OUT_DIR/no-stream.json" \
    > "$OUT_DIR/no-stream.log" 2>&1 &
NOSTREAM_PID=$!
sleep 2

# -- hostile-go: a fresh go data dir with the cluster's genesis ---------------
GENESIS="$NETROOT/genesis.json"
[ -f "$GENESIS" ] || GENESIS="$NETROOT/Node1/genesis.json"
cp "$GENESIS" "$WORK/go/genesis.json"
python3 - "$WORK/go/config.json" "$GO_IP:$NODE_PORT" <<'EOF'
import json, sys
json.dump({"EnableP2P": True, "NetAddress": sys.argv[2], "IncomingConnectionsLimit": 100,
           "EndpointAddress": "0.0.0.0:8080", "DNSBootstrapID": "", "EnableDHTProviders": True},
          open(sys.argv[1], "w"))
EOF
chmod -R a+rwX "$WORK"
docker rm -f "$GO_C" "$RUST_C" >/dev/null 2>&1 || true
docker run -d --name "$GO_C" --network "$NET" --ip "$GO_IP" \
    -e ALGORAND_DATA=/algod/data -e ALGOD_PORT=8080 -e TOKEN="$TOKEN" -e ADMIN_TOKEN="$TOKEN" \
    -e PEER_ADDRESS="$P2PINTEROP_GO1_MULTIADDR;$HOSTILE_ADDR" \
    -v "$WORK/go:/algod/data" "$GO_IMG" >/dev/null

# -- hostile-rust: algod-rust participate, no participation key --------------
cp "$GENESIS" "$WORK/rust/genesis.json"
printf '%s' "$TOKEN" > "$WORK/rust/algod.token"
printf '%s' "$TOKEN" > "$WORK/rust/algod.admin.token"
chmod -R a+rwX "$WORK/rust"
docker run -d --name "$RUST_C" --network "$NET" --ip "$RUST_IP" \
    -e RUST_LOG="info,algod_rust=debug,algo_p2p=debug" \
    -v "$NETROOT:/netroot:ro" -v "$WORK/rust:/data" \
    --entrypoint algod-rust "$RUST_IMG" participate \
    --ledger-path=/data/ledger --partkey-path=/data/partkeys.sqlite \
    --genesis-json=/data/genesis.json --genesis-path=/data/genesis.json \
    --genesis-id="$P2PINTEROP_GENESIS_ID" --genesis-hash="$P2PINTEROP_GENESIS_HASH" \
    --network=p2pinterop --enable-p2p \
    --p2p-listen-address="/ip4/0.0.0.0/tcp/$NODE_PORT" \
    --p2p-bootstrap-peers="$P2PINTEROP_GO1_MULTIADDR,$HOSTILE_ADDR" \
    --rest-listen=0.0.0.0:8080 --data-dir=/data >/dev/null

# go's peer ID (network/p2pNetwork.go: "P2P host created: peer ID %s")
GO_ID=""
for _ in $(seq 1 60); do
    # (no `head`: under pipefail its early exit SIGPIPEs the writers and
    # fails the assignment)
    GO_LOG="$(docker logs "$GO_C" 2>&1 || true)"
    GO_ID="$(printf '%s
' "$GO_LOG" | grep -o 'P2P host created: peer ID [A-Za-z0-9]*' | awk 'NR == 1 {print $NF}' || true)"
    [ -n "$GO_ID" ] && break
    sleep 2
done
[ -n "$GO_ID" ] || { echo "error: hostile-go never logged its peer ID" >&2; exit 1; }
echo "==> hostile-go peer $GO_ID"
printf '{"go": "%s", "rust": "%s", "hostile": "%s"}\n' "$GO_ID" "$RUST_ID" "$HOSTILE_ID" > "$OUT_DIR/peers.json"

# -- streams: while the no-stream window runs, dial each node ------------------
sleep 20
for node in go rust; do
    if [ "$node" = go ]; then target="/ip4/$GO_IP/tcp/$NODE_PORT/p2p/$GO_ID"; else target="/ip4/$RUST_IP/tcp/$NODE_PORT/p2p/$RUST_ID"; fi
    for case in "gossip 3" "http 33"; do
        set -- $case
        echo "==> streams: $node $1 x$2"
        "$HOSTILE_BIN" streams --target "$target" --genesis-id "$P2PINTEROP_GENESIS_ID" \
            --protocol "$1" --count "$2" --hold-secs 30 --out "$OUT_DIR/streams-$1-$node.json" \
            > "$OUT_DIR/streams-$1-$node.log" 2>&1 || echo "    (exit $?; see streams-$1-$node.log)"
    done
done

echo "==> waiting for the no-stream window ($NOSTREAM_SECS s) to end"
wait "$NOSTREAM_PID" || echo "    no-stream listener exited $?"
NOSTREAM_PID=""
cleanup
trap - EXIT

python3 "$HERE/hostile_p2p.py" --dir "$OUT_DIR" --hostile-peer "$HOSTILE_ID" --out "$OUT_DIR/hostile-p2p.json"
