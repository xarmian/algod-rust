#!/usr/bin/env bash

# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

# Start the 4-node mixed-cluster consensus harness (3 Go + 1 Rust, all
# four ONLINE participants — issue #469).
#
# Steps:
#   1. If netroot/ is missing, bootstrap a 4-node netgoal network
#      (3 Go relays holding 30% of stake each + Node4Rust holding 10%,
#      whose `.partkey` the Rust node imports).
#   2. Overlay each node's config.json with container-friendly listen
#      addresses (NetAddress=0.0.0.0:4161 on the Go relays, "" on
#      Node4Rust, EndpointAddress=0.0.0.0:8080, DNSBootstrapID="" so no
#      fallback to public DNS), and seed the Rust node's writable
#      --data-dir with the harness API token.
#   3. Extract the genesis-id the network actually got from goal; the
#      Rust node needs it at `--genesis-id` and to locate its partkey
#      directory (`netroot/Node4Rust/<genesis-id>/`).
#   4. Start the 3 Go nodes, wait for go-node-1 to be healthy, and read
#      the genesis HASH off its REST API — it is a digest over the
#      canonical-msgpack Genesis struct, so there is no way to derive it
#      in shell. The Rust node needs it to validate blocks.
#   5. docker compose up -d --build rust-node-4 (or, with
#      PHASE6_SKIP_BUILD=1, reuse a pre-built algod-rust-phase6:local).
#
# Env: PHASE6_TOPOLOGY=default|rust-relay|go-relay (issue #2280; default
# `default` = the historical topology, unchanged) isolates go-node-3 (a Go
# PARTICIPATION node, 30% of the stake) behind ONE relay: rust-node-4 (a Rust
# relay) or, as the control, go-node-1 (a Go relay). See topology.py.
#
# Env: PHASE6_GO_ARCHIVAL=1 sets Archival=true on the three Go relays AND the
# Rust node so a long soak can still be verified after the fact (issues
# #1674, #1777); the default keeps go-algorand's non-archival block pruning.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ports.sh
source "$HERE/ports.sh"  # PHASE6_HOST_PORT_BASE -> PHASE6_*_PORT (issue #1956)
ROOT="$(cd "$HERE/.." && pwd)"

# Peer graph (issue #2280): the PHASE6_*_PEERS the compose file interpolates,
# go-node-3's NetAddress and whether the Rust node force-relays gossip.
PHASE6_TOPOLOGY="${PHASE6_TOPOLOGY:-default}"
if ! TOPOLOGY_ENV="$(python3 "$HERE/topology.py" env "$PHASE6_TOPOLOGY" | tr -d '\r')"; then
    echo "error: PHASE6_TOPOLOGY='$PHASE6_TOPOLOGY' is not a topology (default, rust-relay, go-relay, shared-ip)" >&2
    exit 1
fi
while IFS= read -r topo_line; do
    [ -n "$topo_line" ] && export "$topo_line"
done <<< "$TOPOLOGY_ENV"

NETROOT="$ROOT/netroot"
TEMPLATE="$ROOT/template.json"
ALGOD_IMG="${ALGOD_IMG:-algorand/algod:5.1.1-stable}"
NUM_ROUNDS="${NUM_ROUNDS:-30000}"
GENESIS_ID_FILE="$NETROOT/.phase6-genesis-id"
ENV_FILE="$NETROOT/.phase6-env"
ALGOD_TOKEN="${ALGOD_TOKEN:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
# Host-side writable data dir the Rust node mounts at /data. `participate
# --data-dir` writes algod.token / algod.admin.token / algod.net there;
# the netroot bind mount itself is read-only.
RUST_DATA_DIR="$NETROOT/rust-node-4-data"

# Fail before any of the bootstrap work below, naming the port and the
# override, when a host port is already bound by something other than the
# node's own (still running) container -- an AlgoKit localnet sits on
# 4001/4002 by default (issue #1956).
PORT_CHECK_NODES=(go-node-1 go-node-2 go-node-3 rust-node-4)
if [ "${PHASE6_ENABLE_CATCHPOINT_INTEROP:-0}" = "1" ]; then
    PORT_CHECK_NODES+=(go-node-5)
fi
phase6_check_cluster_ports_free "${PORT_CHECK_NODES[@]}"
echo "==> host ports: base $PHASE6_HOST_PORT_BASE (go-node-1..3 on $PHASE6_GO1_PORT..$PHASE6_GO3_PORT, rust-node-4 on $PHASE6_RUST_PORT)"

# Git Bash / MSYS rewrites both sides of a `docker run -v` argument: the
# container path `/netroot` becomes `C:/Program Files/Git/netroot` and the
# host path stays an unusable `/c/...`. Emit a Windows-style host path and
# let callers set MSYS_NO_PATHCONV=1 for the container side. Same helper
# as docker/scripts/stress-bootstrap.sh.
host_path() {
    if [ -n "${MSYSTEM:-}" ]; then
        (cd "$1" 2>/dev/null && pwd -W) || echo "$1"
    else
        echo "$1"
    fi
}

echo "==> phase6 mixed-cluster start"
echo "    topology: $PHASE6_TOPOLOGY (go-node-3 peers: $PHASE6_GO3_PEERS)"
echo "    netroot:  $NETROOT"
echo "    template: $TEMPLATE"

# -- 1. Bootstrap the netgoal tree if missing ------------------------------
#
# A complete bootstrap leaves BOTH `network.json` AND every expected
# Node<N>/ subdirectory. If `network.json` exists but one of the node
# dirs is missing, that means a previous bootstrap was interrupted;
# treat it as "needs regeneration" so we don't proceed with a
# half-built tree.
NEEDS_BOOTSTRAP=0
if [ ! -f "$NETROOT/network.json" ]; then
    NEEDS_BOOTSTRAP=1
else
    for node in Node1 Node2 Node3 Node4Rust Node5Go; do
        if [ ! -d "$NETROOT/$node" ]; then
            echo "==> detected half-built netroot/ (missing $node) — rebuilding"
            NEEDS_BOOTSTRAP=1
            break
        fi
    done
fi

if [ "$NEEDS_BOOTSTRAP" = "1" ]; then
    echo "==> generating netroot/ via goal network create"
    # Clean any stale partial state. goal network create writes files
    # owned by uid 1001 (the `algorand` user inside the container); if
    # a previous aborted run left such files on the host, `rm -rf` from
    # the host won't succeed. Do the purge from inside a container.
    if [ -d "$NETROOT" ]; then
        MSYS_NO_PATHCONV=1 docker run --rm \
            -v "$(host_path "$NETROOT"):/netroot" \
            --entrypoint sh \
            "$ALGOD_IMG" \
            -c 'rm -rf /netroot/* /netroot/.[!.]* 2>/dev/null || true' || true
    fi
    mkdir -p "$NETROOT"

    # goal network create requires a template with NUM_ROUNDS substituted.
    # Render next to the template (rather than into $TMPDIR) so the file
    # lives on a path docker can bind-mount on every platform.
    RENDERED="$ROOT/.template.rendered.json"
    sed "s/NUM_ROUNDS/${NUM_ROUNDS}/" "$TEMPLATE" > "$RENDERED"

    # Run goal network create inside the algod image. It writes every Node's
    # data dir + a shared genesis.json into /netroot.
    MSYS_NO_PATHCONV=1 docker run --rm \
        -v "$(host_path "$NETROOT"):/netroot" \
        -v "$(host_path "$ROOT")/.template.rendered.json:/template.json:ro" \
        --entrypoint goal \
        "$ALGOD_IMG" \
        network create -n phase6net -r /netroot -t /template.json

    rm -f "$RENDERED"

    # `goal network create` (run as uid 1001 inside the container above)
    # leaves every file/dir under netroot/ owned by that uid. On a real
    # Linux Docker host (e.g. GitHub Actions runners) that ownership is
    # enforced for real, unlike a Docker Desktop dev box where bind-mount
    # UID translation usually hides it. Host-side readers that later open
    # a `.partkey` under here read-only still need the *directory* to be
    # writable — sqlite must be able to (re)create WAL `-shm`/`-wal`
    # side-car files even for a pure read if no live writer already holds
    # them open (see issue #1560) — so fix the tree up to be host-writable
    # right away, the same way the purge step above already has to reach
    # into a container to deal with this same uid-1001 ownership.
    MSYS_NO_PATHCONV=1 docker run --rm \
        -v "$(host_path "$NETROOT"):/netroot" \
        --entrypoint sh \
        "$ALGOD_IMG" \
        -c 'chmod -R a+rwX /netroot'
else
    echo "==> reusing existing netroot/ (run stop.sh to reset)"
fi

# -- 2. Overlay per-node config so the container networking works ----------
#
# goal network create hard-codes NetAddress = 127.0.0.1:<port> which isn't
# reachable from sibling containers. Rewrite each Node's config.json to
# bind to 0.0.0.0 on predictable ports, and blank out DNSBootstrapID so
# the nodes don't try to reach mainnet/testnet relays from the private net.
for node in Node1 Node2 Node3 Node4Rust Node5Go; do
    if [ ! -d "$NETROOT/$node" ]; then
        echo "error: $NETROOT/$node missing after bootstrap — rerun with stop.sh --purge and try again" >&2
        exit 1
    fi
    # Use algocfg from the image to avoid hand-rolling JSON diffs.
    # Node4Rust's data dir is never handed to an algod container — the
    # Rust node only reads its genesis + `.partkey` out of it — but keep
    # NetAddress honest: it dials out and accepts no inbound peers.
    # Node5Go (issue #955 live-verification harness, opt-in via
    # PHASE6_ENABLE_CATCHPOINT_INTEROP) is a real go-algorand node that
    # only ever dials out to rust-node-4 to exercise its catchpoint-serving
    # endpoint — it accepts no inbound peers either.
    if [ "$node" = "Node4Rust" ] || [ "$node" = "Node5Go" ]; then
        NET_ADDRESS=""
    elif [ "$node" = "Node3" ]; then
        # go-node-3's own NetAddress: the relay's 0.0.0.0:4161 by default, ""
        # (a non-relay that only dials out) in the isolated topologies.
        NET_ADDRESS="$PHASE6_GO3_NET_ADDRESS"
    else
        NET_ADDRESS="0.0.0.0:4161"
    fi
    NODE_HOST_PATH="$(host_path "$NETROOT/$node")"
    ENDPOINT_ADDRESS="0.0.0.0:8080"
    # shared-ip topology (issue #2698 item 2): go-node-3 shares go-node-2's
    # network namespace, so its REST listener needs its own port.
    [ "$node" = "Node3" ] && ENDPOINT_ADDRESS="${PHASE6_GO3_ENDPOINT:-0.0.0.0:8080}"
    CFG_KVS=("NetAddress=$NET_ADDRESS" "EndpointAddress=$ENDPOINT_ADDRESS" "DNSBootstrapID=")
    # Issue #2698 item 3: PHASE6_PUBLIC_ADDRESS=1 gives each Go relay its
    # PublicAddress (the name peers dial it by), which turns on go's
    # netidentity exchange (wsNetwork.setup). Cleared otherwise, so a
    # REUSE_NETROOT=1 config.json cannot carry a stale value.
    case "$node" in
        Node1|Node2|Node3)
            if [ "${PHASE6_PUBLIC_ADDRESS:-0}" = "1" ] && [ -n "$NET_ADDRESS" ]; then
                CFG_KVS+=("PublicAddress=go-node-${node#Node}:4161")
            else
                CFG_KVS+=("PublicAddress=")
            fi
            ;;
    esac
    # Issue #1674: a non-archival go-algorand node prunes blocks older than
    # ~MaxTxnLife (1000) rounds, which breaks any post-hoc verification
    # (fork detector, block-byte comparison) of a long soak. Opt in per run.
    if [ "${PHASE6_GO_ARCHIVAL:-0}" = "1" ] && { [ -n "$NET_ADDRESS" ] || [ "$node" = "Node3" ]; }; then
        CFG_KVS+=("Archival=true")
    fi
    for kv in "${CFG_KVS[@]}"; do
        MSYS_NO_PATHCONV=1 docker run --rm \
            -v "$NODE_HOST_PATH:/algod/data" \
            --entrypoint algocfg \
            "$ALGOD_IMG" \
            -d /algod/data set -p "${kv%%=*}" -v "${kv#*=}" >/dev/null
    done
    echo "    configured $node"
done

# -- 3. Capture the genesis-id goal picked (needed by the Rust node) --------
# goal network create embeds an ID in the genesis.json; the Rust node must
# match it exactly or it rejects incoming messages.
if [ -f "$NETROOT/genesis.json" ]; then
    SRC="$NETROOT/genesis.json"
elif [ -f "$NETROOT/Node1/genesis.json" ]; then
    SRC="$NETROOT/Node1/genesis.json"
else
    echo "error: no genesis.json found after goal network create" >&2
    exit 1
fi
# Pass the file *contents* rather than its path: under Git Bash the
# `python3` on PATH is a native Windows build that cannot open an MSYS
# `/c/...` path. `tr -d '\r'` because that interpreter writes CRLF, and a
# stray CR would be interpolated straight into --genesis-id.
GENESIS_ID="$(python3 -c "
import json, sys
g = json.loads(sys.argv[1])
print('{}-{}'.format(g.get('network', 'phase6net'), g.get('id', 'v1')))
" "$(cat "$SRC")" | tr -d '\r')"
echo "$GENESIS_ID" > "$GENESIS_ID_FILE"
echo "==> genesis id: $GENESIS_ID"

# The Rust node imports its participation key from the genesis
# subdirectory `goal network create` wrote it into — the same place Go's
# `loadParticipationKeys` looks. Fail early with a clear message rather
# than letting the node boot with zero keys and silently never propose.
PARTKEY_DIR="$NETROOT/Node4Rust/$GENESIS_ID"
if ! ls "$PARTKEY_DIR"/*.partkey >/dev/null 2>&1; then
    echo "error: no .partkey under $PARTKEY_DIR" >&2
    echo "       Wallet4 must be Online in template.json; re-run stop.sh --purge && start.sh" >&2
    exit 1
fi
echo "==> rust partkey dir: $PARTKEY_DIR ($(ls "$PARTKEY_DIR"/*.partkey | wc -l | tr -d ' ') key(s))"

# -- 4. Seed the Rust node's writable data dir -----------------------------
# `participate --data-dir` is where the REST server reads/writes
# algod.token. Seeding it with the same well-known token the Go nodes use
# lets one curl header work against all four endpoints.
mkdir -p "$RUST_DATA_DIR"
printf '%s' "$ALGOD_TOKEN" > "$RUST_DATA_DIR/algod.token"
printf '%s' "$ALGOD_TOKEN" > "$RUST_DATA_DIR/algod.admin.token"

# -- 4b. Optional test-only consensus-parameter override (issue #814) ------
# Opt-in, off by default: PHASE6_CONSENSUS_OVERRIDE points at a real
# go-algorand-authored `consensus.json` (config.ConfigurableConsensusProtocolsFilename
# — see tools/vfuture-consensus-override) to install identically on all
# three Go relays AND the Rust node before any of them start, so every node
# agrees on the same (possibly non-default) consensus parameters — e.g. a
# shortened StateProofInterval for a soak that needs to observe a full
# state-proof cycle without waiting out the real 256-round interval. Never
# set by default; does not change any built-in default.
if [ -n "${PHASE6_CONSENSUS_OVERRIDE:-}" ]; then
    echo "==> installing consensus override from $PHASE6_CONSENSUS_OVERRIDE on all 4 nodes"
    for node in Node1 Node2 Node3; do
        cp "$PHASE6_CONSENSUS_OVERRIDE" "$NETROOT/$node/consensus.json"
    done
    cp "$PHASE6_CONSENSUS_OVERRIDE" "$RUST_DATA_DIR/consensus.json"
fi

# -- 4c. Optional opt-in state-proof worker (issue #814) -------------------
# Off by default (go's own always-on worker has no analog here yet — see
# `EnableStateProofWorker` in `bin/algod-rust`'s config.json schema). Set
# PHASE6_ENABLE_STATE_PROOF_WORKER=1 to have the Rust node run its
# signing/gossip/build/submit background service for this soak.
if [ "${PHASE6_ENABLE_STATE_PROOF_WORKER:-0}" = "1" ]; then
    echo "==> enabling EnableStateProofWorker on rust-node-4"
    printf '{"EnableStateProofWorker": true}' > "$RUST_DATA_DIR/config.json"
fi

# -- 4d. Optional opt-in catchpoint-interop harness (issue #955) -----------
# Off by default. Set PHASE6_ENABLE_CATCHPOINT_INTEROP=1 to have
# rust-node-4 generate real catchpoint files every
# PHASE6_CATCHPOINT_INTERVAL rounds (default 4) and serve them over its
# classic WS-gossip transport's `CatchpointService` (issue #955's
# `rpcs.LedgerService` port), and to bring up a 5th, real go-algorand node
# (`go-node-5`, `Node5Go` in template.json) whose *only* configured peer is
# rust-node-4 — so a `POST /v2/catchup/<label>` against go-node-5 exercises
# algod-rust's server-side endpoint with go-algorand's own unmodified
# `catchup.CatchpointCatchupService`/`ledgerFetcher` client code. Merged
# with (rather than clobbering) any `config.json` the state-proof-worker
# block above already wrote.
if [ "${PHASE6_ENABLE_CATCHPOINT_INTEROP:-0}" = "1" ]; then
    CATCHPOINT_INTERVAL="${PHASE6_CATCHPOINT_INTERVAL:-4}"
    echo "==> enabling catchpoint generation + serving on rust-node-4 (interval=$CATCHPOINT_INTERVAL)"
    mkdir -p "$RUST_DATA_DIR/catchpoints"
    EXISTING_CFG="{}"
    [ -f "$RUST_DATA_DIR/config.json" ] && EXISTING_CFG="$(cat "$RUST_DATA_DIR/config.json")"
    python3 -c "
import json, sys
cfg = json.loads(sys.argv[1])
cfg.update({
    'EnableLedgerService': True,
    'CatchpointDir': '/data/catchpoints',
    'CatchpointInterval': int(sys.argv[2]),
    'CatchpointTracking': 2,
})
print(json.dumps(cfg))
" "$EXISTING_CFG" "$CATCHPOINT_INTERVAL" | tr -d '\r' > "$RUST_DATA_DIR/config.json"
fi

# -- 4d2. PublicAddress of the Rust node (issue #2698 item 3, #2704) ------
# PHASE6_PUBLIC_ADDRESS=1: rust-node-4 gets the name its 4162 listener is
# reached by, so it takes part in go's netidentity exchange like the Go
# relays above. Otherwise the key is removed. Merged with any config.json
# written above.
if [ "${PHASE6_PUBLIC_ADDRESS:-0}" = "1" ] || [ -f "$RUST_DATA_DIR/config.json" ]; then
    EXISTING_CFG="{}"
    [ -f "$RUST_DATA_DIR/config.json" ] && EXISTING_CFG="$(cat "$RUST_DATA_DIR/config.json")"
    python3 -c "
import json, sys
cfg = json.loads(sys.argv[1])
cfg.pop('PublicAddress', None)
if sys.argv[2] == '1':
    cfg['PublicAddress'] = 'rust-node-4:4162'
print(json.dumps(cfg))
" "$EXISTING_CFG" "${PHASE6_PUBLIC_ADDRESS:-0}" | tr -d '\r' > "$RUST_DATA_DIR/config.json"
    [ "${PHASE6_PUBLIC_ADDRESS:-0}" = "1" ] && echo "==> PublicAddress set on the Go relays and rust-node-4 (netidentity on)"
fi

# -- 4e. Archival Rust node (issue #1777) ----------------------------------
# PHASE6_GO_ARCHIVAL=1 keeps every block on the Go relays; the Rust node must
# do the same or the post-hoc cert cross-verify (which opens a snapshot of the
# Rust ledger) fails on a long run with "round 1 not available". algod-rust
# honours `Archival` exactly like go (`resolve_retention_config` ->
# `apply.rs` per-block pruning), so a non-archival Rust node keeps only
# ~MaxTxnLife rounds, as a non-archival go node does. Merged with any
# config.json written above.
# Set (PHASE6_GO_ARCHIVAL=1) or CLEAR (otherwise) the key on every start, so a
# config.json kept by REUSE_NETROOT=1 cannot carry a stale value.
RUST_ARCHIVAL=0
if [ "${PHASE6_GO_ARCHIVAL:-0}" = "1" ]; then
    echo "==> enabling Archival on rust-node-4 (PHASE6_GO_ARCHIVAL=1)"
    RUST_ARCHIVAL=1
fi
if [ -f "$RUST_DATA_DIR/config.json" ] || [ "$RUST_ARCHIVAL" = "1" ]; then
    EXISTING_CFG="{}"
    [ -f "$RUST_DATA_DIR/config.json" ] && EXISTING_CFG="$(cat "$RUST_DATA_DIR/config.json")"
    printf '%s' "$EXISTING_CFG" | python3 "$HERE/rust_config_merge.py" - "$RUST_ARCHIVAL" \
        | tr -d '\r' > "$RUST_DATA_DIR/config.json.new"
    mv "$RUST_DATA_DIR/config.json.new" "$RUST_DATA_DIR/config.json"
fi

# -- 4f. Falcon backend of the Rust node (Phase 21, DIV-001, issue #1948) ---
# PHASE6_FALCON_BACKEND=rust|c writes `"FalconBackend"` into the Rust node's
# config.json (the algod-rust-only key that selects the Falcon-1024
# implementation: the pure-Rust port or the vendored go-algorand C library).
# Unset => the key is REMOVED, so the node runs the crate default (rust) and a
# config.json kept by REUSE_NETROOT=1 can never carry a stale choice. Merged
# with whatever the blocks above wrote.
EXISTING_CFG="{}"
[ -f "$RUST_DATA_DIR/config.json" ] && EXISTING_CFG="$(cat "$RUST_DATA_DIR/config.json")"
if [ -n "${PHASE6_FALCON_BACKEND:-}" ] || [ -f "$RUST_DATA_DIR/config.json" ]; then
    [ -n "${PHASE6_FALCON_BACKEND:-}" ] && echo "==> rust-node-4 FalconBackend=$PHASE6_FALCON_BACKEND"
    python3 -c "
import json, sys
text = sys.argv[1].strip()
cfg = json.loads(text) if text else {}
backend = sys.argv[2]
if backend:
    cfg['FalconBackend'] = backend
else:
    cfg.pop('FalconBackend', None)
print(json.dumps(cfg))
" "$EXISTING_CFG" "${PHASE6_FALCON_BACKEND:-}" | tr -d '' > "$RUST_DATA_DIR/config.json.new"
    mv "$RUST_DATA_DIR/config.json.new" "$RUST_DATA_DIR/config.json"
fi

# -- 4g. Rust relay (issue #2280) --------------------------------------------
# In the rust-relay topology go-node-3's only peer is rust-node-4, which must
# then forward gossip between it and go-node-1/go-node-2 like a go relay does:
# ForceRelayMessages (go's key; "effective relay" in `participate`). Set or
# REMOVED on every start, so a config.json kept by REUSE_NETROOT=1 cannot carry
# a stale value.
EXISTING_CFG="{}"
[ -f "$RUST_DATA_DIR/config.json" ] && EXISTING_CFG="$(cat "$RUST_DATA_DIR/config.json")"
if [ "$PHASE6_RUST_FORCE_RELAY" = "1" ] || [ -f "$RUST_DATA_DIR/config.json" ]; then
    [ "$PHASE6_RUST_FORCE_RELAY" = "1" ] && echo "==> rust-node-4 ForceRelayMessages=true (topology $PHASE6_TOPOLOGY)"
    python3 -c "
import json, sys
text = sys.argv[1].strip()
cfg = json.loads(text) if text else {}
if sys.argv[2] == '1':
    cfg['ForceRelayMessages'] = True
else:
    cfg.pop('ForceRelayMessages', None)
print(json.dumps(cfg))
" "$EXISTING_CFG" "$PHASE6_RUST_FORCE_RELAY" | tr -d '\r' > "$RUST_DATA_DIR/config.json.new"
    mv "$RUST_DATA_DIR/config.json.new" "$RUST_DATA_DIR/config.json"
fi

# -- 5. Start the Go nodes, then the Rust node -----------------------------
cd "$ROOT"
# A topology with its own compose layer (shared-ip): every compose call below
# sees both files.
if [ -n "${PHASE6_COMPOSE_EXTRA:-}" ]; then
    export COMPOSE_FILE="docker-compose.yml:$PHASE6_COMPOSE_EXTRA"
    echo "==> compose files: $COMPOSE_FILE"
fi
export PHASE6_GENESIS_ID="$GENESIS_ID"

echo "==> docker compose up -d go-node-1 go-node-2 go-node-3"
docker compose up -d go-node-1 go-node-2 go-node-3

echo "==> waiting for go-node-1 to answer /v2/status"
GENESIS_HASH=""
for _ in $(seq 1 60); do
    PARAMS="$(curl -sf -H "X-Algo-API-Token: $ALGOD_TOKEN" \
        "http://127.0.0.1:$PHASE6_GO1_PORT/v2/transactions/params" 2>/dev/null || true)"
    if [ -n "$PARAMS" ]; then
        GENESIS_HASH="$(python3 -c "
import base64, json, sys
print(base64.b64decode(json.loads(sys.argv[1])['genesis-hash']).hex())
" "$PARAMS" | tr -d '\r')"
        [ -n "$GENESIS_HASH" ] && break
    fi
    sleep 2
done
if [ -z "$GENESIS_HASH" ]; then
    echo "error: could not read the genesis hash from go-node-1 (port $PHASE6_GO1_PORT)" >&2
    echo "       check: docker logs phase6-go-node-1" >&2
    exit 1
fi
export PHASE6_GENESIS_HASH="$GENESIS_HASH"
echo "==> genesis hash: $GENESIS_HASH"

cat > "$ENV_FILE" <<EOF
PHASE6_GENESIS_ID=$GENESIS_ID
PHASE6_GENESIS_HASH=$GENESIS_HASH
PHASE6_HOST_PORT_BASE=$PHASE6_HOST_PORT_BASE
$TOPOLOGY_ENV
EOF

# PHASE6_SKIP_BUILD=1 uses whatever `algod-rust-phase6:local` already
# exists instead of rebuilding it. The nightly CI job
# (.github/workflows/consensus-cluster.yml) pre-builds that tag with a
# buildx GitHub-Actions layer cache, so the release compile is not
# repeated on every `up`. Locally the default (build) is what you want.
if [ "${PHASE6_SKIP_BUILD:-0}" = "1" ]; then
    echo "==> docker compose up -d rust-node-4 (PHASE6_SKIP_BUILD=1, using algod-rust-phase6:local)"
    docker compose up -d rust-node-4
else
    echo "==> docker compose up -d --build rust-node-4"
    docker compose up -d --build rust-node-4
fi

if [ "${PHASE6_ENABLE_CATCHPOINT_INTEROP:-0}" = "1" ]; then
    echo "==> docker compose up -d go-node-5 (catchpoint-interop client, issue #955)"
    docker compose --profile catchpoint-interop up -d go-node-5
fi

echo ""
echo "cluster started. peek at rounds with:"
echo "    $HERE/status.sh"
echo "tear down with:"
echo "    $HERE/stop.sh"
