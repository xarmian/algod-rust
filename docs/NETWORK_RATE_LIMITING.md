# Network rate limiting — enforcement audit

**Status:** audit complete · **As of:** 2026-04-23 · **Owner:** algo-network

This note maps every incoming-connection / rate-limit knob to its
enforcement site in `crates/node/algo-network/`, so future readers do not
have to re-run the audit when triaging DoS-shaped concerns.

It is the written-up deliverable for `TASK-72` under
[PLAN-33 · P2P & Gossip Completion] and closes out gap **G4** in
[DOC-23 · Gap — Networking & Sync].

## 1. Knobs

| Config field | Default | Go source | Purpose |
|---|---|---|---|
| `incoming_connections_limit` | 2400 | `config/local_defaults.go` | Total number of concurrent incoming connections the relay will hold open |
| `connections_rate_limiting_count` | 60 | `config/local_defaults.go` | Per source IP: new connections within the rate window, connections held open, and HTTP requests within the window |
| `connections_rate_limiting_window` | 1 s | `config/local_defaults.go` (`ConnectionsRateLimitingWindowSeconds`) | Rolling window for the rate-limit counters |
| `max_connections_per_ip` | (see `WebsocketNetworkConfig`) | `config/local_defaults.go` | Cap on concurrent connections from a single IP |
| `reserved_health_service_connections` | 10 | `network/wsNetwork.go` | Extra TCP slots over the limit, reserved for the `/health` endpoint |

## 2. Enforcement chain

Incoming TCP → WebSocket upgrade passes through **three independent gates**:

```
client TCP dial
      │
      ▼
┌─────────────────────────────────────────────────────────────┐
│ Gate 1 — RejectingLimitListener (TCP level)                 │
│   file: crates/node/algo-network/src/listener.rs            │
│   guards: incoming_connections_limit + reserved_health      │
│   mechanism: tokio::sync::Semaphore; exhausted permits      │
│              → accept() drops the socket immediately        │
│   Mirrors: go-algorand/network/limitlistener/               │
│            rejectingLimitListener.go                        │
└─────────────────────────────────────────────────────────────┘
      │ permit acquired
      ▼
┌─────────────────────────────────────────────────────────────┐
│ Gate 2 — ConnectionTracker (connections and requests)       │
│   file: crates/node/algo-network/src/request_tracker.rs     │
│   checks: connections_rate_limiting_count, for              │
│     - new and open connections of a host  → 429, or closed  │
│       over twice the limit (admit_connection)               │
│     - HTTP requests of a host, to any path → 429, and 503   │
│       while more connections than                           │
│       incoming_connections_limit have sent no request       │
│       (admit_request)                                       │
│   Mirrors: go-algorand/network/requestTracker.go            │
└─────────────────────────────────────────────────────────────┘
      │
      ▼
axum HTTP / WS upgrade handler
      │
      ▼
┌─────────────────────────────────────────────────────────────┐
│ Gate 3 — validate_incoming_connection (gossip only)         │
│   file: crates/node/algo-network/src/ws_network.rs          │
│   checks (in order):                                        │
│     1. enable_gossip_service              → 404             │
│     2. incoming_connections_limit         → 503             │
│     3. max_connections_per_ip             → 503             │
│     4. protocol version matches           → 412             │
│     5. genesis ID matches                 → 412             │
│     6. NodeRandom present, not self-loop  → 412 / 508       │
│   mechanism: 2 and 3 count the registered peers and the     │
│     pending handshakes together (IncomingPending)           │
│   Mirrors: go-algorand/network/wsNetwork.go ServeHTTP       │
└─────────────────────────────────────────────────────────────┘
      │ all checks pass
      ▼
WebSocket established; peer added to mesh
```

### Responses

The HTTP services of the listener limit what a client that reads slowly can
hold (go `network/wsNetwork.go`, `rpcs/`):

- A response is to be written within 60 s of its request
  (`http_server.rs`), a `txsync` response within 15 s. The writes of a
  catchpoint file each get 2 minutes plus their time at 20 KiB/s, and the file
  as a whole the same allowance. An upgraded connection has no deadline.
- `BlockServiceMemCap` bounds the block responses in flight, for HTTP and for
  gossip separately. One host (an IPv4 address or an IPv6 /64) may use a fifth
  of it for HTTP, or all of it behind a proxy
  (`UseXForwardedForAddressField`).
- Gossip block requests wait in one queue of `CatchupParallelBlocks * 10`, which
  serves the hosts in turn and, when full, drops the oldest request of the host
  that has the most. The `algod_rpcs_*` metrics count what is dropped.

## 3. Verification — tests that back each knob

**Gate 1 (`RejectingLimitListener`, `incoming_connections_limit`)**
- Unit: `listener.rs::tests::accept_within_limit` — permits decrement/release correctly.
- Unit: `listener.rs::tests::reject_over_limit` — full-capacity listener rejects + resumes after a slot is freed.
- Unit: `listener.rs::tests::guard_drop_releases_slot` — RAII guard releases the semaphore permit.

**Gate 3 — per-IP connection cap (`max_connections_per_ip`)**
- Unit: `ws_network.rs::tests::validate_incoming_per_ip_connection_limit` — tracking + rejection + release.
- Unit: `ws_network.rs::tests::incoming_connection_limits_count_pending` — both connection limits, counting pending handshakes.
- Integration: `tests/relay_integration.rs::connection_limit_enforcement` — real relay, flood from a single IP via WS, assert rejection status.

**Gate 2 — per-IP rate limit (`connections_rate_limiting_count`)**
- Unit: `request_tracker.rs::tests` — the window, open connections, the localhost exemption, requests behind a proxy, and the reply to a blocked connection.
- Integration: `tests/rate_limit_flood.rs` — a rapid re-dial from one IP, open gossip connections, and requests over one connection.

## 4. Reserved health slots

`RejectingLimitListener::new(tcp, incoming_connections_limit)` allocates
`incoming_connections_limit + RESERVED_HEALTH_SERVICE_CONNECTIONS` (= 10)
permits. The reserved slots are not policy-gated — they exist to keep
`/health` reachable from load-balancer probes even when the relay is at
application-level capacity. This matches Go's
`ReservedHealthServiceConnections = 10` in `network/wsNetwork.go`.

## 5. Findings — is G4 still open?

**No.** Every knob listed in G4 is enforced and tested:

- `incoming_connections_limit` → `RejectingLimitListener` (Gate 1) and `reserve_incoming_connection` (Gate 3, step 2)
- `connections_rate_limiting_count` → `ConnectionTracker` (Gate 2)
- `max_connections_per_ip` → `reserve_incoming_connection` (Gate 3, step 3)

Enforcement paths are invoked from `start_relay_server` (Gates 1 and 2),
`track_request` (Gate 2 on every request) and `validate_incoming_connection`
(Gate 3 on every upgrade). All have unit + integration coverage.

The remaining DoS surface area is peer reputation / ban list
(DOC-23 **G6**), which is deliberately deferred and not in PLAN-33's
scope.

## 6. Follow-ups considered, not shipped

- **Metrics counters for rejections.** Deferred to PLAN-44 (observability).

[PLAN-33 · P2P & Gossip Completion]: ../docs/PHASE6_PROPOSAL.md
[DOC-23 · Gap — Networking & Sync]: ../docs/PHASE6_PROPOSAL.md
