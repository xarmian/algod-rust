#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""A relay stand-in that answers block and tx-sync requests with the array
form of a struct (issue #2698 item 5, from #2609 / #2426).

go-algorand v5.1.1's generated msgp decoders refuse an array where a struct
is expected (`msgp: attempted to decode type "array" with method for "map"`):
the catchup fetcher (`catchup/universalFetcher.go`, `rpcs.EncodedBlockCert`)
and the tx-sync client (`rpcs/httpTxSync.go`, `txSyncResponse`) included.
This proxy sits between a client node and a real relay:

  * a WebSocket upgrade (gossip) is piped to the relay, so the client sees a
    normal peer; in `blocks: array` mode the relay's catchup block responses
    on it (`TS` topics `blockData`, go wsFetcherClient) carry the Block in
    array form, everything else passes byte for byte;
  * `GET /v1/<genesis>/block/<round>` is fetched from the relay and, in
    `blocks: array` mode, its top-level map (`{"block", "cert"}`) is
    re-written as the array of its values, in key order (what go v5.0.5's
    go-codec accepted as the struct);
  * `POST /v1/<genesis>/txsync` is answered by the proxy itself, in
    `txsync: map` mode with the signed transaction file
    `<dir>/txsync.<client ip>.stxn` (else `<dir>/txsync.stxn`, else an empty
    response) as a one-element `txSyncResponse`, in `txsync: array` mode
    with the same transaction in array form; `pass` forwards it;
  * everything else is forwarded unchanged.

The mode is re-read from `<dir>/mode.json` on every request, so a stage
switches it by rewriting the file. Every request is logged to
`<dir>/requests.jsonl` (client address, path, action, status). Standard
library only; the msgpack helpers are unit-tested in
array_form_proxy_test.py.

Usage: array_form_proxy.py --listen 0.0.0.0:4161 --upstream go-node-1:4161 --dir /afp
"""

import argparse
import http.client
import http.server
import json
import os
import re
import socket
import socketserver
import sys
import threading
import time

BLOCK_RE = re.compile(r"^/v1/[^/]+/block/[0-9a-z]+(\?.*)?$")
TXSYNC_RE = re.compile(r"^/v1/[^/]+/txsync(\?.*)?$")
TXSYNC_CONTENT_TYPE = "application/x-algorand-ptx-v1"  # go rpcs/txService.go
DEFAULT_MODE = {"blocks": "pass", "txsync": "pass"}


# -- msgpack: value boundaries only ----------------------------------------

def skip(data, i):
    """Index just past the msgpack value starting at data[i]."""
    b = data[i]
    if b <= 0x7F or b >= 0xE0:  # positive / negative fixint
        return i + 1
    if 0x80 <= b <= 0x8F:
        return _skip_n(data, i + 1, 2 * (b - 0x80))
    if 0x90 <= b <= 0x9F:
        return _skip_n(data, i + 1, b - 0x90)
    if 0xA0 <= b <= 0xBF:
        return i + 1 + (b - 0xA0)
    if b in (0xC0, 0xC2, 0xC3):
        return i + 1
    sized = {0xC4: 1, 0xC5: 2, 0xC6: 4, 0xD9: 1, 0xDA: 2, 0xDB: 4}
    if b in sized:
        w = sized[b]
        n = int.from_bytes(data[i + 1:i + 1 + w], "big")
        return i + 1 + w + n
    ext = {0xC7: 1, 0xC8: 2, 0xC9: 4}
    if b in ext:
        w = ext[b]
        n = int.from_bytes(data[i + 1:i + 1 + w], "big")
        return i + 2 + w + n
    fixed = {0xCA: 4, 0xCB: 8, 0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8, 0xD0: 1, 0xD1: 2, 0xD2: 4, 0xD3: 8,
             0xD4: 2, 0xD5: 3, 0xD6: 5, 0xD7: 9, 0xD8: 17}
    if b in fixed:
        return i + 1 + fixed[b]
    if b in (0xDC, 0xDD):
        w = 2 if b == 0xDC else 4
        return _skip_n(data, i + 1 + w, int.from_bytes(data[i + 1:i + 1 + w], "big"))
    if b in (0xDE, 0xDF):
        w = 2 if b == 0xDE else 4
        return _skip_n(data, i + 1 + w, 2 * int.from_bytes(data[i + 1:i + 1 + w], "big"))
    raise ValueError("invalid msgpack byte 0x{:02x} at {}".format(b, i))


def _skip_n(data, i, n):
    for _ in range(n):
        i = skip(data, i)
    return i


def map_entries(data):
    """[(key bytes, value bytes)] of the msgpack map that is all of `data`."""
    b = data[0]
    if 0x80 <= b <= 0x8F:
        n, i = b - 0x80, 1
    elif b == 0xDE:
        n, i = int.from_bytes(data[1:3], "big"), 3
    elif b == 0xDF:
        n, i = int.from_bytes(data[1:5], "big"), 5
    else:
        raise ValueError("not a msgpack map (first byte 0x{:02x})".format(b))
    out = []
    for _ in range(n):
        k = skip(data, i)
        v = skip(data, k)
        out.append((data[i:k], data[k:v]))
        i = v
    if i != len(data):
        raise ValueError("{} trailing bytes after the map".format(len(data) - i))
    return out


def array_header(n):
    if n < 16:
        return bytes([0x90 + n])
    if n <= 0xFFFF:
        return b"\xdc" + n.to_bytes(2, "big")
    return b"\xdd" + n.to_bytes(4, "big")


def to_array_form(data):
    """The map `data` re-written as the array of its values, in key order."""
    entries = map_entries(data)
    return array_header(len(entries)) + b"".join(v for _, v in entries)


def txsync_body(stxn, array):
    """A one-element `txSyncResponse` holding the signed txn `stxn`."""
    return array_header(1) + (to_array_form(stxn) if array else stxn)


# -- websocket: the catchup block response over gossip ------------------------
#
# A node also fetches catchup blocks from a connected relay over the gossip
# websocket (go `catchup/universalFetcher.go` wsFetcherClient, algod-rust
# GossipBlockSource): the relay answers a `TS` message whose topics carry
# `blockData` (the Block) and `certData`; go re-encodes them as
# `PreEncodedBlockCert` and decodes that with the generated decoder. In
# `blocks: array` mode the relay's `blockData` is rewritten into the array
# form of the Block. Relay-to-client frames are unmasked; a fragmented or
# non-binary frame is passed through untouched.

def uvarint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_uvarint(data, i):
    n = shift = 0
    while True:
        b = data[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, i
        shift += 7
        if shift > 63:
            raise ValueError("uvarint too long")


def decode_topics(data):
    """go `network.UnmarshallTopics`: [(key bytes, value bytes)]."""
    n, i = read_uvarint(data, 0)
    out = []
    for _ in range(n):
        kl, i = read_uvarint(data, i)
        key = data[i:i + kl]
        i += kl
        vl, i = read_uvarint(data, i)
        val = data[i:i + vl]
        i += vl
        if len(key) != kl or len(val) != vl:
            raise ValueError("truncated topics")
        out.append((key, val))
    return out


def encode_topics(topics):
    return uvarint(len(topics)) + b"".join(uvarint(len(k)) + k + uvarint(len(v)) + v for k, v in topics)


def rewrite_block_response(payload):
    """The `TS` message `payload` with its `blockData` in array form, or None
    when it is not a block response."""
    if payload[:2] != b"TS":
        return None
    try:
        topics = decode_topics(payload[2:])
    except (ValueError, IndexError):
        return None
    if not any(k == b"blockData" for k, _ in topics):
        return None
    try:
        topics = [(k, to_array_form(v) if k == b"blockData" else v) for k, v in topics]
    except (ValueError, IndexError):
        return None
    return b"TS" + encode_topics(topics)


def ws_frame(opcode, payload, fin=True):
    """An unmasked (server-to-client) websocket frame."""
    head = bytes([(0x80 if fin else 0) | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([n])
    elif n <= 0xFFFF:
        head += bytes([126]) + n.to_bytes(2, "big")
    else:
        head += bytes([127]) + n.to_bytes(8, "big")
    return head + payload


class WsRelay:
    """Relay-to-client byte stream: the HTTP 101 head passes through, then
    each complete frame, rewritten when `rewrite_on()` and it is a block
    response (`on_rewrite()` is called for each)."""

    def __init__(self, rewrite_on, on_rewrite=lambda: None):
        self.buf = b""
        self.head_done = False
        self.rewrite_on = rewrite_on
        self.on_rewrite = on_rewrite

    def feed(self, chunk):
        self.buf += chunk
        out = b""
        if not self.head_done:
            end = self.buf.find(b"\r\n\r\n")
            if end < 0:
                return out
            out, self.buf, self.head_done = self.buf[:end + 4], self.buf[end + 4:], True
        while len(self.buf) >= 2:
            b0, b1 = self.buf[0], self.buf[1]
            n, i = b1 & 0x7F, 2
            if n == 126:
                if len(self.buf) < 4:
                    break
                n, i = int.from_bytes(self.buf[2:4], "big"), 4
            elif n == 127:
                if len(self.buf) < 10:
                    break
                n, i = int.from_bytes(self.buf[2:10], "big"), 10
            if b1 & 0x80:
                i += 4  # masked (not expected from a relay): passed through as is
            if len(self.buf) < i + n:
                break
            frame, self.buf = self.buf[:i + n], self.buf[i + n:]
            fin, opcode, masked = b0 & 0x80, b0 & 0x0F, b1 & 0x80
            if fin and opcode == 2 and not masked and frame[i:i + 2] == b"TS" and self.rewrite_on():
                new = rewrite_block_response(frame[i:])
                if new is not None:
                    self.on_rewrite()
                    frame = ws_frame(2, new)
            out += frame
        return out


def read_mode(directory):
    try:
        with open(os.path.join(directory, "mode.json"), encoding="utf-8") as f:
            mode = dict(DEFAULT_MODE, **json.load(f))
    except (OSError, ValueError):
        mode = dict(DEFAULT_MODE)
    return mode


# -- the proxy ---------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream = ("127.0.0.1", 4161)
    directory = "."
    log_lock = threading.Lock()

    def log_message(self, fmt, *args):  # quiet: requests.jsonl is the log
        pass

    def record(self, action, status, nbytes=0, extra=None):
        rec = {"t": time.time(), "client": self.client_address[0], "method": self.command, "path": self.path,
               "action": action, "status": status, "bytes": nbytes}
        if extra:
            rec.update(extra)
        with self.log_lock:
            with open(os.path.join(self.directory, "requests.jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else None

    def upstream_conn(self):
        conn = getattr(self, "_up", None)
        if conn is None:
            conn = http.client.HTTPConnection(*self.upstream, timeout=60)
            self._up = conn
        return conn

    def forward(self):
        """(status, headers, body) of the same request sent to the relay."""
        body = self.body()
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("connection", "keep-alive")}
        for attempt in range(2):
            conn = self.upstream_conn()
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                return resp.status, resp.getheaders(), resp.read()
            except (http.client.HTTPException, OSError):
                conn.close()
                self._up = None
                if attempt:
                    raise
        raise RuntimeError("unreachable")

    def reply(self, status, headers, payload):
        self.send_response(status)
        for k, v in headers:
            if k.lower() not in ("content-length", "transfer-encoding", "connection", "keep-alive"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def websocket(self):
        """Pipe an upgrade to the relay byte for byte."""
        up = socket.create_connection(self.upstream, timeout=30)
        up.settimeout(None)
        head = "{} {} {}\r\n".format(self.command, self.path, self.request_version)
        head += "".join("{}: {}\r\n".format(k, v) for k, v in self.headers.items()) + "\r\n"
        up.sendall(head.encode("latin-1"))
        self.record("websocket", 0)
        self.close_connection = True

        def pump_up():
            try:
                while True:
                    chunk = self.rfile.read1(65536)
                    if not chunk:
                        break
                    up.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    up.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=pump_up, daemon=True)
        t.start()
        relay = WsRelay(lambda: read_mode(self.directory)["blocks"] == "array",
                        lambda: self.record("ws-block-array", 0))
        try:
            while True:
                chunk = up.recv(65536)
                if not chunk:
                    break
                out = relay.feed(chunk)
                if out:
                    self.connection.sendall(out)
        except OSError:
            pass
        finally:
            up.close()

    def handle_any(self):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket()
        mode = read_mode(self.directory)
        if TXSYNC_RE.match(self.path) and mode["txsync"] in ("map", "array"):
            self.body()
            try:
                stxn = None
                for name in ("txsync.{}.stxn".format(self.client_address[0]), "txsync.stxn"):
                    path = os.path.join(self.directory, name)
                    if os.path.exists(path):
                        with open(path, "rb") as f:
                            stxn = f.read()
                        break
                payload = array_header(0) if stxn is None else txsync_body(stxn, mode["txsync"] == "array")
            except (OSError, ValueError) as e:
                self.record("txsync-error", 500, extra={"error": str(e)})
                return self.reply(500, [], b"")
            self.record("txsync-" + mode["txsync"], 200, len(payload))
            return self.reply(200, [("Content-Type", TXSYNC_CONTENT_TYPE)], payload)
        try:
            status, headers, payload = self.forward()
        except (http.client.HTTPException, OSError) as e:
            self.record("upstream-error", 502, extra={"error": str(e)})
            return self.reply(502, [], b"")
        action = "pass"
        if BLOCK_RE.match(self.path) and status == 200 and mode["blocks"] == "array":
            try:
                payload = to_array_form(payload)
                action = "block-array"
            except (ValueError, IndexError) as e:
                action = "block-unparsed"
                self.record(action, status, len(payload), {"error": str(e)})
                return self.reply(status, headers, payload)
        elif BLOCK_RE.match(self.path):
            action = "block-pass"
        self.record(action, status, len(payload))
        return self.reply(status, headers, payload)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = handle_any


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", default="0.0.0.0:4161")
    ap.add_argument("--upstream", required=True, help="host:port of the real relay")
    ap.add_argument("--dir", required=True, help="mode.json, txsync.stxn, requests.jsonl")
    a = ap.parse_args(argv)
    host, port = a.listen.rsplit(":", 1)
    uh, up = a.upstream.rsplit(":", 1)
    Handler.upstream = (uh, int(up))
    Handler.directory = a.dir
    os.makedirs(a.dir, exist_ok=True)
    srv = Server((host, int(port)), Handler)
    print("array-form proxy on {} -> {}".format(a.listen, a.upstream), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
