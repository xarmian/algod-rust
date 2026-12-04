#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for array_form_proxy.py (issue #2698 item 5). No cluster needed:
the end-to-end cases run the proxy against an in-process fake relay.

    python3 ops/mixed-cluster/scripts/array_form_proxy_test.py
"""
import http.client
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import array_form_proxy as afp  # noqa: E402
import phase26_probes as p26  # noqa: E402

BLOCK_CERT = p26.enc({"block": {"rnd": 7, "gh": bytes(32)}, "cert": {"rnd": 7, "prop": {"dig": bytes(32)}}})
STXN = p26.enc({"sig": bytes([1]) * 64, "txn": {"amt": 5, "fee": 1000, "fv": 1, "lv": 9, "type": "pay"}})


class Msgpack(unittest.TestCase):
    def test_skip_covers_every_shape(self):
        samples = [
            b"\x05", b"\xff", b"\xc0", b"\xc3", b"\xcc\x80", b"\xcd\x01\x00", b"\xce" + bytes(4), b"\xcf" + bytes(8),
            b"\xd0\x80", b"\xd1" + bytes(2), b"\xd2" + bytes(4), b"\xd3" + bytes(8), b"\xca" + bytes(4),
            b"\xcb" + bytes(8), b"\xa3abc", b"\xd9\x02ab", b"\xda\x00\x01a", b"\xdb\x00\x00\x00\x01a",
            b"\xc4\x02ab", b"\xc5\x00\x01a", b"\xc6\x00\x00\x00\x01a", b"\x92\x01\x02", b"\xdc\x00\x01\x01",
            b"\xdd\x00\x00\x00\x01\x01", b"\x81\x01\x02", b"\xde\x00\x01\x01\x02", b"\xdf\x00\x00\x00\x01\x01\x02",
            b"\xd4\x01\x02", b"\xd5\x01" + bytes(2), b"\xd6\x01" + bytes(4), b"\xd7\x01" + bytes(8),
            b"\xd8\x01" + bytes(16), b"\xc7\x01\x05a", b"\xc8\x00\x01\x05a", b"\xc9\x00\x00\x00\x01\x05a",
        ]
        for s in samples:
            self.assertEqual(afp.skip(s + b"\x00", 0), len(s), s)
        with self.assertRaises(ValueError):
            afp.skip(b"\xc1", 0)

    def test_array_form_is_the_values_in_key_order(self):
        arr = afp.to_array_form(BLOCK_CERT)
        self.assertEqual(arr[0], 0x92)
        block = p26.enc({"rnd": 7, "gh": bytes(32)})
        cert = p26.enc({"rnd": 7, "prop": {"dig": bytes(32)}})
        self.assertEqual(arr, b"\x92" + block + cert)  # keys sort "block" < "cert"
        self.assertEqual(afp.to_array_form(b"\x81\xa1x\x01"), b"\x91\x01")

    def test_only_a_whole_map_is_rewritten(self):
        for bad in (b"\x92\x01\x02", b"", b"\x81\xa1x\x01\x00", b"\x82\xa1x\x01"):
            with self.assertRaises((ValueError, IndexError)):
                afp.to_array_form(bad)

    def test_long_headers(self):
        self.assertEqual(afp.array_header(15), b"\x9f")
        self.assertEqual(afp.array_header(16), b"\xdc\x00\x10")
        self.assertEqual(afp.array_header(70000), b"\xdd\x00\x01\x11\x70")
        big = b"\xde\x00\x10" + b"".join(p26.enc("k%02d" % i) + b"\x01" for i in range(16))
        self.assertEqual(afp.to_array_form(big), b"\xdc\x00\x10" + b"\x01" * 16)

    def test_txsync_bodies(self):
        self.assertEqual(afp.txsync_body(STXN, False), b"\x91" + STXN)
        arr = afp.txsync_body(STXN, True)
        self.assertEqual(arr[:2], b"\x91\x92")  # [ [sig, txn] ]
        self.assertTrue(arr.endswith(p26.enc({"amt": 5, "fee": 1000, "fv": 1, "lv": 9, "type": "pay"})))

    def test_mode_defaults_to_pass(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(afp.read_mode(d), afp.DEFAULT_MODE)
            with open(os.path.join(d, "mode.json"), "w") as f:
                json.dump({"blocks": "array"}, f)
            self.assertEqual(afp.read_mode(d), {"blocks": "array", "txsync": "pass"})


BLOCK = p26.enc({"rnd": 7, "gh": bytes(32)})
CERT = p26.enc({"rnd": 7})


def block_response():
    """A relay's `TS` answer to a catchup block request (go topicBlockBytes
    plus the request hash network.Respond adds)."""
    return b"TS" + afp.encode_topics([(b"blockData", BLOCK), (b"certData", CERT), (b"RequestHash", bytes(32))])


class Websocket(unittest.TestCase):
    def test_uvarint_round_trip(self):
        for n in (0, 1, 127, 128, 300, 1 << 40):
            self.assertEqual(afp.read_uvarint(afp.uvarint(n), 0), (n, len(afp.uvarint(n))))

    def test_topics_round_trip(self):
        t = [(b"a", b""), (b"blockData", BLOCK)]
        self.assertEqual(afp.decode_topics(afp.encode_topics(t)), t)
        with self.assertRaises((ValueError, IndexError)):
            afp.decode_topics(afp.encode_topics(t)[:-1])

    def test_block_response_rewritten_other_messages_not(self):
        new = afp.rewrite_block_response(block_response())
        topics = dict(afp.decode_topics(new[2:]))
        self.assertEqual(topics[b"blockData"], afp.to_array_form(BLOCK))
        self.assertEqual(topics[b"certData"], CERT)
        self.assertIsNone(afp.rewrite_block_response(b"AV" + BLOCK))
        self.assertIsNone(afp.rewrite_block_response(b"TS" + afp.encode_topics([(b"latest", bytes(8))])))

    def test_frame_lengths(self):
        for n in (0, 125, 126, 65535, 65536):
            f = afp.ws_frame(2, bytes(n))
            self.assertEqual(f[0], 0x82)
            self.assertEqual(len(f) - n, 2 if n < 126 else 4 if n <= 65535 else 10)

    def test_relay_rewrites_split_frames_after_the_head(self):
        rewrites = []
        relay = afp.WsRelay(lambda: True, lambda: rewrites.append(1))
        head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
        vote = afp.ws_frame(2, b"AV" + bytes(300))
        resp = afp.ws_frame(2, block_response())
        ping = afp.ws_frame(9, b"")
        stream = head + vote + resp + ping
        out = b"".join(relay.feed(stream[i:i + 7]) for i in range(0, len(stream), 7))
        want = head + vote + afp.ws_frame(2, afp.rewrite_block_response(block_response())) + ping
        self.assertEqual(out, want)
        self.assertEqual(rewrites, [1])

    def test_relay_passes_everything_when_off(self):
        relay = afp.WsRelay(lambda: False)
        stream = b"HTTP/1.1 101 x\r\n\r\n" + afp.ws_frame(2, block_response())
        self.assertEqual(relay.feed(stream), stream)

    def test_fragmented_frames_pass(self):
        relay = afp.WsRelay(lambda: True)
        frag = afp.ws_frame(2, block_response(), fin=False)
        stream = b"HTTP/1.1 101 x\r\n\r\n" + frag
        self.assertEqual(relay.feed(stream), stream)


CRLF2 = bytes([13, 10, 13, 10])
UPGRADE = (b"GET /v1/net/gossip HTTP/1.1" + CRLF2[:2] + b"Host: x" + CRLF2[:2] + b"Upgrade: websocket"
           + CRLF2[:2] + b"Connection: Upgrade" + CRLF2)


class FakeRelay(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self.connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            data = self.rfile.read1(100)
            # a block response and an echo, as websocket frames
            self.connection.sendall(afp.ws_frame(2, block_response()) + afp.ws_frame(2, b"echo:" + data))
            self.close_connection = True
            return
        if "/block/" in self.path:
            payload = BLOCK_CERT
        else:
            payload = b"other"
        self.send_response(200)
        self.send_header("Content-Type", "application/x-algorand-block-v1")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        payload = b"\x90"
        self.send_response(200)
        self.send_header("Content-Type", afp.TXSYNC_CONTENT_TYPE)
        self.send_header("Content-Length", "1")
        self.end_headers()
        self.wfile.write(payload)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.relay = afp.Server(("127.0.0.1", 0), FakeRelay)
        threading.Thread(target=self.relay.serve_forever, daemon=True).start()

        class H(afp.Handler):
            upstream = self.relay.server_address
            directory = self.dir
        self.proxy = afp.Server(("127.0.0.1", 0), H)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        with open(os.path.join(self.dir, "txsync.stxn"), "wb") as f:
            f.write(STXN)

    def tearDown(self):
        self.proxy.shutdown()
        self.relay.shutdown()
        self.proxy.server_close()
        self.relay.server_close()

    def mode(self, **m):
        with open(os.path.join(self.dir, "mode.json"), "w") as f:
            json.dump(m, f)

    def get(self, path, method="GET", conn=None):
        c = conn or http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        c.request(method, path, body=b"bf=x" if method == "POST" else None)
        r = c.getresponse()
        out = r.status, r.getheader("Content-Type"), r.read()
        if conn is None:
            c.close()
        return out

    def log(self):
        with open(os.path.join(self.dir, "requests.jsonl")) as f:
            return [json.loads(x) for x in f]

    def test_pass_mode_is_transparent(self):
        self.assertEqual(self.get("/v1/net/block/7")[2], BLOCK_CERT)
        self.assertEqual(self.get("/v1/net/txsync", "POST")[2], b"\x90")
        self.assertEqual(self.get("/v1/net/other")[2], b"other")
        self.assertEqual([r["action"] for r in self.log()], ["block-pass", "pass", "pass"])

    def test_array_mode_rewrites_blocks_on_a_kept_alive_connection(self):
        self.mode(blocks="array")
        c = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        for _ in range(3):
            status, ctype, body = self.get("/v1/net/block/7", conn=c)
            self.assertEqual((status, ctype), (200, "application/x-algorand-block-v1"))
            self.assertEqual(body, afp.to_array_form(BLOCK_CERT))
        self.assertEqual(self.get("/v1/net/other")[2], b"other")
        self.assertEqual([r["action"] for r in self.log()], ["block-array"] * 3 + ["pass"])

    def test_txsync_is_answered_by_the_proxy(self):
        self.mode(txsync="map")
        self.assertEqual(self.get("/v1/net/txsync", "POST"), (200, afp.TXSYNC_CONTENT_TYPE, b"\x91" + STXN))
        self.mode(txsync="array")
        self.assertEqual(self.get("/v1/net/txsync", "POST")[2], afp.txsync_body(STXN, True))
        self.assertEqual([r["action"] for r in self.log()], ["txsync-map", "txsync-array"])

    def test_txsync_file_per_client_and_empty_without_one(self):
        os.remove(os.path.join(self.dir, "txsync.stxn"))
        self.mode(txsync="map")
        self.assertEqual(self.get("/v1/net/txsync", "POST")[2], b"\x90")
        other = p26.enc({"sig": bytes([2]) * 64, "txn": {"type": "pay"}})
        with open(os.path.join(self.dir, "txsync.127.0.0.1.stxn"), "wb") as f:
            f.write(other)
        self.assertEqual(self.get("/v1/net/txsync", "POST")[2], b"\x91" + other)

    def test_websocket_is_piped(self):
        s = socket.create_connection(self.proxy.server_address, timeout=10)
        s.sendall(b"GET /v1/net/gossip HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        got = b""
        while b"\r\n\r\n" not in got:
            got += s.recv(100)
        self.assertTrue(got.startswith(b"HTTP/1.1 101"))
        s.sendall(b"ping")
        rest = got.split(b"\r\n\r\n", 1)[1]
        want = afp.ws_frame(2, block_response()) + afp.ws_frame(2, b"echo:ping")
        while len(rest) < len(want):
            rest += s.recv(100)
        self.assertEqual(rest, want)
        s.close()

    def test_websocket_block_response_in_array_mode(self):
        self.mode(blocks="array")
        s = socket.create_connection(self.proxy.server_address, timeout=10)
        s.sendall(UPGRADE)
        got = b""
        while CRLF2 not in got:
            got += s.recv(100)
        s.sendall(b"ping")
        rest = got.split(CRLF2, 1)[1]
        want = afp.ws_frame(2, afp.rewrite_block_response(block_response())) + afp.ws_frame(2, b"echo:ping")
        while len(rest) < len(want):
            rest += s.recv(100)
        self.assertEqual(rest, want)
        self.assertEqual([r["action"] for r in self.log()], ["websocket", "ws-block-array"])
        s.close()


if __name__ == "__main__":
    unittest.main()
