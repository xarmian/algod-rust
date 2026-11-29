#!/usr/bin/env python3

# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

"""Which catchpoint label does a relay's ledger file for a round carry?

Issue #2592: the aramidmain relays do not agree. For the same round the two
SRV relays (`de-k4-s1`, `fi-k1-s3`) serve different catchpoint files, each
internally consistent (go's `catchpointdump` computes the label the file
declares), and the REST gateway announces the label of only one of them in
`/v2/status` `last-catchpoint`. A soak whose `--catchup-peer` is the relay with
the other file fails its fast catchup with `catchpoint hash mismatch`, six
nightlies in a row, through no fault of the node.

The relay's file starts with a `content.msgpack` tar member (the
`CatchpointFileHeader`) holding the file's own `catchpoint` label, so the first
few KB of the transfer say which label the file carries. The relay streams the
whole file whatever the request (Range is ignored), so this reads only the
head and closes the connection.

Library: `file_label(head_bytes)`, `labels_match(a, b)`.
CLI: `catchpoint_label.py probe <relay-url> <genesis-id> <expected-label>`
exits 0 when the relay's file carries `expected-label`, 1 when it carries a
different one (prints it), 2 when no label could be read.
"""

import io
import os
import string
import sys
import tarfile
import urllib.request
import zlib

# The header member is a few hundred bytes; 16 KiB is far more than enough
# and still a negligible transfer.
HEAD_BYTES = 16 * 1024
HEADER_MEMBER = "content.msgpack"
KEY = b"\xaacatchpoint"  # msgpack fixstr(10) "catchpoint"


def base36(n: int) -> str:
    digits = string.digits + string.ascii_lowercase
    out = []
    while n:
        out.append(digits[n % 36])
        n //= 36
    return "".join(reversed(out)) or "0"


def _str_after_key(data: bytes):
    """The msgpack string that follows the `catchpoint` map key, or None."""
    i = data.find(KEY)
    if i < 0:
        return None
    i += len(KEY)
    if i >= len(data):
        return None
    tag = data[i]
    if 0xA0 <= tag <= 0xBF:  # fixstr
        start, n = i + 1, tag & 0x1F
    elif tag == 0xD9 and i + 1 < len(data):  # str8
        start, n = i + 2, data[i + 1]
    else:
        return None
    raw = data[start : start + n]
    if len(raw) != n:
        return None
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return None


def file_label(head: bytes):
    """The label declared by a catchpoint file whose first bytes are `head`.

    Accepts a plain tar (what the relays serve) or a gzipped one. A truncated
    tail is fine as long as the header member is whole. None if unreadable.
    """
    if head[:2] == b"\x1f\x8b":
        try:
            head = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(head)
        except zlib.error:
            return None
    try:
        with tarfile.open(fileobj=io.BytesIO(head), mode="r:") as tar:
            for member in tar:
                if os.path.basename(member.name) != HEADER_MEMBER:
                    return None
                handle = tar.extractfile(member)
                return _str_after_key(handle.read()) if handle else None
    except (tarfile.TarError, EOFError, OSError):
        return None
    return None


def labels_match(a: str, b: str) -> bool:
    """Same `<round>#<hash>` label, ignoring surrounding whitespace."""
    return bool(a) and bool(b) and a.strip() == b.strip()


def fetch_head(relay_url: str, genesis_id: str, round_: int, timeout: float = 15.0) -> bytes:
    url = f"{relay_url.rstrip('/')}/v1/{genesis_id}/ledger/{base36(round_)}"
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read(HEAD_BYTES)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 4 or argv[0] != "probe":
        print(__doc__, file=sys.stderr)
        return 2
    _, relay, genesis_id, expected = argv
    try:
        round_ = int(expected.split("#", 1)[0])
        label = file_label(fetch_head(relay, genesis_id, round_))
    except Exception as e:  # network, HTTP status, bad label: all "unreadable"
        print(f"could not read the catchpoint file header from {relay}: {e}", file=sys.stderr)
        return 2
    if label is None:
        print(f"no catchpoint label in the file head from {relay}", file=sys.stderr)
        return 2
    print(label)
    return 0 if labels_match(label, expected) else 1


if __name__ == "__main__":
    sys.exit(main())
