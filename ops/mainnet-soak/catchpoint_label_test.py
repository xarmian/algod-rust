# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Tests of `catchpoint_label.py` (issue #2592) and of its wiring in the soak
workflow's relay discovery."""
import contextlib
import io
import os
import tarfile
import unittest

import catchpoint_label as cl

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOW = os.path.join(HERE, "..", "..", ".github", "workflows", "network-node-soak.yml")

# The two aramidmain SRV relays' files for round 23454000 (fetched 2026-11-29)
# carry these different labels; the REST gateway announced the first.
LABEL_FI = "23454000#S4RPLO7DQNK3SNMIRAV23B5VXDVL6FZPIUYQ24VLAJFFMGTIYSBQ"
LABEL_DE = "23454000#CYAWXB2PZLDIWH6I6LDQLIBUOP4VHTG2NUH5VJWLIPJ2GXHLRCAA"


def content(label: str) -> bytes:
    raw = label.encode()
    return b"\x8b\xa7version\x08\xaacatchpoint\xd9" + bytes([len(raw)]) + raw + b"\xabchunksCount\x03"


def tar_of(members, gz=False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w:") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class FileLabelTest(unittest.TestCase):
    def test_reads_the_label_of_a_plain_tar(self):
        self.assertEqual(cl.file_label(tar_of([("content.msgpack", content(LABEL_FI))])), LABEL_FI)

    def test_two_relays_files_are_told_apart(self):
        a = cl.file_label(tar_of([("content.msgpack", content(LABEL_FI))]))
        b = cl.file_label(tar_of([("content.msgpack", content(LABEL_DE))]))
        self.assertFalse(cl.labels_match(a, b))
        self.assertTrue(cl.labels_match(a, LABEL_FI + "\n"))

    def test_reads_the_label_of_a_gzipped_tar(self):
        self.assertEqual(
            cl.file_label(tar_of([("content.msgpack", content(LABEL_DE))], gz=True)), LABEL_DE
        )

    def test_a_truncated_transfer_still_yields_the_label(self):
        full = tar_of(
            [("content.msgpack", content(LABEL_FI)), ("balances.1.msgpack", b"x" * 100000)]
        )
        self.assertEqual(cl.file_label(full[:4096]), LABEL_FI)

    def test_garbage_and_foreign_members_yield_none(self):
        self.assertIsNone(cl.file_label(b""))
        self.assertIsNone(cl.file_label(b"404 page not found\n"))
        self.assertIsNone(cl.file_label(tar_of([("other.msgpack", content(LABEL_FI))])))
        self.assertIsNone(cl.file_label(tar_of([("content.msgpack", b"\x80")])))

    def test_base36_matches_go(self):
        self.assertEqual(cl.base36(0), "0")
        self.assertEqual(cl.base36(35), "z")
        self.assertEqual(cl.base36(36), "10")
        self.assertEqual(int(cl.base36(23454000), 36), 23454000)

    def test_a_dot_slash_member_name_is_accepted(self):
        self.assertEqual(cl.file_label(tar_of([("./content.msgpack", content(LABEL_FI))])), LABEL_FI)

    def test_an_empty_label_never_matches(self):
        self.assertFalse(cl.labels_match("", ""))


class ProbeCliTest(unittest.TestCase):
    """Exit codes of `probe`: 0 match, 1 other label, 2 unreadable."""

    def run_probe(self, head):
        real = cl.fetch_head

        def fake(relay, genesis, rnd, timeout=15.0):
            if isinstance(head, Exception):
                raise head
            return head

        cl.fetch_head = fake
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                io.StringIO()
            ):
                return cl.main(["probe", "http://relay", "aramidmain-v1.0", LABEL_FI])
        finally:
            cl.fetch_head = real

    def test_exit_codes(self):
        self.assertEqual(self.run_probe(tar_of([("content.msgpack", content(LABEL_FI))])), 0)
        self.assertEqual(self.run_probe(tar_of([("content.msgpack", content(LABEL_DE))])), 1)
        self.assertEqual(self.run_probe(b"not a tar"), 2)
        self.assertEqual(self.run_probe(OSError("connection refused")), 2)


class RelayDiscoveryWiringTest(unittest.TestCase):
    def test_a_relay_is_accepted_only_if_its_file_carries_the_announced_label(self):
        with open(WORKFLOW, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("catchpoint_label.py probe", text)
        self.assertIn("catchpoint file label", text)
        # the step runs under `bash -e`: the probe's non-zero exit must be
        # captured, not left to end the step before the next relay is tried
        self.assertRegex(text, r'catchpoint_label\.py probe [^\n]*\)" \|\| LABEL_RC=\$\?')


if __name__ == "__main__":
    unittest.main()
