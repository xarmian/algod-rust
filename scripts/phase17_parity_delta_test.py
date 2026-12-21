#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Unit tests for phase17_parity_delta.py's Rust-test link check (issue #2678)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phase17_parity_delta as m  # noqa: E402

GO = "[TestX](https://github.com/algorand/go-algorand/blob/v5.1.1-stable/a/x_test.go#L1)"

RUST_SRC = """
fn helper() {}
#[test]
fn real_test_name() {}
mod interop_fixtures {}
sig_verify_test!(macro_made_test, 1);
"""


class LinkCheck(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name).resolve()
        self.saved_root = m.REPO_ROOT
        m.REPO_ROOT = self.root
        (self.root / "docs" / "phase17").mkdir(parents=True)
        (self.root / "crates" / "c" / "src").mkdir(parents=True)
        (self.root / "crates" / "c" / "tests").mkdir(parents=True)
        (self.root / "crates" / "c" / "src" / "lib.rs").write_text(RUST_SRC, encoding="utf-8")
        (self.root / "crates" / "c" / "tests" / "whole_binary.rs").write_text("", encoding="utf-8")

    def tearDown(self):
        m.REPO_ROOT = self.saved_root
        self.dir.cleanup()

    def check(self, cell, status="matched-1:1"):
        p = self.root / "docs" / "phase17" / "parity_x.md"
        p.write_text(f"| {GO} | {cell} | {status} | note [dead](../../nope.rs) |\n", encoding="utf-8")
        return m.check_rust_test_links([p])

    def test_existing_tests_pass(self):
        lib = "../../crates/c/src/lib.rs"
        self.assertEqual(self.check(f"[real_test_name]({lib}#L4)"), [])
        self.assertEqual(self.check(f"[`real_test_name`]({lib})"), [])
        self.assertEqual(self.check(f"[lib::real_test_name()]({lib})"), [])
        self.assertEqual(self.check(f"[real_test_name / interop_fixtures, macro_made_test]({lib})"), [])
        self.assertEqual(self.check("[whole_binary](../../crates/c/tests/whole_binary.rs)"), [])
        # Prose link text names no test; only the file must exist.
        self.assertEqual(self.check(f"[the lib]({lib})"), [])
        # Links in the notes cell are not checked.
        self.assertEqual(self.check(f"[real_test_name]({lib})"), [])
        self.assertEqual(
            self.check("[real_test_name](https://github.com/xarmian/algod-rust/blob/main/crates/c/src/lib.rs)"), []
        )

    def test_missing_function_fails(self):
        f = self.check("[gone_test](../../crates/c/src/lib.rs#L9)")
        self.assertEqual(len(f), 1)
        self.assertIn("no test `gone_test` in crates/c/src/lib.rs", f[0])
        # A helper that is not the named test does not count, nor does a
        # prefix of a longer name.
        self.assertEqual(len(self.check("[real_test](../../crates/c/src/lib.rs)")), 1)
        # A lone identifier without `_` is still a test name.
        self.assertEqual(self.check("[helper](../../crates/c/src/lib.rs)"), [])
        self.assertEqual(len(self.check("[basics](../../crates/c/src/lib.rs)")), 1)
        # One good and one bad name in the same link.
        f = self.check("[real_test_name / moved_elsewhere](../../crates/c/src/lib.rs)")
        self.assertEqual(len(f), 1)
        self.assertIn("moved_elsewhere", f[0])

    def test_missing_file_fails(self):
        f = self.check("[real_test_name](../../crates/c/src/ops/lib.rs#L1)")
        self.assertEqual(len(f), 1)
        self.assertIn("linked file does not exist", f[0])
        f = self.check("[x_y](https://github.com/xarmian/algod-rust/blob/main/crates/c/src/gone.rs)")
        self.assertIn("linked file does not exist", f[0])

    def test_outside_repo_fails(self):
        f = self.check("[real_test_name](../../../outside.rs)")
        self.assertIn("outside the repository", f[0])

    def test_rust_tests_cell(self):
        line = f"| {GO} | [a_b](x.rs) | matched-1:1 | [c_d](y.rs) |"
        self.assertEqual(m.rust_tests_cell(line).strip(), "[a_b](x.rs)")


class PendingRatchet(unittest.TestCase):
    """`check --allow-pending` (issue #2799): the upgrade's `unclassified` ratchet."""

    def row(self, name, status):
        p = m.PHASE17_DIR / "parity_x.md"
        return m.Row(p, 1, name, "v", "a/x_test.go", 1, status)

    def test_allow_accepts_exactly_the_listed_rows(self):
        rows = [self.row("TestA", "unclassified"), self.row("TestB", "matched-1:1")]
        self.assertEqual(m.pending_failures(rows, [("parity_x.md", "TestA", "#1")], True), [])

    def test_allow_rejects_unlisted_unclassified_row(self):
        rows = [self.row("TestA", "unclassified"), self.row("TestC", "unclassified")]
        f = m.pending_failures(rows, [("parity_x.md", "TestA", "#1")], True)
        self.assertEqual(len(f), 1)
        self.assertIn("TestC", f[0])
        self.assertIn("not in", f[0])

    def test_allow_rejects_listed_row_that_was_classified(self):
        rows = [self.row("TestA", "matched-1:1")]
        f = m.pending_failures(rows, [("parity_x.md", "TestA", "#1")], True)
        self.assertEqual(len(f), 1)
        self.assertIn("no longer `unclassified`", f[0])

    def test_allow_rejects_same_name_in_another_area_file(self):
        rows = [self.row("TestA", "unclassified")]
        f = m.pending_failures(rows, [("parity_y.md", "TestA", "#1")], True)
        self.assertEqual(len(f), 2)

    def test_allow_rejects_duplicate_line(self):
        rows = [self.row("TestA", "unclassified")]
        pending = [("parity_x.md", "TestA", "#1"), ("parity_x.md", "TestA", "#2")]
        self.assertTrue(any("twice" in x for x in m.pending_failures(rows, pending, True)))

    def test_close_out_gate_rejects_any_unclassified_and_a_nonempty_list(self):
        rows = [self.row("TestA", "unclassified")]
        f = m.pending_failures(rows, [("parity_x.md", "TestA", "#1")], False)
        self.assertEqual(len(f), 2)
        self.assertIn("must be 0", f[0])
        self.assertIn("empty and delete it", f[1])

    def test_close_out_gate_passes_when_clean(self):
        self.assertEqual(m.pending_failures([self.row("TestA", "matched-1:1")], [], False), [])

    def test_read_pending_skips_comments_and_rejects_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "p.tsv"
            p.write_text("# c\n\nparity_x.md\tTestA\t#1\n", encoding="utf-8")
            self.assertEqual(m.read_pending(p), [("parity_x.md", "TestA", "#1")])
            self.assertEqual(m.read_pending(Path(d) / "absent.tsv"), [])
            p.write_text("parity_x.md TestA\n", encoding="utf-8")
            saved = m.REPO_ROOT
            m.REPO_ROOT = Path(d)
            try:
                with self.assertRaises(SystemExit):
                    m.read_pending(p)
            finally:
                m.REPO_ROOT = saved


if __name__ == "__main__":
    unittest.main()
