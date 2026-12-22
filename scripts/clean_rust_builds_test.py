#!/usr/bin/env python3
#
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Tests of clean_rust_builds.sh. Run: python3 scripts/clean_rust_builds_test.py"""

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "clean_rust_builds.sh"
HOUR = 3600


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   cwd=cwd, check=True, capture_output=True)


def age(path, hours):
    t = time.time() - hours * HOUR
    for root, dirs, files in os.walk(path, topdown=False):
        for n in files + dirs:
            os.utime(os.path.join(root, n), (t, t))
    os.utime(path, (t, t))


class CleanRustBuilds(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        git(self.root, "init", "-q", "--bare", "-b", "main", "origin.git")
        git(self.root, "clone", "-q", "origin.git", "repo")
        self.repo = self.root / "repo"
        git(self.repo, "checkout", "-q", "-B", "main")
        (self.repo / ".gitignore").write_text("target/\n")
        (self.repo / "a").write_text("1\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "init")
        git(self.repo, "push", "-q", "origin", "main")

    def build(self, path, hours, mb=0):
        path.mkdir(parents=True)
        (path / ".rustc_info.json").write_text("{}")
        (path / "x.rlib").write_bytes(os.urandom(mb << 20))
        age(path, hours)
        return path

    def worktree(self, name, hours=24 * 30, commit=False):
        w = self.root / name
        git(self.repo, "worktree", "add", "-q", "-b", name, str(w))
        if commit:
            (w / "a").write_text("2\n")
            git(w, "commit", "-qam", "change")
        age(self.repo / ".git" / "worktrees" / name, hours)
        return w

    def run_script(self, *args):
        r = subprocess.run(["bash", str(SCRIPT), "--repo", str(self.repo), *args],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_idle_build_is_deleted_and_recent_one_kept(self):
        old = self.build(self.root / "target-old", 30)
        new = self.build(self.root / "target-new", 5)
        self.run_script()
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())

    def test_directory_that_is_not_a_cargo_build_is_kept(self):
        other = self.root / "target-other"
        other.mkdir()
        (other / "data").write_text("x")
        age(other, 999)
        self.run_script()
        self.assertTrue(other.exists())

    def test_cap_deletes_longest_idle_first_and_never_an_active_build(self):
        a = self.build(self.root / "target-a", 13, mb=2)
        b = self.build(self.root / "target-b", 3, mb=2)
        c = self.build(self.root / "target-c", 1, mb=2)
        out = self.run_script("--max-gb", "0")
        self.assertLess(out.index("target-a"), out.index("target-b"))
        self.assertFalse(a.exists() or b.exists())
        self.assertTrue(c.exists())
        self.assertIn("WARNING: over the cap", out)

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "needs Linux /proc")
    def test_build_used_by_a_process_is_kept(self):
        t = self.build(self.root / "target-run", 99)
        with open(t / "x.rlib", "rb"):
            out = self.run_script()
        self.assertTrue(t.exists())
        self.assertIn("used by a running process", out)

    def test_merged_worktree_is_removed_and_its_branch_kept(self):
        w = self.worktree("done")
        self.run_script()
        self.assertFalse(w.exists())
        git(self.repo, "rev-parse", "--verify", "done")

    def test_squash_merged_worktree_is_removed(self):
        w = self.worktree("squashed", commit=True)
        (self.repo / "a").write_text("2\n")
        (self.repo / "later").write_text("x\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "squash")
        git(self.repo, "push", "-q", "origin", "main")
        self.run_script()
        self.assertFalse(w.exists())

    def test_worktree_with_work_is_kept_but_its_builds_are_cleaned(self):
        unpushed = self.worktree("unpushed", commit=True)
        dirty = self.worktree("dirty")
        (dirty / "new.rs").write_text("work\n")
        t = self.build(dirty / "target", 48)
        out = self.run_script()
        self.assertTrue((dirty / "new.rs").exists())
        self.assertTrue(unpushed.exists())
        self.assertFalse(t.exists())
        self.assertIn("1 uncommitted files", out)

    def test_recent_or_locked_worktree_is_kept(self):
        recent = self.worktree("recent", hours=5)
        locked = self.worktree("locked")
        git(self.repo, "worktree", "lock", str(locked))
        self.run_script()
        self.assertTrue(recent.exists() and locked.exists())

    def test_dry_run_deletes_nothing(self):
        t = self.build(self.root / "target-old", 99)
        w = self.worktree("done")
        out = self.run_script("--dry-run")
        self.assertTrue(t.exists() and w.exists())
        self.assertIn("WOULD DELETE", out)
        self.assertIn("WOULD REMOVE", out)


if __name__ == "__main__":
    unittest.main()
