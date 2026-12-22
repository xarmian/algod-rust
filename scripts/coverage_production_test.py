#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Tests of coverage_production.py: python3 scripts/coverage_production_test.py"""

import unittest

import coverage_production as cp

LIB = """\
pub fn shipped() {
    work();
}

#[cfg(test)]
const LIMIT: u8 = 1;

pub fn also_shipped() {}

#[cfg(all(test, unix))]
#[allow(dead_code)]
mod tests {
    fn a() {
    }
}

pub fn last() {}

#[cfg(test)]
mod helper;
""".split("\n")


class Split(unittest.TestCase):
    def test_lcov_paths_and_repeated_lines(self):
        files = cp.read_lcov(
            "SF:/home/x/repo/crates/core/a/src/lib.rs\nDA:1,0\nDA:2,4\nend_of_record\n"
            "SF:/home/x/repo/crates/core/a/src/../../../../scripts/b.rs\nDA:5,1\nend_of_record\n"
            "SF:/home/x/.cargo/registry/dep.rs\nDA:9,9\nend_of_record\n"
            "SF:/home/x/repo/crates/core/a/src/lib.rs\nDA:1,3\nend_of_record\n"
        )
        self.assertEqual(files, {"crates/core/a/src/lib.rs": {1: 3, 2: 4}})

    def test_items_end_at_their_own_indentation(self):
        self.assertEqual(
            [(a, b) for a, b, _ in cp.test_items(LIB)], [(5, 6), (10, 15), (19, 20)]
        )

    def test_cfg_not_test_is_production(self):
        self.assertEqual(list(cp.test_items(["#[cfg(not(test))]", "fn a() {", "}"])), [])
        self.assertEqual(list(cp.test_items(["#[cfg(testing)]", "fn a() {", "}"])), [])

    def test_module_files_of_a_test_module(self):
        lib, helper = "crates/core/a/src/lib.rs", "crates/core/a/src/helper.rs"
        nested = "crates/core/a/src/helper/deep.rs"
        other = "crates/core/a/src/deep.rs"
        sources = {lib: LIB, helper: ["mod deep;"], nested: [""], other: [""]}
        self.assertEqual(
            cp.test_files(sources) & set(sources), {helper, nested}
        )

    def test_split_and_report(self):
        lib, helper = "crates/core/a/src/lib.rs", "crates/core/a/src/helper.rs"
        files = {lib: {1: 1, 2: 0, 13: 5, 17: 0}, helper: {1: 1}}
        parts = cp.split(files, {lib: LIB, helper: [""]})
        self.assertEqual(parts[lib], ({1: 1, 2: 0, 17: 0}, {13: 5}))
        self.assertEqual(parts[helper], ({}, {1: 1}))
        text = cp.report(parts)
        self.assertIn("| **production code** | 3 | 2 | 33.33% |", text)
        self.assertIn("| test code in `src` | 2 | 0 | 100.00% |", text)
        self.assertIn("| `crates/core/a` | 3 | 2 | 33.3% |", text)

    def test_ranges(self):
        self.assertEqual(cp.ranges([7, 1, 3, 2]), "1-3, 7")


if __name__ == "__main__":
    unittest.main()
