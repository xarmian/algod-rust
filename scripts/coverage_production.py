#!/usr/bin/env python3
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
"""Split an lcov report into production code and test code.

Codecov counts every line of a `src/` file, the bodies of `#[cfg(test)]`
modules included. Those lines run whenever the tests run, so they lift the
figure without saying anything about the code the node ships. This script
reports the two parts separately (issue #2875).

    python3 scripts/coverage_production.py lcov.info
    python3 scripts/coverage_production.py lcov.info --missed crates/core/algo-codec
    python3 scripts/coverage_production.py lcov.info --summary "$GITHUB_STEP_SUMMARY"

The sources are read from the working tree, which must be the revision the
report was made from. An item counts as test code when it carries
`#[cfg(test)]` (or `cfg(all(test, ..))` / `cfg(any(test, ..))`), when it lives
in a file that such a `mod name;` line pulls in, or when the file is a test
file by name (`tests.rs`, `*_test.rs`, `*_tests.rs`, `test_*.rs`). The end of an
item is found by its indentation: the workspace is rustfmt-clean.
"""

import argparse
import collections
import posixpath
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CFG_TEST = re.compile(r"^(\s*)#\[cfg\((test\)|all\(test\b|any\(test\b)")
ATTR_OR_COMMENT = re.compile(r"^\s*(#\[|//)")
MOD_FILE = re.compile(r"^\s*(?:pub(?:\([^)]*\))? )?mod (\w+);")
TEST_FILE = re.compile(r"(^|/)(tests?|test_\w+|\w+_tests?)\.rs$")


def read_lcov(text):
    """{repository path: {line: hits}} for the files under crates/ and bin/."""
    files = {}
    lines = None
    for row in text.splitlines():
        if row.startswith("SF:"):
            # normpath: `#[path = "../../x.rs"]` files are reported with the dots.
            name = "/" + posixpath.normpath(row[3:].strip().replace("\\", "/"))
            at = [name.find(top) for top in ("/crates/", "/bin/") if top in name]
            lines = files.setdefault(name[min(at) + 1 :], {}) if at else {}
        elif row.startswith("DA:"):
            number, hits = row[3:].split(",")[:2]
            number = int(number)
            lines[number] = max(lines.get(number, 0), int(hits))
    return files


def test_items(source):
    """Yield (first line, last line, text of the item's first line), 1-based."""
    i = 0
    while i < len(source):
        found = CFG_TEST.match(source[i])
        if not found:
            i += 1
            continue
        start = end = i + 1
        while start < len(source) and ATTR_OR_COMMENT.match(source[start]):
            start += 1
        if start >= len(source):
            return
        end = start
        if not source[start].rstrip().endswith((";", ",")):
            closing = re.compile("^" + found.group(1) + r"[}\])]")
            while end < len(source) and not closing.match(source[end]):
                end += 1
        yield i + 1, end + 1, source[start]
        i = end + 1


def module_paths(path, name):
    """The two places the file of `mod name;` in `path` can be."""
    folder, _, base = path.rpartition("/")
    stem = base[: -len(".rs")]
    if stem not in ("lib", "main", "mod"):
        folder = f"{folder}/{stem}"
    return f"{folder}/{name}.rs", f"{folder}/{name}/mod.rs"


def test_files(sources):
    """Files that are test code as a whole."""
    whole = {p for p in sources if TEST_FILE.search(p)}
    for path, source in sources.items():
        for _, _, item in test_items(source):
            if m := MOD_FILE.match(item):
                whole.update(module_paths(path, m.group(1)))
    # A test module's own `mod x;` files are test code too.
    todo = [p for p in whole if p in sources]
    while todo:
        path = todo.pop()
        for line in sources[path]:
            if m := MOD_FILE.match(line):
                for sub in module_paths(path, m.group(1)):
                    if sub in sources and sub not in whole:
                        whole.add(sub)
                        todo.append(sub)
    return whole


def split(files, sources):
    """{path: (production {line: hits}, test {line: hits})}."""
    whole = test_files(sources)
    out = {}
    for path, lines in files.items():
        if path in whole:
            out[path] = ({}, lines)
            continue
        test = set()
        for first, last, _ in test_items(sources.get(path, [])):
            test.update(range(first, last + 1))
        out[path] = (
            {n: h for n, h in lines.items() if n not in test},
            {n: h for n, h in lines.items() if n in test},
        )
    return out


def crate_of(path):
    return "/".join(path.split("/")[: 3 if path.startswith("crates/") else 2])


def percent(total, missed):
    return 100.0 * (total - missed) / total if total else 100.0


def ranges(numbers):
    """[1, 2, 3, 7] -> '1-3, 7'"""
    out = []
    for n in sorted(numbers):
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in out)


def report(parts):
    """Markdown: the two totals, then production code per crate."""
    totals = [[0, 0], [0, 0]]
    crates = collections.defaultdict(lambda: [0, 0])
    for path, both in parts.items():
        for which, lines in enumerate(both):
            missed = sum(1 for h in lines.values() if h == 0)
            totals[which][0] += len(lines)
            totals[which][1] += missed
            if which == 0:
                crates[crate_of(path)][0] += len(lines)
                crates[crate_of(path)][1] += missed
    rows = ["| | lines | missed | covered |", "|---|---:|---:|---:|"]
    for name, (total, missed) in zip(("**production code**", "test code in `src`"), totals):
        rows.append(f"| {name} | {total} | {missed} | {percent(total, missed):.2f}% |")
    rows += ["", "| crate (production code) | lines | missed | covered |", "|---|---:|---:|---:|"]
    for crate, (total, missed) in sorted(crates.items(), key=lambda c: (-c[1][1], c[0])):
        if total:
            rows.append(f"| `{crate}` | {total} | {missed} | {percent(total, missed):.1f}% |")
    return "\n".join(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("lcov", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--summary", type=Path, help="append the report to this file")
    parser.add_argument("--missed", metavar="PREFIX", help="list missed production lines under PREFIX")
    args = parser.parse_args(argv)

    files = read_lcov(args.lcov.read_text(encoding="utf-8"))
    if not files:
        sys.exit(f"{args.lcov}: no file under crates/ or bin/")
    sources = {}
    for path in files:
        file = args.root / path
        if not file.is_file():
            sys.exit(f"{path} is in the report but not in {args.root}: wrong revision?")
        sources[path] = file.read_text(encoding="utf-8").split("\n")

    parts = split(files, sources)
    if args.missed is not None:
        for path, (production, _) in sorted(parts.items()):
            missed = [n for n, h in production.items() if h == 0]
            if path.startswith(args.missed) and missed:
                print(f"{path} ({len(missed)}/{len(production)}): {ranges(missed)}")
        return
    text = "### Line coverage\n\n" + report(parts) + "\n"
    print(text)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(text)


if __name__ == "__main__":
    main()
