#!/usr/bin/env python3
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Picks what is committed out of all recordings (see run.sh): every test on its
first protocol and the newest two, and a long one only once, on the newest.

    pick.py <directory of recordings> <fixture.jsonl.gz>
"""
import glob
import gzip
import json
import os
import re
import sys

LONG = 400_000

tests = {}
for name in sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl"))):
    with open(name) as f:
        text = f.read()
    if text.count("\n") < 2:
        continue  # the validating ledger of a pair makes no blocks itself
    test = json.loads(text[: text.index("\n")])["test"]
    cv = re.search(r"cv=v(\w+)", test)
    version = 0 if not cv else 999 if cv[1] == "Future" else int(cv[1])
    case = re.sub(r"cv=.*", "", test)
    tests.setdefault(case, {}).setdefault(version, []).append(text)

picked = []
long = set()
for case, versions in sorted(tests.items()):
    order = sorted(versions)
    for version in reversed(sorted({order[0], *order[-2:]})):
        text = "".join(versions[version])
        if len(text) > LONG:
            if case.split("/")[0] in long:
                continue
            long.add(case.split("/")[0])
        picked.append(text)
data = "".join(picked).encode()
with open(sys.argv[2], "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
print(len(tests), "cases,", data.count(b"\n"), "rows")
