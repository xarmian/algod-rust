# Copyright (C) 2019-2026 Algorand Foundation Ltd.
# Modifications Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand).
#
# algod-rust is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# algod-rust is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with algod-rust.  If not, see <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Records what go-algorand's `algokey part keyreg` does (issue #2992, test
`keyreg_matches_go`). From a go-algorand v5.1.2-stable checkout:

    make libsodium && go build -o /tmp/algokey ./cmd/algokey
    python3 gen.py /tmp/algokey <fixture dir>
"""
import json, os, subprocess, sys, tempfile, shutil

algokey, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(out, exist_ok=True)
ADDR = "7ZUECA7HFLZTXENRV24SHLU4AVPUTMTTDUFUBNBD64C73F3UHRTHAIOF6Q"
keyfile = os.path.join(out, "part.partkey")
if os.path.exists(keyfile):
    os.remove(keyfile)
subprocess.run([algokey, "part", "generate", "--first", "10", "--last", "20",
                "--dilution", "4", "--parent", ADDR, "--keyfile", keyfile],
               check=True, stdout=subprocess.DEVNULL)

MAX = str(2**64 - 1)
net = ["--network", "mainnet"]
off = ["--offline", "--account", ADDR]
on = ["--keyfile", "part.partkey"]
cases = [
    ("offline", off + net + ["--firstvalid", "5"]),
    ("offline_stdout", off + net + ["--firstvalid", "5", "-o", "-"]),
    ("offline_testnet_upper", off + ["--network", "TestNet", "--firstvalid", "5"]),
    ("fee_low", off + net + ["--firstvalid", "5", "--fee", "999"]),
    ("no_keyfile", net + ["--firstvalid", "5"]),
    ("online_with_account", on + net + ["--firstvalid", "10", "--account", ADDR]),
    ("offline_no_account", ["--offline"] + net + ["--firstvalid", "5"]),
    ("offline_with_keyfile", off + on + net + ["--firstvalid", "5"]),
    ("missing_keyfile", ["--keyfile", "nope"] + net + ["--firstvalid", "10"]),
    ("output_exists", off + net + ["--firstvalid", "5", "-o", "part.partkey"]),
    ("online", on + net + ["--firstvalid", "10"]),
    ("online_before_first", on + net + ["--firstvalid", "9"]),
    ("range_max", off + net + ["--firstvalid", "5", "--lastvalid", "1005"]),
    ("range_over", off + net + ["--firstvalid", "5", "--lastvalid", "1006"]),
    ("last_before_first", off + net + ["--firstvalid", "5000", "--lastvalid", "4999"]),
    ("implicit_last_wraps", off + net + ["--firstvalid", MAX]),
    ("range_wraps", off + net + ["--firstvalid", MAX, "--lastvalid", "5"]),
    ("unknown_network_unwrapped", off + ["--network", "nope", "--firstvalid", "5"]),
    ("account_bad_checksum", ["--offline", "--account", ADDR[:-1] + "A"] + net + ["--firstvalid", "5"]),
    ("account_short", ["--offline", "--account", "ABCD"] + net + ["--firstvalid", "5"]),
    ("account_not_base32", ["--offline", "--account", "1" * 58] + net + ["--firstvalid", "5"]),
    ("keyfile_not_a_db", ["--keyfile", "junk"] + net + ["--firstvalid", "10"]),
]
rows = []
for name, args in cases:
    d = tempfile.mkdtemp()
    shutil.copy(keyfile, d)
    open(os.path.join(d, "junk"), "w").write("junk")
    env = {k: v for k, v in os.environ.items() if k != "ALGOKEY_GENESIS_HASH"}
    r = subprocess.run([algokey, "part", "keyreg"] + args, cwd=d, capture_output=True, env=env)
    new = sorted(set(os.listdir(d)) - {"part.partkey", "junk"})
    files = {f: open(os.path.join(d, f), "rb").read().hex() for f in new if f.endswith(".tx")}
    rows.append({"name": name, "args": args, "exit": r.returncode,
                 "stdout_hex": r.stdout.hex(), "stderr": r.stderr.decode(), "files": files})
    shutil.rmtree(d)
open(os.path.join(out, "cases.jsonl"), "w").write("".join(json.dumps(r) + "\n" for r in rows))
