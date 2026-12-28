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

#
"""Records what go-algorand's `algokey sign`, `multisig` and
`multisig append-auth-addr` do (issue #2984). From a go-algorand
v5.1.2-stable checkout:

    make libsodium && go build -o /tmp/algokey ./cmd/algokey
    python3 sign_gen.py /tmp/algokey <fixture dir>
"""
import json, os, subprocess, sys, tempfile, shutil

algokey, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(out, exist_ok=True)
inputs = tempfile.mkdtemp()


def path(name):
    return os.path.join(inputs, name)


def run(args, cwd=inputs):
    return subprocess.run([algokey] + args, cwd=cwd, capture_output=True)


def write(name, data):
    open(path(name), "wb").write(data)


# keys: fixed seeds, so every output is the same on every run
addrs, mnemonics = [], []
write("key4", bytes([4]) * 32)
for i in (1, 2, 3):
    write("key%d" % i, bytes([i]) * 32)
    r = run(["export", "--keyfile", "key%d" % i])
    lines = r.stdout.decode().splitlines()
    mnemonics.append(lines[0].split(": ", 1)[1])
    addrs.append(lines[1].split(": ", 1)[1])
msig = "2 " + " ".join(addrs)


def keyreg(name, account):
    r = run(["part", "keyreg", "--offline", "--account", account,
             "--network", "mainnet", "--firstvalid", "5", "-o", name])
    assert r.returncode == 0, r.stderr


keyreg("own.tx", addrs[0])
keyreg("other.tx", addrs[1])
own, other = open(path("own.tx"), "rb").read(), open(path("other.tx"), "rb").read()
write("two.tx", own + other)
write("empty.tx", b"")
write("junk.tx", b"junk")
write("cut.tx", own[:-3])
write("tail.tx", own + b"\x00")
write("short.key", bytes(31))
r = run(["multisig", "append-auth-addr", "-t", "own.tx", "-p", msig, "-o", "msig.tx"])
assert r.returncode == 0, r.stderr
m = open(path("msig.tx"), "rb").read()
write("two_msig.tx", m + m)
# a transaction whose sender is the multisig account itself
dec = run(["multisig", "append-auth-addr", "-t", "other.tx", "-p", msig, "-o", "-"]).stdout
assert dec
import base64, hashlib
def address(pk):
    check = hashlib.new("sha512_256", pk).digest()[-4:]
    return base64.b32encode(pk + check).decode().rstrip("=")
pks = [base64.b32decode(a + "======")[:32] for a in addrs]
msig_addr = address(hashlib.new("sha512_256", b"MultisigAddr" + bytes([1, 2]) + b"".join(pks)).digest())
keyreg("from_msig.tx", msig_addr)

S = ["sign", "-t", "own.tx", "-o", "out"]
M = ["multisig", "-t", "msig.tx", "-o", "out"]
A = ["multisig", "append-auth-addr", "-t", "own.tx", "-o", "out"]


def sign(tx, *extra):
    return ["sign", "-t", tx, "-o", "out"] + list(extra)


k1 = ["-k", "key1"]
words = mnemonics[0].split()
cases = [
    ("sign", S + k1),
    ("sign_mnemonic", S + ["-m", mnemonics[0]]),
    ("sign_mnemonic_padded", S + ["-m", "  " + mnemonics[0] + " "]),
    ("sign_rekey", S + ["-k", "key2"]),
    ("sign_two", sign("two.tx", *k1)),
    ("sign_empty", sign("empty.tx", *k1)),
    ("sign_no_key", S),
    ("sign_both_keys", S + k1 + ["-m", mnemonics[0]]),
    ("sign_no_keyfile", S + ["-k", "nope"]),
    ("sign_keyfile_is_dir", S + ["-k", "."]),
    ("sign_short_keyfile", S + ["-k", "short.key"]),
    ("sign_mnemonic_few_words", S + ["-m", " ".join(words[:24])]),
    ("sign_mnemonic_unknown_word", S + ["-m", " ".join(words[:24] + ["zzzz"])]),
    ("sign_mnemonic_checksum", S + ["-m", " ".join(words[:24] + ["abandon" if words[24] != "abandon" else "ability"])]),
    ("sign_no_txfile", sign("nope", *k1)),
    ("sign_junk", sign("junk.tx", *k1)),
    ("sign_cut", sign("cut.tx", *k1)),
    ("sign_tail", sign("tail.tx", *k1)),
    ("sign_bad_outfile", ["sign", "-t", "own.tx", "-o", "no/out"] + k1),
    ("multisig", M + k1),
    ("multisig_two", ["multisig", "-t", "two_msig.tx", "-o", "out", "-k", "key2"]),
    ("multisig_not_member", M + ["-k", "key4"]),
    ("multisig_plain_txn", ["multisig", "-t", "own.tx", "-o", "out"] + k1),
    ("multisig_no_txfile", ["multisig", "-t", "nope", "-o", "out"] + k1),
    ("multisig_junk", ["multisig", "-t", "junk.tx", "-o", "out"] + k1),
    ("multisig_bad_outfile", ["multisig", "-t", "msig.tx", "-o", "no/out"] + k1),
    ("append", A + ["-p", msig]),
    ("append_stdout", ["multisig", "append-auth-addr", "-t", "own.tx", "-o", "-", "-p", msig]),
    ("append_in_place", ["multisig", "append-auth-addr", "-t", "own.tx", "-p", msig]),
    ("append_two_params", A + ["-p", "1 " + addrs[0]]),
    ("append_threshold_word", A + ["-p", "x " + " ".join(addrs)]),
    ("append_threshold_big", A + ["-p", "256 " + " ".join(addrs)]),
    ("append_threshold_zero", A + ["-p", "0 " + " ".join(addrs)]),
    ("append_threshold_over", A + ["-p", "4 " + " ".join(addrs)]),
    ("append_double_space", A + ["-p", "2  " + " ".join(addrs)]),
    ("append_bad_address", A + ["-p", "2 ABCD " + addrs[0]]),
    ("append_sender_is_msig", ["multisig", "append-auth-addr", "-t", "from_msig.tx", "-o", "out", "-p", msig]),
    ("append_no_txfile", ["multisig", "append-auth-addr", "-t", "nope", "-p", msig]),
    ("append_junk", ["multisig", "append-auth-addr", "-t", "junk.tx", "-p", msig]),
    ("append_two_txns", ["multisig", "append-auth-addr", "-t", "two.tx", "-o", "out", "-p", msig]),
    ("append_bad_outfile", ["multisig", "append-auth-addr", "-t", "own.tx", "-o", "no/out", "-p", msig]),
]
rows = []
for name, args in cases:
    d = tempfile.mkdtemp()
    shutil.copytree(inputs, d, dirs_exist_ok=True)
    before = {f: open(os.path.join(d, f), "rb").read() for f in os.listdir(d)}
    r = run(args, d)
    files = {}
    for f in sorted(os.listdir(d)):
        data = open(os.path.join(d, f), "rb").read()
        if before.get(f) != data:
            files[f] = data.hex()
    rows.append({"name": name, "args": args, "exit": r.returncode,
                 "stdout_hex": r.stdout.hex(), "stderr": r.stderr.decode(), "files": files})
    shutil.rmtree(d)
for f in os.listdir(inputs):
    shutil.copy(path(f), out)
open(os.path.join(out, "cases.jsonl"), "w").write("".join(json.dumps(r) + "\n" for r in rows))
