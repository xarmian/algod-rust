#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issues #2875, #2928: go's own ledger tests, recorded. `record_test.go.txt`
# goes into the ledger package of a go-algorand v5.1.2-stable checkout, the
# helpers of its tests (`simple_test.go`) call it, and every test writes the
# genesis, the blocks and the refused groups of its ledgers.
#
#   GOALGORAND=$HOME/go-algorand tools/ledger-tests-oracle/run.sh [directory]
#
# The recordings of all protocols (70 MB) stay in the directory, if one is
# given. `LEDGER_TESTS_DIR=<directory>` makes the Rust tests replay all of them.
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL. The
# tests run two at a time: together they use more than 25 GB of memory.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
TMP=$(mktemp -d)
export RECORD_DIR=${1:-$TMP/recorded}
mkdir -p "$RECORD_DIR"
RECORD_DIR=$(cd "$RECORD_DIR" && pwd)
rm -f "$RECORD_DIR"/*.jsonl
trap 'rm -rf "$TMP" "$G/ledger/zz_record_test.go"; git -C "$G" checkout -q ledger/simple_test.go' EXIT
sed 's/\r$//' "$HERE/record_test.go.txt" > "$G/ledger/zz_record_test.go"
python3 - "$G/ledger/simple_test.go" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read()
def sub(a, b):
    global s
    assert s.count(a) == 1, a
    s = s.replace(a, b)
sub("""	}, cfg)
	require.NoError(t, err)
	return l
}""","""	}, cfg)
	require.NoError(t, err)
	recordGenesis(t, l, genBlock, balances)
	return l
}""")
sub("""		err = eval.TransactionGroup(transactions.WrapSignedTxnsWithAD(txgroup)...)
	}
""","""		err = eval.TransactionGroup(transactions.WrapSignedTxnsWithAD(txgroup)...)
	}
	recordGroup(ledger, eval, txgroup, err)
""")
sub("""	if err := eval.TestTransactionGroup(txgroup); err != nil {
		return err
	}

	return eval.TransactionGroup(transactions.WrapSignedTxnsWithAD(txgroup)...)
""","""	err := eval.TestTransactionGroup(txgroup)
	if err == nil {
		err = eval.TransactionGroup(transactions.WrapSignedTxnsWithAD(txgroup)...)
	}
	recordGroup(ledger, eval, txgroup, err)
	return err
""")
sub("""	err = ledger.AddValidatedBlock(*vvb, agreement.Certificate{})
	require.NoError(t, err)
	// `rndBQ`""","""	err = ledger.AddValidatedBlock(*vvb, agreement.Certificate{})
	require.NoError(t, err)
	recordBlock(ledger, vvb.Block())
	// `rndBQ`""")
open(p, "w").write(s)
EOF
cd "$G"
go test -c -o "$TMP/ledger.test" ./ledger
cd ledger
FILES=$(ls {apptxn,boxtxn,applications,eval_simple,bigtxn,congestion,close,acctonline_expired}_test.go)
one() {
  GOMEMLIMIT=4GiB "$TMP/ledger.test" -test.run "^$1\$" -test.parallel 2 > "$TMP/$1.log" 2>&1 || { tail -40 "$TMP/$1.log"; return 1; }
}
export -f one
export TMP
grep -hoE '^func Test\w+' $FILES zz_record_test.go | sed 's/func //' | xargs -P 2 -I{} bash -c 'one {}'
python3 "$HERE/pick.py" "$RECORD_DIR" "$REPO/crates/core/algo-ledger/tests/fixtures/ledger_tests_go.jsonl.gz"
