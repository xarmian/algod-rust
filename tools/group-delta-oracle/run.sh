#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2958: which transaction group deltas a go node with
# `EnableTxnEvalTracer` keeps. `group_delta_oracle_test.go.txt` goes into the
# transaction pool's package of a go-algorand v5.1.2-stable checkout, drives a
# real ledger and pool, and writes after each step what the tracer holds.
#
#   GOALGORAND=$HOME/go-algorand tools/group-delta-oracle/run.sh
#
# writes bin/algod-rust/tests/fixtures/group_deltas_go.jsonl.gz. The headers
# have the times of the genesis (2023), so a new run gives the same rows.
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
TMP=$(mktemp -d)
TEST=$G/data/pools/zz_group_delta_test.go
ACCESS=$G/ledger/zz_group_delta_tracer.go
trap 'rm -rf "$TMP" "$TEST" "$ACCESS"' EXIT
sed 's/\r$//' "$HERE/group_delta_oracle_test.go.txt" > "$TEST"
cat > "$ACCESS" <<'EOF'
package ledger

import (
	"time"

	"github.com/algorand/go-algorand/ledger/eval"
)

// WaitAccounts waits for the write of the accounts that the last block asks
// for, which go does in the background (with a lookback of 0 the latest round
// loses its state delta to it).
func (l *Ledger) WaitAccounts() {
	l.WaitForCommit(l.Latest())
	// The block queue asks for the write after it has told of the commit.
	time.Sleep(200 * time.Millisecond)
	l.trackers.waitAccountsWriting()
}

// GroupDeltaTracer returns the tracer of the ledger.
func (l *Ledger) GroupDeltaTracer() *eval.TxnGroupDeltaTracer {
	return l.tracer.(*eval.TxnGroupDeltaTracer)
}
EOF
cd "$G"
GROUP_DELTAS_OUT=$TMP/out.jsonl go test ./data/pools -run '^TestRecordGroupDeltas$' -count=1
gzip -9n < "$TMP/out.jsonl" > "$REPO/bin/algod-rust/tests/fixtures/group_deltas_go.jsonl.gz"
wc -l "$TMP/out.jsonl"
