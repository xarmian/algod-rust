#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What a go relay does with `TLSCertFile` and `TLSKeyFile`, and what its plain
# and TLS clients see. `tls_relay_oracle_test.go.txt` goes into the network
# package of a go-algorand v5.1.2-stable checkout and starts a real
# `WebsocketNetwork` for each pair of files.
#
#   GOALGORAND=$HOME/go-algorand tools/tls-relay-oracle/run.sh
#
# writes crates/node/algo-network/tests/fixtures/tls_relay_go.jsonl. The keys in
# it are made by the run for this test only; a new run makes new ones.
#
# Needs `make libsodium` in that checkout, Go 1.27.4 and openssl 3.0 (its
# `x509 -req` makes the X.509 v1 certificate). Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
TMP=$(mktemp -d)
TEST=$G/network/zz_tls_relay_test.go
trap 'rm -rf "$TMP" "$TEST"' EXIT
sed 's/\r$//' "$HERE/tls_relay_oracle_test.go.txt" > "$TEST"
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$TMP/v1.key"
openssl req -new -key "$TMP/v1.key" -subj /CN=localhost -out "$TMP/v1.csr"
openssl x509 -req -in "$TMP/v1.csr" -signkey "$TMP/v1.key" -days 20000 -out "$TMP/v1.crt" 2>/dev/null
openssl x509 -in "$TMP/v1.crt" -noout -text | grep -q 'Version: 1 '
cd "$G"
TLS_RELAY_V1=$TMP/v1 TLS_RELAY_OUT=$TMP/out.jsonl go test ./network -run '^TestRecordTLSRelay$' -count=1
cp "$TMP/out.jsonl" "$REPO/crates/node/algo-network/tests/fixtures/tls_relay_go.jsonl"
wc -l "$TMP/out.jsonl"
