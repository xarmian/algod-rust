#!/usr/bin/env bash
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.

# Shell-plumbing test for cert_window.sh (issue #1777). No Docker: `docker` and
# `sqlite3` are stubs on PATH, so every fallback branch of verify-soak.sh's
# cert-window path runs.
#
#   bash ops/mixed-cluster/scripts/cert_window_shell_test.sh

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAILS=0

ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; FAILS=$((FAILS + 1)); }
check() {  # check <name> <expected> <actual>
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi
}

mkdir -p "$TMP/bin"
# Fake docker: `docker exec <ctr> sqlite3 <path> <sql>` prints $FAKE_DOCKER_OUT
# and exits $FAKE_DOCKER_RC.
cat > "$TMP/bin/docker" <<'EOF'
#!/usr/bin/env bash
[ -n "${FAKE_DOCKER_OUT:-}" ] && echo "$FAKE_DOCKER_OUT"
exit "${FAKE_DOCKER_RC:-0}"
EOF
# Fake host sqlite3: absent-equivalent (fails) unless FAKE_SQLITE_OUT is set.
cat > "$TMP/bin/sqlite3" <<'EOF'
#!/usr/bin/env bash
[ -n "${FAKE_SQLITE_OUT:-}" ] || exit 1
echo "$FAKE_SQLITE_OUT"
EOF
chmod +x "$TMP/bin/docker" "$TMP/bin/sqlite3"
export PATH="$TMP/bin:$PATH"

# shellcheck source=cert_window.sh
source "$HERE/cert_window.sh"

# A real sqlite file for the python-module fallback.
DB="$TMP/block.sqlite"
python3 -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE blocks (rnd INTEGER PRIMARY KEY)")
c.executemany("INSERT INTO blocks VALUES (?)", [(1702,), (1703,), (2702,)])
c.commit()' "$DB"

# 1. container sqlite3 works
export FAKE_DOCKER_OUT=1702 FAKE_DOCKER_RC=0
check "container probe" 1702 "$(probe_earliest_container ctr /x)"

# 2. container sqlite3 missing -> empty
export FAKE_DOCKER_OUT="" FAKE_DOCKER_RC=127
check "container probe failure is empty" "" "$(probe_earliest_container ctr /x)"
export FAKE_DOCKER_OUT="Error: no such table" FAKE_DOCKER_RC=0
check "container probe non-numeric is empty" "" "$(probe_earliest_container ctr /x)"

# 3. host sqlite3 stub, then python module fallback (stub fails)
export FAKE_SQLITE_OUT=1500
check "host sqlite3 probe" 1500 "$(probe_earliest_file "$DB")"
export FAKE_SQLITE_OUT=""
check "python sqlite3 module fallback" 1702 "$(probe_earliest_file "$DB")"
check "missing file is empty" "" "$(probe_earliest_file "$TMP/nope.sqlite")"

# 4. window resolution
unset CERT_WINDOW CERT_RETAIN_MARGIN
resolve_cert_window 1 2702 1702 >/dev/null
check "known earliest: from" 2124 "$CERT_FROM"   # 1702 + 422
check "known earliest: clamped" 1 "$CERT_CLAMPED"

out="$(resolve_cert_window 1 2702 "")"
resolve_cert_window 1 2702 "" >/dev/null
check "unknown earliest: last 900" 1802 "$CERT_FROM"
check "unknown earliest: clamped" 1 "$CERT_CLAMPED"
case "$out" in *"CERT_WINDOW_CLAMPED=1"*"earliest unknown"*) ok "unknown earliest is announced" ;; *) bad "unknown earliest is announced: $out" ;; esac

CERT_WINDOW=300 resolve_cert_window 1 2702 "" >/dev/null
check "unknown earliest honours CERT_WINDOW" 2402 "$CERT_FROM"

resolve_cert_window 1 300 1 >/dev/null
check "archival short run unclamped" 0 "$CERT_CLAMPED"

# 5. bad inputs fail loudly (return 2)
CERT_WINDOW=abc resolve_cert_window 1 100 1 >/dev/null 2>&1
check "non-numeric CERT_WINDOW rejected" 2 "$?"
CERT_RETAIN_MARGIN=x resolve_cert_window 1 100 1 >/dev/null 2>&1
check "non-numeric margin rejected" 2 "$?"
mkdir -p "$TMP/bad"
printf 'import sys\nsys.stderr.write("boom")\nsys.exit(1)\n' > "$TMP/bad/cert_window.py"
err="$(CERT_WINDOW_DIR="$TMP/bad" resolve_cert_window 1 100 1 2>&1 >/dev/null)"
rc=$?
check "python failure returns 2" 2 "$rc"
case "$err" in *"cert_window.py failed: boom"*) ok "python failure is reported" ;; *) bad "python failure is reported: $err" ;; esac

# 6. issue #1821: --cert-latest N clamps the cert pass to the newest N rounds of
# the SNAPSHOT (online-account history is only retained back to tip-320, so
# only the snapshot's own newest rounds can be re-verified post hoc).
check "probe_latest_file reads MAX(rnd)" 2702 "$(probe_latest_file "$DB")"
check "probe_latest_file on a missing file is empty" "" "$(probe_latest_file "$TMP/nope.sqlite")"

CERT_FROM=1 CERT_TO=900
resolve_cert_latest 1 500 1 >/dev/null
check "latest 1 -> only the snapshot tip (from)" 500 "$CERT_FROM"
check "latest 1 -> only the snapshot tip (to)" 500 "$CERT_TO"
resolve_cert_latest 1 500 3 >/dev/null
check "latest 3 from" 498 "$CERT_FROM"
check "latest 3 to" 500 "$CERT_TO"
resolve_cert_latest 499 500 5 >/dev/null
check "requested --from-round is never lowered" 499 "$CERT_FROM"
CERT_FROM=7 CERT_TO=9
resolve_cert_latest 7 500 0 >/dev/null
check "latest 0 leaves the range alone (from)" 7 "$CERT_FROM"
check "latest 0 leaves the range alone (to)" 9 "$CERT_TO"
resolve_cert_latest 1 500 x >/dev/null 2>&1
check "non-numeric latest rejected" 2 "$?"
resolve_cert_latest 1 "" 2 >/dev/null 2>&1
check "unknown snapshot tip is an error, never silently unclamped" 2 "$?"
resolve_cert_latest 5000 4000 1 >/dev/null 2>&1
check "snapshot tip below --from-round is an error (no inverted range)" 2 "$?"


# 7. issue #1821: with the raw-copy fallback the block file can be a round ahead
# of the tracker file; the usable snapshot tip is the OLDER of the two.
TDB="$TMP/tracker.sqlite"
python3 -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE acctrounds (id TEXT PRIMARY KEY, rnd INTEGER)")
c.execute("INSERT INTO acctrounds VALUES (?, ?)", ("acctbase", 2701))
c.commit()' "$TDB"
check "probe_tracker_round reads acctbase" 2701 "$(probe_tracker_round "$TDB")"
check "snapshot_tip is the older of block (2702) and tracker (2701)" 2701 "$(snapshot_tip "$DB" "$TDB")"
check "snapshot_tip with no tracker path falls back to the block file" 2702 "$(snapshot_tip "$DB" "")"
check "snapshot_tip with a given but missing tracker fails closed" "" "$(snapshot_tip "$DB" "$TMP/nope.sqlite" 2>/dev/null)"
check "snapshot_tip with nothing is empty" "" "$(snapshot_tip "$TMP/nope.sqlite" "$TMP/nope2.sqlite")"
# tracker AHEAD of the block file: the block round wins (still the older)
TDB_AHEAD="$TMP/tracker_ahead.sqlite"
python3 -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE acctrounds (id TEXT PRIMARY KEY, rnd INTEGER)")
c.execute("INSERT INTO acctrounds VALUES (?, ?)", ("acctbase", 2703))
c.commit()' "$TDB_AHEAD"
check "snapshot_tip with the tracker ahead is the block round" 2702 "$(snapshot_tip "$DB" "$TDB_AHEAD")"
# tracker file with NO acctbase row: falls back to the block round but warns
TDB_EMPTY="$TMP/tracker_empty.sqlite"
python3 -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE acctrounds (id TEXT PRIMARY KEY, rnd INTEGER)")
c.commit()' "$TDB_EMPTY"
err="$(snapshot_tip "$DB" "$TDB_EMPTY" 2>&1 >/dev/null)"
case "$err" in *"cannot read the tracker snapshot"*) ok "unreadable tracker round is reported" ;; *) bad "unreadable tracker round is reported: '$err'" ;; esac
out="$(snapshot_tip "$DB" "$TDB_EMPTY" 2>/dev/null)"; rc=$?
check "unreadable tracker round fails closed (no block-round fallback)" "" "$out"
snapshot_tip "$DB" "$TDB_EMPTY" >/dev/null 2>&1
check "unreadable tracker round returns non-zero" 1 "$?"
# the verify-soak wiring: the --cert-ledger override branch must set
# TRACKER_PATH right after BLOCK_PATH (it used to leave it unset, #1917 review)
P2P="$HERE/../../mixed-cluster-p2p/scripts/verify-soak.sh"
for f in "$HERE/verify-soak.sh" "$P2P"; do
    if grep -A2 'BLOCK_PATH="${CERT_PREFIX_CANDIDATE}.block.sqlite"' "$f" | grep -q 'TRACKER_PATH="${CERT_PREFIX_CANDIDATE}.tracker.sqlite"'; then
        ok "$(basename "$(dirname "$(dirname "$f")")"): --cert-ledger branch sets TRACKER_PATH"
    else
        bad "$f: --cert-ledger branch must set TRACKER_PATH next to BLOCK_PATH"
    fi
done
if grep -q 'snapshot_tip' "$P2P"; then ok "p2p verify-soak uses snapshot_tip"; else bad "p2p verify-soak uses snapshot_tip"; fi

# issue #2767: consensus-conformance.sh defaults CERT_LATEST like the P2P
# consensus-soak.sh (#1913) and passes it to verify-soak.sh
CONF="$HERE/consensus-conformance.sh"
cert_default="$(sed -n '/^if \[ -z "${CERT_LATEST:-}" \]; then$/,/^fi$/p' "$CONF")"
if [ -z "$cert_default" ]; then
    bad "consensus-conformance.sh: no CERT_LATEST default block"
else
    for case_ in "1000::1" "321::1" "320::0" "200::0" "1000:0:0" "200:5:5"; do
        r="${case_%%:*}"; rest="${case_#*:}"; preset="${rest%%:*}"; want="${rest#*:}"
        got="$(ROUNDS="$r" CERT_LATEST="$preset" bash -c "$cert_default"'
echo "$CERT_LATEST"')"
        check "consensus-conformance CERT_LATEST default (ROUNDS=$r preset='$preset')" "$want" "$got"
    done
fi
if grep -A3 '"$HERE/verify-soak.sh"' "$CONF" | grep -q -- '--cert-latest "$CERT_LATEST"'; then
    ok "consensus-conformance passes --cert-latest to verify-soak"
else
    bad "consensus-conformance must pass --cert-latest to verify-soak"
fi

check "cert_latest_normalize 00 -> 0" 0 "$(cert_latest_normalize 00)"
check "cert_latest_normalize 007 -> 7" 7 "$(cert_latest_normalize 007)"
check "cert_latest_normalize leaves non-numeric alone" abc "$(cert_latest_normalize abc)"
check "cert_latest_normalize empty stays empty" "" "$(cert_latest_normalize "")"

if [ "$FAILS" -ne 0 ]; then
    echo "$FAILS failure(s)"
    exit 1
fi
echo "all cert_window shell tests passed"
