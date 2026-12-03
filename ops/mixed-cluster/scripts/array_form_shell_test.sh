#!/usr/bin/env bash
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
#
# Unit tests for array_form.sh (issue #2694). No cluster needed.
#   bash ops/mixed-cluster/scripts/array_form_shell_test.sh

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=array_form.sh
source "$HERE/array_form.sh"

fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1" >&2; fails=$((fails + 1)); }
expect_true() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
expect_false() { if eval "$2"; then bad "$1"; else ok "$1"; fi; }

expect_true "four cases" '[ "$(echo $AFP_CASES | wc -w | tr -d " ")" = 4 ]'
for c in $AFP_CASES; do
    expect_true "$c is a case" "afp_is_case $c"
done
expect_false "malformed-proposal is not" "afp_is_case malformed-proposal"
expect_false "array-form-MI is not" "afp_is_case array-form-MI"
expect_true "tag of TX" '[ "$(afp_tag array-form-TX)" = TX ]'
expect_true "tag of VB" '[ "$(afp_tag array-form-VB)" = VB ]'

expect_true "both disconnect" "afp_same_answer True True"
expect_true "both keep the peer" "afp_same_answer False False"
expect_false "go disconnects, rust does not" "afp_same_answer True False"
expect_false "rust disconnects, go does not" "afp_same_answer False True"
expect_false "unknown rust answer" "afp_same_answer True None"
expect_false "empty answers" "afp_same_answer '' ''"

expect_true "same block" "afp_same_block ABC ABC"
expect_false "different block" "afp_same_block ABC ABD"
expect_false "missing rust block" "afp_same_block ABC ''"
expect_false "both missing" "afp_same_block '' ''"

if [ "$fails" -ne 0 ]; then
    echo "$fails failure(s)" >&2
    exit 1
fi
echo "all array_form.sh tests passed"
