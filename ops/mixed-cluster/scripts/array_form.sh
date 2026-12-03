# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
#
# Decisions of the array-form negative cases (issue #2694, from #2609 /
# #2426), sourced by negative-conformance.sh and unit-tested by
# array_form_shell_test.sh. Each case sends the array form of a struct (see
# algo-agreement-fuzz `array_form_message`) on one gossip tag to go-node-1 and
# to the algod-rust node; both must answer it the same way.

# The cases, one per gossip tag.
AFP_CASES="array-form-TX array-form-AV array-form-PP array-form-VB"

# afp_tag <case> -> the gossip tag (TX, AV, PP, VB)
afp_tag() {
    printf '%s\n' "${1#array-form-}"
}

# afp_is_case <case>: 0 for an array-form case
afp_is_case() {
    case "$1" in
        array-form-TX|array-form-AV|array-form-PP|array-form-VB) return 0 ;;
        *) return 1 ;;
    esac
}

# afp_same_answer <go disconnected> <rust disconnected>: 0 when both receivers
# closed the connection or both kept it (the report's Python True / False);
# anything else (one side unknown, None, empty) is a mismatch.
afp_same_answer() {
    case "$1:$2" in
        True:True|False:False) return 0 ;;
        *) return 1 ;;
    esac
}

# afp_same_block <go hash> <rust hash>: 0 when both are non-empty and equal
afp_same_block() {
    [ -n "$1" ] && [ "$1" = "$2" ]
}
