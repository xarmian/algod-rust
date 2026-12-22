#!/usr/bin/env bash
#
# Copyright (c) 2026 Algod DAO
# SPDX-License-Identifier: MIT
# See the LICENSE-MIT file in the repository root for the full license text.
#
# Delete old cargo build directories and finished git worktrees of one clone.
# scripts/cleanup_disk.ps1 runs it on Windows (Git Bash) and inside WSL.
#
# Usage: clean_rust_builds.sh --repo <clone> [--idle-hours 24] [--max-gb 100]
#                             [--worktree-days 3] [--dry-run]
#
# Build directories: `target` and `fuzz/target` of every worktree and of every
# directory under .claude/worktrees, plus `target` and `target-*` next to the
# clone (the per-worktree CARGO_TARGET_DIRs). Only a directory holding cargo's
# own .rustc_info.json is considered. One is deleted when
#   - nothing in it was written for --idle-hours, or
#   - all of them together exceed --max-gb: longest-idle first, down to 2 hours.
# One written in the last 2 hours, or used by a running process, is never
# deleted.
#
# Worktrees: removed only when idle for --worktree-days, not locked, without
# uncommitted or untracked files, and with every commit on a remote branch or
# already contained in origin/main (squash merges included). The branch itself
# is kept. Anything else is reported as KEPT; its builds are still cleaned.

set -u

REPO="" IDLE_HOURS=24 MAX_GB=100 WORKTREE_DAYS=3 DRY_RUN=0
MIN_IDLE_HOURS=2
while [ $# -gt 0 ]; do
    case "$1" in
        --repo) REPO="$2"; shift 2 ;;
        --idle-hours) IDLE_HOURS="$2"; shift 2 ;;
        --max-gb) MAX_GB="$2"; shift 2 ;;
        --worktree-days) WORKTREE_DAYS="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ -n "$REPO" ] || { echo "--repo is required" >&2; exit 2; }
REPO="$(git -C "$REPO" rev-parse --show-toplevel)" || exit 2
REPO="$(cd "$REPO" && pwd -P)"
[ "$IDLE_HOURS" -ge "$MIN_IDLE_HOURS" ] || IDLE_HOURS=$MIN_IDLE_HOURS

git() { command git --no-optional-locks "$@"; }

worktrees() { git -C "$REPO" worktree list --porcelain | sed -n 's/^worktree //p'; }

written_within() { # <dir> <hours>
    [ -n "$(find "$1" -newermt "-$2 hours" -print -quit 2>/dev/null)" ]
}

in_use() { # a process runs from, sits in, or has a file open in <dir> (Linux)
    find /proc/[0-9]*/exe /proc/[0-9]*/cwd /proc/[0-9]*/fd -type l \
        -printf '%l\n' 2>/dev/null | grep -qF "$1/"
}

size_mb() { du -sm "$1" 2>/dev/null | cut -f1; }

delete_dir() { # <dir> <reason>
    if in_use "$1"; then echo "KEPT build $1: used by a running process"; return 1; fi
    if [ "$DRY_RUN" = 1 ]; then echo "WOULD DELETE build $1 ($2)"; return 0; fi
    # Rename first: it is atomic, and on Windows it fails for a directory in use.
    local tmp="$1.deleting.$$"
    mv "$1" "$tmp" 2>/dev/null || { echo "KEPT build $1: cannot be renamed (in use)"; return 1; }
    rm -rf "$tmp"
    echo "DELETED build $1 ($2)"
}

candidates() {
    local w parent; parent="$(dirname "$REPO")"
    {
        worktrees | while IFS= read -r w; do printf '%s\n' "$w/target" "$w/fuzz/target"; done
        printf '%s\n' "$REPO"/.claude/worktrees/*/target "$parent"/target "$parent"/target-*
    } | while IFS= read -r w; do
        case "$w" in *.deleting.*) continue ;; esac
        [ -f "$w/.rustc_info.json" ] && [ ! -L "$w" ] && (cd "$w" && pwd -P)
    done | sort -u
}

# --- leftovers of an interrupted run -----------------------------------------
{
    printf '%s\n' "$(dirname "$REPO")"/target*.deleting.* "$REPO"/.claude/worktrees/*/target.deleting.*
    worktrees | while IFS= read -r w; do printf '%s\n' "$w"/target.deleting.* "$w"/fuzz/target.deleting.*; done
} | while IFS= read -r d; do
    [ -d "$d" ] || continue
    [ "$DRY_RUN" = 1 ] || rm -rf "$d"
    echo "DELETED interrupted $d"
done

# --- worktrees ---------------------------------------------------------------
git -C "$REPO" fetch -q origin 2>/dev/null || echo "fetch failed: using the known remote state"
MAIN_TREE="$(git -C "$REPO" rev-parse -q --verify 'origin/main^{tree}' 2>/dev/null)"

merged() { # every commit is on a remote, or merging into origin/main changes nothing
    [ "$(git -C "$1" rev-list --count HEAD --not --remotes 2>/dev/null)" = 0 ] && return 0
    local t; t="$(git -C "$1" merge-tree --write-tree origin/main HEAD 2>/dev/null)" || return 1
    [ -n "$MAIN_TREE" ] && [ "$t" = "$MAIN_TREE" ]
}

worktrees | while IFS= read -r w; do
    [ -d "$w" ] || continue
    [ "$(cd "$w" && pwd -P)" = "$REPO" ] && continue
    gd="$(git -C "$w" rev-parse --absolute-git-dir 2>/dev/null)" || { echo "KEPT worktree $w: unreadable"; continue; }
    if [ -e "$gd/locked" ]; then echo "KEPT worktree $w: locked"; continue; fi
    state="$(git -C "$w" status --porcelain 2>&1)"
    if [ -n "$state" ]; then
        echo "KEPT worktree $w: $(printf '%s\n' "$state" | wc -l | tr -d ' ') uncommitted files"; continue
    fi
    if ! merged "$w"; then echo "KEPT worktree $w: commits not on a remote or in origin/main"; continue; fi
    if [ -n "$(find "$gd/HEAD" "$gd/index" "$gd/logs/HEAD" -newermt "-$WORKTREE_DAYS days" 2>/dev/null)" ]; then
        echo "KEPT worktree $w: used in the last $WORKTREE_DAYS days"; continue
    fi
    if in_use "$w"; then echo "KEPT worktree $w: used by a running process"; continue; fi
    if [ "$DRY_RUN" = 1 ]; then echo "WOULD REMOVE worktree $w"; continue; fi
    # No --force: git itself refuses if a file changed since the check above.
    if git -C "$REPO" worktree remove "$w" 2>/dev/null; then echo "REMOVED worktree $w"
    else echo "KEPT worktree $w: git refused to remove it"; fi
done
[ "$DRY_RUN" = 1 ] || git -C "$REPO" worktree prune

# --- builds: idle ones, then down to the size cap ----------------------------
while IFS= read -r d; do
    [ -n "$d" ] || continue
    written_within "$d" "$IDLE_HOURS" || delete_dir "$d" "idle for ${IDLE_HOURS}h"
done < <(candidates)

if [ "$DRY_RUN" = 0 ]; then
    declare -A MB=(); total=0
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        MB[$d]="$(size_mb "$d")"; total=$((total + ${MB[$d]:-0}))
    done < <(candidates)
    for hours in 12 6 4 "$MIN_IDLE_HOURS"; do
        [ "$hours" -lt "$IDLE_HOURS" ] || continue
        for d in "${!MB[@]}"; do
            [ "$total" -gt $((MAX_GB * 1024)) ] || break 2
            written_within "$d" "$hours" && continue
            if delete_dir "$d" "over ${MAX_GB} GB in total, idle for ${hours}h"; then
                total=$((total - ${MB[$d]:-0}))
            fi
            unset "MB[$d]"
        done
    done
    echo "Builds left: $((total / 1024)) GB (cap ${MAX_GB} GB)"
    [ "$total" -le $((MAX_GB * 1024)) ] || echo "WARNING: over the cap, but the rest is in use"
fi
