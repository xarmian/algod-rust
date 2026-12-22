// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// algod-rust is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with algod-rust.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Statistics of an Execute-mode replay: how often the EvalDelta the AVM
//! computed for an application call equals the one the block recorded
//! (go's `EvalDelta.Equal`, see [`crate::shadow_execute::diff_eval_delta`]).

use std::fmt;

/// A single field-level mismatch between AVM output and recorded EvalDelta.
#[derive(Debug, Clone)]
pub struct FieldMismatch {
    /// Path to the mismatched field (e.g. `eval_delta.logs[0]`).
    pub field: String,
    /// Value from the recorded EvalDelta (block data).
    pub expected: String,
    /// Value from AVM execution.
    pub actual: String,
}

impl fmt::Display for FieldMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: expected={}, actual={}",
            self.field, self.expected, self.actual
        )
    }
}

/// Aggregate statistics for EvalDelta comparison across a replay run.
#[derive(Debug, Default)]
pub struct EvalDeltaStats {
    /// Total application call transactions encountered.
    pub app_calls_total: u64,
    /// App calls where AVM output matched the recorded EvalDelta.
    pub app_calls_matching: u64,
    /// App calls where AVM output did not match the recorded EvalDelta.
    pub app_calls_mismatching: u64,
    /// App calls whose approval program rejected or failed.
    pub app_calls_errored: u64,
    /// Detailed mismatch info for the first [`MAX_MISMATCH_DETAILS`] mismatches.
    pub mismatch_details: Vec<EvalDeltaMismatchDetail>,
    /// Aggregated opcode coverage across all AVM executions.
    pub opcode_coverage: algo_avm::OpcodeCoverage,
}

/// Detail about a single mismatching app call.
#[derive(Debug, Clone)]
pub struct EvalDeltaMismatchDetail {
    pub round: u64,
    pub txn_index: usize,
    pub app_id: u64,
    pub mismatches: Vec<FieldMismatch>,
}

impl fmt::Display for EvalDeltaMismatchDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "round={} txn={} app={}: {} mismatches",
            self.round,
            self.txn_index,
            self.app_id,
            self.mismatches.len()
        )?;
        for m in &self.mismatches {
            write!(f, "\n    - {m}")?;
        }
        Ok(())
    }
}

/// Maximum number of detailed mismatch records to keep in memory.
const MAX_MISMATCH_DETAILS: usize = 100;

impl std::ops::AddAssign for EvalDeltaStats {
    fn add_assign(&mut self, rhs: Self) {
        self.app_calls_total += rhs.app_calls_total;
        self.app_calls_matching += rhs.app_calls_matching;
        self.app_calls_mismatching += rhs.app_calls_mismatching;
        self.app_calls_errored += rhs.app_calls_errored;
        self.opcode_coverage.merge(&rhs.opcode_coverage);
        self.mismatch_details.extend(rhs.mismatch_details);
        self.mismatch_details.truncate(MAX_MISMATCH_DETAILS);
    }
}

impl EvalDeltaStats {
    /// Record an app call whose program approved (or a ClearState, which never
    /// fails the transaction). No mismatches: the EvalDeltas are equal.
    pub fn record_comparison(
        &mut self,
        detail: EvalDeltaMismatchDetail,
        coverage: &algo_avm::OpcodeCoverage,
    ) {
        self.app_calls_total += 1;
        self.opcode_coverage.merge(coverage);
        if detail.mismatches.is_empty() {
            self.app_calls_matching += 1;
            return;
        }
        self.app_calls_mismatching += 1;
        if self.mismatch_details.len() < MAX_MISMATCH_DETAILS {
            self.mismatch_details.push(detail);
        }
    }

    /// Record an app call whose approval program rejected or failed: the
    /// transaction fails, so there is no EvalDelta to compare.
    pub fn record_error(&mut self, coverage: &algo_avm::OpcodeCoverage) {
        self.app_calls_total += 1;
        self.app_calls_errored += 1;
        self.opcode_coverage.merge(coverage);
    }

    /// Print a summary to stdout.
    pub fn print_summary(&self) {
        println!("{self}");
    }
}

impl fmt::Display for EvalDeltaStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "\n=== AVM Execution Summary ===")?;
        writeln!(f, "App calls total:      {}", self.app_calls_total)?;
        writeln!(f, "  Matching EvalDelta: {}", self.app_calls_matching)?;
        writeln!(f, "  Mismatching:        {}", self.app_calls_mismatching)?;
        writeln!(f, "  AVM errors:         {}", self.app_calls_errored)?;

        let hit = self.opcode_coverage.hit_count();
        let total = self.opcode_coverage.total_defined();
        let pct = self.opcode_coverage.coverage_pct();
        write!(f, "\nOpcode coverage:      {hit}/{total} ({pct:.1}%)")?;

        if !self.mismatch_details.is_empty() {
            let shown = self.mismatch_details.len();
            let total = self.app_calls_mismatching;
            write!(f, "\n\nMismatch details (showing {shown} of {total}):")?;
            for detail in &self.mismatch_details {
                write!(f, "\n  {detail}")?;
            }
        }
        Ok(())
    }
}
