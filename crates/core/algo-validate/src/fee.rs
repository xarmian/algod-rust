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

//! Big-transaction size pricing: `feeFactor`/`FeeContribution`/`feeContribution`
//! and the `FeeForUsage` residue-tracking fee-rounding primitive.
//!
//! Mirrors go-algorand v5.0.1-stable:
//! - `data/basics/units.go` (`Micros.MulInt`)
//! - `data/basics/overflow.go` (`MicroAlgos.FeeForUsage`, PR #6650)
//! - `data/transactions/transaction.go` (`Transaction.feeFactor`, `Header.FeeContribution`)
//! - `data/transactions/application.go` (`LargeProgramExtraBytes`, `ApplicationCallTxnFields.feeContribution`)
//! - `data/transactions/signedtxn.go` (`SignedTxn.FeeFactor`, `logicSigProgramFeeContribution`, `SummarizeFees`)
//!
//! All "Micros" values here (`usage`, `feeFactor`, fee contributions) are
//! fixed-point integers with 6 digits of precision, exactly like go-algorand's
//! `basics.Micros`: `1_000_000` represents one whole unit (one `MinTxnFee`).
//!
//! # Scope
//!
//! This module implements the `FeeForUsage`/fee-contribution *primitives* and
//! the outer/top-level transaction-group fee check. Threading `FeeForUsage`'s
//! residue through `EvalParams`/`opItxnSubmit`/inner-transaction evaluation
//! (go: `ledger/eval` and `data/transactions/logic/eval.go`'s `feeResidue`) is
//! out of scope here — see the companion AVM inner-txn fee-residue-threading
//! issue. The post-quantum-signature fee contribution
//! (`proto.PQSchemeFeeContribution`) is modeled by
//! [`signature_fee_contribution`] and wired into [`summarize_fees`].

use algo_types::consensus::ConsensusParams;
use algo_types::{SignedTransaction, Transaction};

/// The denominator of a fee residue: residues are fractional microAlgos held
/// to 1e-12 precision, so they always live in `[0, FEE_RESIDUE_SCALE)`.
/// Mirrors go's `basics.feeResidueScale` (`data/basics/overflow.go`).
pub const FEE_RESIDUE_SCALE: u128 = 1_000_000_000_000;

/// One whole "Micros" unit (fixed-point 1e6 scale). A `feeFactor`/`usage` of
/// this value represents exactly one `MinTxnFee`.
pub const ONE_MICROS: u64 = 1_000_000;

/// Mirrors go's `basics.Micros.MulInt(i int) (Micros, bool)`
/// (`data/basics/units.go`): multiplies a `Micros` fixed-point value `m` by a
/// plain integer `i` (not another `Micros` value, so no division by 1e6).
/// A negative `i` clamps the result to zero (and reports overflow, matching
/// Go's `return 0, true`) rather than going negative — this is what lets
/// callers write `surcharge, _ := proto.PerByteTxnSurcharge.MulInt(len(x) - cap)`
/// without a separate `max(0, ...)` guard: bytes under the free cap simply
/// contribute a zero surcharge.
pub fn micros_mul_int(m: u64, i: i64) -> (u64, bool) {
    if i < 0 {
        return (0, true);
    }
    match m.checked_mul(i as u64) {
        Some(v) => (v, false),
        None => (u64::MAX, true),
    }
}

/// Widening 64x64->128 multiply, split into (hi, lo) 64-bit halves. Mirrors
/// go's `bits.Mul64`. Always exact: the true 128-bit product of two u64
/// values never exceeds `u128::MAX`.
fn mul64(a: u64, b: u64) -> (u64, u64) {
    let full = (a as u128) * (b as u128);
    ((full >> 64) as u64, full as u64)
}

/// Mirrors go's `basics.Mul2div(a, b, c, d) (quotient, remainder, overflow)`
/// (`data/basics/overflow.go`): computes `a*b*c/d` and `a*b*c%d`.
///
/// The three-factor product `a*b*c` can need up to 192 bits (three u64
/// factors), which does **not** always fit in a `u128`: naively computing
/// `(a as u128) * (b as u128) * (c as u128)` overflows `u128` (and panics in
/// debug builds / silently wraps in release) whenever all three factors are
/// large -- e.g. `a == b == c == u64::MAX` -- which would corrupt the fee
/// arithmetic below with a wrong, too-small result. So this mirrors go's own
/// carry-safe construction (`bits.Mul64`/`bits.Div64`, three widening
/// 64x64->128 multiplies combined via carries) instead, using `u128` in place
/// of go's `uint64` at each step (Rust's native 128-bit widening multiply
/// exactly plays the role `bits.Mul64` plays in go): this catches genuine
/// overflow (the product needs more than ~192 bits of quotient, or the
/// quotient itself does not fit in a u64) at the same boundary go does,
/// without ever overflowing an intermediate.
fn mul2div_u64(a: u64, b: u64, c: u64, d: u128) -> (u64, u128, bool) {
    let (x, y) = mul64(a, b); // a*b == x*2^64 + y, exact
    let (j, k) = mul64(y, c); // y*c == j*2^64 + k, exact
    let (l, m) = mul64(x, c); // x*c == l*2^64 + m, exact
    if l > 0 {
        // a*b*c needs more than ~192 bits' worth of quotient room: no
        // divisor gets this back down to a single u64 "digit".
        return (u64::MAX, 0, true);
    }
    // j_plus_m is the high 64 bits of (a*b*c) once combined with k as the
    // low 64 bits, saturated to u64 exactly like go's `AddSaturate(J, M)`.
    let j_plus_m_wide = (j as u128) + (m as u128);
    let j_plus_m = if j_plus_m_wide > u64::MAX as u128 {
        u64::MAX
    } else {
        j_plus_m_wide as u64
    };
    if d <= j_plus_m as u128 {
        // Even ignoring the low 64 bits (k), the quotient already needs more
        // than a u64 can hold.
        return (u64::MAX, 0, true);
    }
    // The exact 128-bit value (j_plus_m : k), safely representable in u128.
    let numerator = ((j_plus_m as u128) << 64) | (k as u128);
    let quo = numerator / d;
    let rem = numerator % d;
    if quo > u64::MAX as u128 {
        (u64::MAX, rem, true)
    } else {
        (quo as u64, rem, false)
    }
}

/// Mirrors go's `MicroAlgos.FeeForUsage(usage, multiplier Micros, residue uint64)
/// (fee MicroAlgos, newResidue uint64, overflow bool)` (`data/basics/overflow.go`,
/// PR #6650 "Fees: Handle rounding of fees with non-integral usage better").
///
/// Returns the fee to charge for `usage` (a `Micros`-scaled multiple of `base`)
/// further scaled by `multiplier` (another `Micros` value, e.g. an AVM cost
/// multiplier), given the running `residue` (fractional microAlgos, scaled by
/// [`FEE_RESIDUE_SCALE`], already paid by earlier round-ups). It rounds up only
/// when the residue cannot absorb the fraction, so a sequence of (possibly
/// nested) fee charges rounds up just once in aggregate rather than once per
/// charge. Saturates and reports overflow on genuine overflow of the fee
/// itself; the residue is left unchanged when the fee overflows.
pub fn fee_for_usage(base: u64, usage: u64, multiplier: u64, residue: u64) -> (u64, u64, bool) {
    let (quo, rem, overflowed) = mul2div_u64(base, usage, multiplier, FEE_RESIDUE_SCALE);
    if overflowed {
        return (u64::MAX, residue, true);
    }
    let residue = residue as u128;
    // A round-up that would carry quo past u64::MAX is itself an overflow.
    if quo == u64::MAX && rem > residue {
        return (quo, residue as u64, true);
    }
    if rem == 0 {
        return (quo, residue as u64, false); // exact; residue untouched
    }
    if rem <= residue {
        return (quo, (residue - rem) as u64, false); // prior round-up already paid for this fraction
    }
    // Must round up. The overpayment becomes the residue available to later charges.
    (quo + 1, (FEE_RESIDUE_SCALE - (rem - residue)) as u64, false)
}

/// Mirrors go's `Header.FeeContribution(proto)` (`data/transactions/transaction.go`):
/// the fee-factor surcharge (in `Micros`) for `Note` bytes beyond the old
/// free/soft cap (`MaxTxnNoteBytes`), saturating.
pub fn header_fee_contribution(note_len: usize, params: &ConsensusParams) -> u64 {
    let over = note_len as i64 - params.max_txn_note_bytes as i64;
    let (surcharge, _) = micros_mul_int(params.per_byte_txn_surcharge, over);
    surcharge
}

/// Mirrors go's `LargeProgramExtraBytes(proto, totalProgramSize)`
/// (`data/transactions/application.go`): the number of app-program bytes by
/// which `totalProgramSize` exceeds the free size available without paying
/// extra, i.e. `max(0, totalProgramSize - MaxAppTotalProgramLen*(1+MaxExtraAppProgramPages))`.
pub fn large_program_extra_bytes(params: &ConsensusParams, total_program_size: usize) -> usize {
    let basic_limit =
        params.max_app_total_program_len * (1 + params.max_extra_app_program_pages as usize);
    total_program_size.saturating_sub(basic_limit)
}

/// Mirrors go's `ApplicationCallTxnFields.feeContribution(proto)`
/// (`data/transactions/application.go`): the fee-factor surcharge (in
/// `Micros`) for app-program bytes beyond [`large_program_extra_bytes`]'s free
/// allowance, plus app-arg bytes beyond the old free/soft cap
/// (`MaxAppTotalArgLen`), saturating.
pub fn app_call_fee_contribution(
    params: &ConsensusParams,
    approval_len: usize,
    clear_len: usize,
    total_arg_bytes: usize,
) -> u64 {
    let total_program_bytes = approval_len + clear_len;
    let (program_surcharge, _) = micros_mul_int(
        params.per_byte_txn_surcharge,
        large_program_extra_bytes(params, total_program_bytes) as i64,
    );

    let over_args = total_arg_bytes as i64 - params.max_app_total_arg_len as i64;
    let (arg_surcharge, _) = micros_mul_int(params.per_byte_txn_surcharge, over_args);

    program_surcharge.saturating_add(arg_surcharge)
}

/// Sums the byte lengths of a transaction's `ApplicationArgs`.
fn total_arg_bytes(txn: &Transaction) -> usize {
    txn.app_arguments
        .as_ref()
        .map(|args| {
            args.iter()
                .map(|a| a.as_ref().map(|b| b.len()).unwrap_or(0))
                .sum()
        })
        .unwrap_or(0)
}

/// Mirrors go's `Transaction.feeFactor(proto)` (`data/transactions/transaction.go`,
/// unexported upstream because callers should use `SignedTxn.FeeFactor`, which
/// adds any signature-scheme surcharge on top — see [`summarize_fees`]).
///
/// Returns the transaction's base-fee multiplier in `Micros`: `1_000_000` for
/// an ordinary transaction, more for one that uses billable oversized
/// features, `0` for a state-proof transaction, and reduced by one `MinTxnFee`
/// for a heartbeat that claims (and, syntactically, is entitled to claim) the
/// challenge fee discount.
///
/// # Heartbeat discount
///
/// Mirrors go's `Transaction.feeFactor` (`data/transactions/transaction.go`):
/// once transaction-size pricing is enabled
/// (`ConsensusParams::txn_size_pricing_enabled`, v42+), the discount is
/// claimed explicitly via `HeartbeatTxnFields::hb_challenge_discount` — grouping
/// no longer matters. Before that, the discount is inferred from "is this an
/// ungrouped (singleton) heartbeat", unconditionally (not from whether the fee
/// paid is actually low — that inference lives in well-formedness/apply, which
/// use this same discount to decide the required fee and then compare it
/// against the fee actually paid).
///
/// Either way, this only computes the *required* fee assuming the discount
/// claim is syntactically valid; verifying the claiming account is actually
/// under challenge happens at apply time
/// (`algo_ledger::apply::apply_heartbeat`), not here.
pub fn txn_fee_factor(txn: &Transaction, params: &ConsensusParams) -> u64 {
    if txn.txn_type == "stpf" {
        return 0;
    }

    let mut factor = ONE_MICROS.saturating_add(header_fee_contribution(txn.note.len(), params));

    if txn.txn_type == "appl" {
        let approval_len = txn.approval_program.as_ref().map(|p| p.len()).unwrap_or(0);
        let clear_len = txn
            .clear_state_program
            .as_ref()
            .map(|p| p.len())
            .unwrap_or(0);
        factor = factor.saturating_add(app_call_fee_contribution(
            params,
            approval_len,
            clear_len,
            total_arg_bytes(txn),
        ));
    } else if txn.txn_type == "hb" {
        let discounted = if params.txn_size_pricing_enabled() {
            // Post-v42: the discount is claimed explicitly, regardless of
            // grouping.
            txn.heartbeat
                .as_ref()
                .is_some_and(|hb| hb.hb_challenge_discount)
        } else {
            // Pre-v42: any ungrouped (singleton) heartbeat is discounted,
            // unconditionally (matches go's `isSingletonHeartbeat`).
            txn.group == [0u8; 32]
        };
        if discounted {
            factor = factor.saturating_sub(ONE_MICROS);
        }
    }

    factor
}

/// Mirrors go's `logicSigProgramFeeContribution(txgroup, proto)`
/// (`data/transactions/signedtxn.go`): the group-pooled fee-factor surcharge
/// (in `Micros`) for LogicSig program bytes beyond the group's free allowance
/// (`len(txgroup) * LogicSigMaxSize` bytes, pooled across the whole group).
/// LogicSig *args* are intentionally excluded, matching upstream.
pub fn logic_sig_program_fee_contribution(
    group: &[&SignedTransaction],
    params: &ConsensusParams,
) -> u64 {
    let program_bytes: usize = group
        .iter()
        .map(|stx| {
            let lsig = stx.lsig.as_ref().map(|l| l.logic.len()).unwrap_or(0);
            // go v5.1: an `ls`-scheme SaltedKeySig carries its program in place of
            // a public key; those bytes are priced like any other program's.
            let ls = stx
                .pqsig
                .as_ref()
                .filter(|p| p.scheme == *b"ls")
                .map_or(0, |p| p.public_key.len());
            lsig + ls
        })
        .sum();
    let free_program_bytes = group.len() * params.logic_sig_max_size as usize;
    let (surcharge, _) = micros_mul_int(
        params.per_byte_txn_surcharge,
        program_bytes as i64 - free_program_bytes as i64,
    );
    surcharge
}

/// Mirrors go's `SignedTxn.signatureFeeContribution(proto)`
/// (`data/transactions/signedtxn.go`, added by commit `569ae3d4b`): the
/// additional fee-factor surcharge for a transaction's signature type. Only
/// PQ signatures contribute (`proto.PQSchemeFeeContribution`); a top-level
/// `PQsig` is checked first, then a PQ-delegated LogicSig's `PQsig` — an
/// ordinary ed25519/multisig/plain-LogicSig transaction contributes zero.
/// An unknown/unsupported PQ scheme also contributes zero, which is safe
/// because such a transaction is rejected during signature verification
/// regardless.
///
/// Note: upstream's `SignedTxn.FeeFactor` briefly (commit `569ae3d4b`)
/// exempted free singleton heartbeats from this surcharge, but that
/// special case was superseded by commit `9c3e95b4b` ("Make challenge
/// discount explicit in HeartbeatTransaction"), which folds the heartbeat
/// discount into `Transaction.feeFactor` itself via the explicit
/// `HbChallengeDiscount` flag (already modeled by [`txn_fee_factor`]).
/// At v5.0.1-stable, `FeeFactor` unconditionally adds
/// `signatureFeeContribution` on top of `feeFactor` — this mirrors that
/// current (not the issue-description's stale) behavior.
pub fn signature_fee_contribution(stx: &SignedTransaction, params: &ConsensusParams) -> u64 {
    if let Some(pqsig) = &stx.pqsig {
        if !pqsig.blank() {
            return params.sig_scheme_fee_contribution(pqsig.scheme);
        }
    }
    if let Some(lsig) = &stx.lsig {
        if let Some(pqsig) = &lsig.pqsig {
            if !pqsig.blank() {
                return params.sig_scheme_fee_contribution(pqsig.scheme);
            }
        }
    }
    0
}

/// Mirrors go's `SummarizeFees(txgroup, proto) (usage basics.Micros, paid
/// basics.MicroAlgos)` (`data/transactions/signedtxn.go`): sums each member's
/// `feeFactor` (`Micros` usage), its signature-type fee surcharge (see
/// [`signature_fee_contribution`]), and actual paid fee (`MicroAlgos`)
/// across the group, plus the group's pooled LogicSig program-byte
/// surcharge.
pub fn summarize_fees(group: &[&SignedTransaction], params: &ConsensusParams) -> (u64, u64) {
    let mut usage: u64 = 0;
    let mut paid: u64 = 0;
    for stx in group {
        usage = usage.saturating_add(txn_fee_factor(&stx.txn, params));
        usage = usage.saturating_add(signature_fee_contribution(stx, params));
        paid = paid.saturating_add(stx.txn.fee);
    }
    usage = usage.saturating_add(logic_sig_program_fee_contribution(group, params));
    (usage, paid)
}

/// The fee (in microAlgos) required for a given `usage` (in `Micros`, as
/// returned by [`summarize_fees`] or [`txn_fee_factor`]) at the protocol's
/// minimum fee. Mirrors go's `minFee.FeeForUsage(usage, 1e6, 0)` call sites
/// (e.g. `ledger/eval.CheckGroupFees`, `data/txntest/txn.go`): no cost
/// multiplier and no prior residue, since this is always the top-level
/// group's charge.
pub fn required_fee_for_usage(usage: u64, params: &ConsensusParams) -> (u64, bool) {
    let (fee, _residue, overflow) = fee_for_usage(params.min_txn_fee, usage, ONE_MICROS, 0);
    (fee, overflow)
}

/// The fee (in microAlgos) required for a single transaction on its own
/// (an ungrouped group of size one), i.e. `required_fee_for_usage(txn_fee_factor(txn, params), params)`.
pub fn required_fee_for_txn(txn: &Transaction, params: &ConsensusParams) -> (u64, bool) {
    required_fee_for_usage(txn_fee_factor(txn, params), params)
}

/// go's `basics.MicroAlgos.String()` (`data/basics/units.go`): `0.0A`, `<n>uA`
/// below a thousand, `<n>[.<mmm>]mA` below a million, `<n>[.<mmmmmm>]A` above.
pub fn format_micro_algos(raw: u64) -> String {
    if raw == 0 {
        return "0.0A".to_string();
    }
    if raw < 1_000 {
        return format!("{raw}uA");
    }
    if raw < 1_000_000 {
        let (millis, fraction) = (raw / 1_000, raw % 1_000);
        return if fraction == 0 {
            format!("{millis}mA")
        } else {
            format!("{millis}.{fraction:03}mA")
        };
    }
    let (whole, fraction) = (raw / 1_000_000, raw % 1_000_000);
    if fraction == 0 {
        format!("{whole}A")
    } else {
        format!("{whole}.{fraction:06}A")
    }
}

/// go's `basics.Micros.String()`: a fixed-point number with six digits.
pub fn format_micros(micros: u64) -> String {
    format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// go's `eval.CheckGroupFees` applied to a submitted group
/// (`ledger/eval/eval.go:1004`): the group's top-level fees must cover its
/// summed usage at the minimum fee. The error text is go's
/// `ledgercore.TxGroupMalformedError` message.
pub fn check_submitted_group_fees(
    group: &[&SignedTransaction],
    params: &ConsensusParams,
) -> Result<(), String> {
    let (usage, paid) = summarize_fees(group, params);
    let (needed, overflow) = required_fee_for_usage(usage, params);
    if overflow {
        return Err("txgroup required fee overflow".to_string());
    }
    if paid < needed {
        return Err(format!(
            "txgroup with {} fees is less than {} (usage={} * base={})",
            format_micro_algos(paid),
            format_micro_algos(needed),
            format_micros(usage),
            format_micro_algos(params.min_txn_fee),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::consensus::{consensus_params_for_version, CONSENSUS_V41, CONSENSUS_V42};

    // ── Issues #2546/#2547: go v5.1 `SignedTxn.FeeFactor` with salted-key signatures ──

    /// go's `SignedTxn.FeeFactor`: the transaction's own factor plus its
    /// signature type's surcharge.
    fn fee_factor(stx: &SignedTransaction, p: &ConsensusParams) -> u64 {
        txn_fee_factor(&stx.txn, p) + signature_fee_contribution(stx, p)
    }

    fn future() -> ConsensusParams {
        consensus_params_for_version(algo_types::consensus::CONSENSUS_FUTURE).expect("vFuture")
    }

    fn sksig(scheme: [u8; 2]) -> algo_types::SaltedKeySig {
        algo_types::SaltedKeySig {
            scheme,
            ..Default::default()
        }
    }

    // go's `TestSignedTxnFeeFactorSaltedKeySignatureContribution`.
    #[test]
    fn fee_factor_of_salted_key_signatures_matches_go() {
        use algo_types::{HeartbeatTxnFields, LogicSig};
        use serde_bytes::ByteBuf;
        let p = future();
        let pay = || SignedTransaction {
            txn: Transaction {
                txn_type: "pay".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let lsig = |sk: Option<algo_types::SaltedKeySig>| {
            Some(LogicSig {
                logic: ByteBuf::from(vec![1]),
                pqsig: sk,
                ..LogicSig::default()
            })
        };
        let m = |n: u64| n * 1_000_000;
        let f1 = sksig(*b"f1");
        // plain signatures carry no surcharge
        let mut regular = pay();
        regular.sig[0] = 1;
        let mut msig = pay();
        msig.msig = Some(algo_types::MultisigSig {
            version: 1,
            ..Default::default()
        });
        let mut plain_lsig = pay();
        plain_lsig.lsig = lsig(None);
        for stx in [&pay(), &regular, &msig, &plain_lsig] {
            assert_eq!(fee_factor(stx, &p), m(1));
        }
        assert_eq!(p.sig_scheme_fee_contribution(*b"f1"), m(2));
        assert_eq!(p.sig_scheme_fee_contribution(*b"f5"), m(1));
        assert_eq!(p.sig_scheme_fee_contribution(*b"ed"), 0);
        assert_eq!(p.sig_scheme_fee_contribution(*b"m4"), m(2));
        assert_eq!(p.sig_scheme_fee_contribution(*b"m6"), m(3));
        assert_eq!(p.sig_scheme_fee_contribution(*b"m8"), m(4));
        let with_pqsig = |sk: algo_types::SaltedKeySig| {
            let mut s = pay();
            s.pqsig = Some(sk);
            s
        };
        let with_delegated = |sk: algo_types::SaltedKeySig| {
            let mut s = pay();
            s.lsig = lsig(Some(sk));
            s
        };
        // every scheme's surcharge applies alike to direct and delegated authorization
        for (scheme, fee) in [
            (*b"f1", 2),
            (*b"f5", 1),
            (*b"m4", 2),
            (*b"m6", 3),
            (*b"m8", 4),
            (*b"ed", 0),
            (*b"ls", 0),
        ] {
            assert_eq!(fee_factor(&with_pqsig(sksig(scheme)), &p), m(1 + fee));
            assert_eq!(fee_factor(&with_delegated(sksig(scheme)), &p), m(1 + fee));
        }
        // unknown scheme: no surcharge (it is rejected at verification)
        assert_eq!(fee_factor(&with_pqsig(sksig(*b"x1")), &p), m(1));
        assert_eq!(fee_factor(&with_delegated(sksig(*b"x1")), &p), m(1));
        // ed has none, falcon-1024 charges 2x
        assert_eq!(fee_factor(&with_pqsig(sksig(*b"ed")), &p), m(1));
        assert_eq!(fee_factor(&with_delegated(sksig(*b"ed")), &p), m(1));
        let sksig_signed = with_pqsig(f1.clone());
        let delegated = with_delegated(f1.clone());
        assert_eq!(fee_factor(&sksig_signed, &p), m(3));
        assert_eq!(fee_factor(&delegated, &p), m(3));
        let mut rekeyed = delegated.clone();
        rekeyed.auth_addr = Some(algo_types::Address([2u8; 32]));
        assert_eq!(fee_factor(&rekeyed, &p), fee_factor(&delegated, &p));
        // a programless lsig with an sksig, and an sksig next to a regular sig
        let mut programless = regular.clone();
        programless.lsig = Some(LogicSig {
            pqsig: Some(f1.clone()),
            ..LogicSig::default()
        });
        assert_eq!(fee_factor(&programless, &p), m(3));
        let mut both = sksig_signed.clone();
        both.sig[0] = 1;
        assert_eq!(fee_factor(&both, &p), m(3));

        // heartbeats: a plain one pays the base fee, singleton or not
        let hb = |s: &SignedTransaction, discount: bool, grouped: bool| {
            let mut s = s.clone();
            s.txn.txn_type = "hb".into();
            s.txn.heartbeat = Some(HeartbeatTxnFields {
                hb_challenge_discount: discount,
                ..Default::default()
            });
            if grouped {
                s.txn.group = [1u8; 32];
            }
            s
        };
        assert_eq!(fee_factor(&hb(&regular, false, false), &p), m(1));
        assert_eq!(fee_factor(&hb(&sksig_signed, false, false), &p), m(3));
        assert_eq!(fee_factor(&hb(&both, false, false), &p), m(3));
        assert_eq!(fee_factor(&hb(&delegated, false, false), &p), m(3));
        assert_eq!(fee_factor(&hb(&sksig_signed, false, true), &p), m(3));
        assert_eq!(fee_factor(&hb(&delegated, false, true), &p), m(3));
        // the challenge discount removes exactly one min fee, leaving surcharges
        assert_eq!(fee_factor(&hb(&regular, true, false), &p), 0);
        assert_eq!(fee_factor(&hb(&sksig_signed, true, false), &p), m(2));
        assert_eq!(fee_factor(&hb(&sksig_signed, true, true), &p), m(2));

        // the required fee is three min fees; a delegated one the same
        let (req, ov) = required_fee_for_usage(fee_factor(&sksig_signed, &p), &p);
        assert!(!ov);
        assert_eq!(req, p.min_txn_fee * 3);
        let (req_d, _) = required_fee_for_usage(fee_factor(&delegated, &p), &p);
        assert_eq!(req_d, req);
        let (usage, _) = summarize_fees(&[&regular, &delegated], &p);
        assert_eq!(usage, m(4));
    }

    // go's `TestLogicSigSaltedKeySigFee`: an ls program is priced by the byte like a
    // LogicSig's, and carries no scheme surcharge of its own.
    #[test]
    fn logic_sig_salted_key_sig_fee_prices_the_program_bytes() {
        use serde_bytes::ByteBuf;
        let p = future();
        assert!(p.txn_size_pricing_enabled());
        let ls = |len: usize| SignedTransaction {
            pqsig: Some(algo_types::SaltedKeySig {
                scheme: *b"ls",
                public_key: ByteBuf::from(vec![0u8; len]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let max = p.logic_sig_max_size as usize;
        let one = ls(max);
        assert_eq!(fee_factor(&one, &p), ONE_MICROS);
        // free up to the group's per-transaction allowance, wherever the program sits
        let (usage, _) = summarize_fees(&[&one], &p);
        assert_eq!(usage, ONE_MICROS);
        // beyond it, surcharged exactly as a LogicSig's bytes are
        let over_by = 500usize;
        let ls_over = ls(max + over_by);
        let lsig_over = SignedTransaction {
            lsig: Some(algo_types::LogicSig {
                logic: ByteBuf::from(vec![0u8; max + over_by]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (ls_usage, _) = summarize_fees(&[&ls_over], &p);
        let (lsig_usage, _) = summarize_fees(&[&lsig_over], &p);
        assert_eq!(ls_usage, lsig_usage);
        let (surcharge, _) = micros_mul_int(p.per_byte_txn_surcharge, over_by as i64);
        assert_eq!(ls_usage, ONE_MICROS + surcharge);
    }

    // ── mul2div_u64 (mirrors go's basics.Mul2div) ─────────────────

    #[test]
    fn mul2div_u64_matches_go_test_vectors() {
        // Mirrors go-algorand's TestMul2div (data/basics/units_test.go):
        // a battery of (a,b,c,d,expected_quotient) cases for `a*b*c/d`,
        // including large/near-overflow values that exercise the
        // carry-safe three-widening-multiply construction.
        let cases: &[(u64, u64, u64, u128, u64)] = &[
            (1, 1, 1, 1, 1),
            (2, 1, 1, 1, 2),
            (1, 2, 1, 1, 2),
            (1, 1, 2, 1, 2),
            (1, 1, 2, 2, 1),
            (10, 20, 5, 2, 500),
            (100, 200, 50, 2000, 500),
            (1, u64::MAX, 1, u64::MAX as u128, 1),
            (u64::MAX, u64::MAX, 1, u64::MAX as u128, u64::MAX),
            (
                (u64::MAX - 1) / 2,
                (u64::MAX - 1) / 2,
                4,
                (u64::MAX - 1) as u128,
                u64::MAX - 1,
            ),
            // Zero handling
            (0, 1, 1, 1, 0),
            (1, 0, 1, 1, 0),
            (1, 1, 0, 1, 0),
            (0, 0, 0, 1, 0),
            (u64::MAX, 0, u64::MAX, 1, 0),
            // Division by 1
            (100, 200, 50, 1, 1_000_000),
            (1000, 1000, 1000, 1, 1_000_000_000),
            // Intermediate overflow but final result fits:
            // (2^32 * 2^32 * 2) / 2^63 = 2^65 / 2^63 = 4
            (1 << 32, 1 << 32, 2, 1u128 << 63, 4),
            // Near-overflow: result is just under 2^64
            (u64::MAX, 1, 1, 1, u64::MAX),
            (1, u64::MAX, 1, 1, u64::MAX),
            (1, 1, u64::MAX, 1, u64::MAX),
        ];
        for &(a, b, c, d, expected) in cases {
            let (quo, _rem, overflow) = mul2div_u64(a, b, c, d);
            assert!(!overflow, "unexpected overflow for {a}*{b}*{c}/{d}");
            assert_eq!(
                quo, expected,
                "{a}*{b}*{c}/{d}: got {quo}, expected {expected}"
            );
        }
    }

    #[test]
    fn mul2div_u64_matches_go_overflow_test_vectors() {
        // Mirrors go-algorand's TestMul2divOverflow (data/basics/units_test.go):
        // cases where a*b*c/d genuinely exceeds u64::MAX and must saturate,
        // reporting overflow.
        let cases: &[(u64, u64, u64, u128)] = &[
            (u64::MAX, u64::MAX, u64::MAX, u64::MAX as u128),
            (u64::MAX, u64::MAX, u64::MAX, 1),
            (u64::MAX, u64::MAX, u64::MAX / 2 + 1, 1),
            (u64::MAX, u64::MAX, 2, 1),
            (u64::MAX, u64::MAX, 2, u64::MAX as u128),
            (1 << 43, 1 << 43, 1 << 43, 1u128 << 63),
            // Overflow in middle digit addition (M + J >= 2^64 with L = 0)
            (2, u64::MAX, (1 << 63) + 2, 4),
        ];
        for &(a, b, c, d) in cases {
            let (quo, _rem, overflow) = mul2div_u64(a, b, c, d);
            assert!(overflow, "expected overflow for {a}*{b}*{c}/{d}");
            assert_eq!(quo, u64::MAX, "overflow must saturate to u64::MAX");
        }
    }

    // ── micros_mul_int ──────────────────────────────────────────

    #[test]
    fn mul_int_negative_clamps_to_zero() {
        let (v, overflow) = micros_mul_int(100, -5);
        assert_eq!(v, 0);
        assert!(overflow);
    }

    #[test]
    fn mul_int_zero_is_zero() {
        let (v, overflow) = micros_mul_int(100, 0);
        assert_eq!(v, 0);
        assert!(!overflow);
    }

    #[test]
    fn mul_int_positive_multiplies() {
        let (v, overflow) = micros_mul_int(100, 4096);
        assert_eq!(v, 409_600);
        assert!(!overflow);
    }

    #[test]
    fn mul_int_saturates_on_overflow() {
        let (v, overflow) = micros_mul_int(u64::MAX, 2);
        assert_eq!(v, u64::MAX);
        assert!(overflow);
    }

    // ── fee_for_usage ────────────────────────────────────────────
    // Ported directly from go's TestFeeForUsage (data/basics/units_test.go).

    #[test]
    fn micro_algos_format_like_go() {
        // data/basics/units.go MicroAlgos.String()
        for (raw, want) in [
            (0, "0.0A"),
            (1, "1uA"),
            (999, "999uA"),
            (1_000, "1mA"),
            (1_500, "1.500mA"),
            (1_001, "1.001mA"),
            (999_999, "999.999mA"),
            (1_000_000, "1A"),
            (1_234_567, "1.234567A"),
            (2_000_000, "2A"),
        ] {
            assert_eq!(format_micro_algos(raw), want, "{raw}");
        }
        assert_eq!(format_micros(1_000_000), "1.000000");
        assert_eq!(format_micros(1_500_000), "1.500000");
        assert_eq!(format_micros(2_000_001), "2.000001");
    }

    /// The text go-algorand v5.0.5-stable answers for a validly signed payment
    /// with fee 1 (captured live):
    /// `txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)`.
    #[test]
    fn a_low_fee_group_reads_like_gos_check_group_fees() {
        let params = ConsensusParams::default();
        let mut low = SignedTransaction::default();
        low.txn.fee = 1;
        let err = check_submitted_group_fees(&[&low], &params).unwrap_err();
        assert_eq!(
            err,
            "txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)"
        );

        let mut ok = SignedTransaction::default();
        ok.txn.fee = params.min_txn_fee;
        assert_eq!(check_submitted_group_fees(&[&ok], &params), Ok(()));

        // two members pay for each other: 1500 + 600 covers 2 * 1000? no, 2100 >= 2000
        let mut a = SignedTransaction::default();
        a.txn.fee = 1_500;
        let mut b = SignedTransaction::default();
        b.txn.fee = 600;
        assert_eq!(check_submitted_group_fees(&[&a, &b], &params), Ok(()));
        b.txn.fee = 400;
        assert_eq!(
            check_submitted_group_fees(&[&a, &b], &params).unwrap_err(),
            "txgroup with 1.900mA fees is less than 2mA (usage=2.000000 * base=1mA)"
        );
    }

    #[test]
    fn fee_for_usage_no_residue_is_ceiling() {
        let min_fee = 1000u64;
        // usage = 1e6 + 1000 (i.e. 0.1% over one min fee): exact multiple of
        // min_fee (1000 * (1e6+1000)/1e6 = 1001), no rounding needed.
        let (fee, residue, overflow) = fee_for_usage(min_fee, 1_000_000 + 1000, 1_000_000, 0);
        assert!(!overflow);
        assert_eq!(fee, 1001);
        assert_eq!(residue, 0);
    }

    #[test]
    fn fee_for_usage_rounds_up_and_returns_residue() {
        let min_fee = 1000u64;
        let (fee, residue, overflow) = fee_for_usage(min_fee, 1_000_000 + 1001, 1_000_000, 0);
        assert!(!overflow);
        assert_eq!(fee, 1002); // rounded up from 1001.001
        assert_eq!(residue, (FEE_RESIDUE_SCALE - 1_000_000_000) as u64);
    }

    #[test]
    fn fee_for_usage_residue_absorbs_next_fraction() {
        let min_fee = 1000u64;
        let (_, residue, _) = fee_for_usage(min_fee, 1_000_000 + 1001, 1_000_000, 0);
        // The next charge's fractional part is covered by the prior residue.
        let (fee, _residue2, overflow) = fee_for_usage(min_fee, 1_000_000 + 1, 1_000_000, residue);
        assert!(!overflow);
        assert_eq!(fee, 1000); // no extra round-up needed
    }

    #[test]
    fn fee_for_usage_zero_base_is_zero() {
        let (fee, residue, overflow) = fee_for_usage(0, 1_000_000 + 1001, 1_000_000, 0);
        assert!(!overflow);
        assert_eq!(fee, 0);
        assert_eq!(residue, 0);
    }

    #[test]
    fn fee_for_usage_zero_usage_is_zero() {
        let (fee, residue, overflow) = fee_for_usage(1000, 0, 1_000_000, 0);
        assert!(!overflow);
        assert_eq!(fee, 0);
        assert_eq!(residue, 0);
    }

    #[test]
    fn fee_for_usage_extreme_inputs_do_not_panic_and_report_overflow() {
        // Regression test: a naive `(a as u128) * (b as u128) * (c as u128)`
        // implementation of the underlying three-factor multiply overflows
        // `u128` itself (not just `u64`) when all three factors are large,
        // which panics in debug builds and silently wraps in release --
        // exactly the "wrong fee accepted" failure mode this primitive must
        // never produce. u64::MAX cubed is nowhere near representable, so
        // this must cleanly report overflow rather than panicking or wrapping
        // to a small, wrong fee.
        let (fee, _residue, overflow) = fee_for_usage(u64::MAX, u64::MAX, u64::MAX, 0);
        assert!(overflow);
        assert_eq!(fee, u64::MAX);
    }

    #[test]
    fn fee_for_usage_overflow_saturates() {
        // (u64::MAX/2) * 3_000_000 * 1_000_000 / 1e12 is far beyond u64::MAX.
        let (fee, _residue, overflow) = fee_for_usage(u64::MAX / 2, 3_000_000, 1_000_000, 0);
        assert!(overflow);
        assert_eq!(fee, u64::MAX);
    }

    #[test]
    fn fee_for_usage_precise_never_overpays_by_more_than_one_unit() {
        // A simplified version of go's TestFeeForUsagePrecise: repeatedly
        // charging small usages against a running residue should track the
        // exact fractional total, rounding up by less than 1 microAlgo of
        // slack at any point (never accumulating drift).
        let min_fee = 1000u64;
        let mut residue = 0u64;
        let mut total_fee = 0u128;
        let mut exact_num = 0u128; // Σ min_fee*usage*multiplier, over FEE_RESIDUE_SCALE
        let usage = 333_333u64; // an awkward, non-round usage
        let multiplier = 1_000_000u64;
        for _ in 0..50 {
            let (fee, new_residue, overflow) = fee_for_usage(min_fee, usage, multiplier, residue);
            assert!(!overflow);
            assert!((new_residue as u128) < FEE_RESIDUE_SCALE);
            total_fee += fee as u128;
            exact_num += (min_fee as u128) * (usage as u128) * (multiplier as u128);
            residue = new_residue;
        }
        // total_fee must be the ceiling of the exact running total, i.e.
        // within [exact, exact+1) scaled up to whole microAlgos.
        let exact_total_scaled = exact_num / FEE_RESIDUE_SCALE;
        let remainder = exact_num % FEE_RESIDUE_SCALE;
        let expected = if remainder == 0 {
            exact_total_scaled
        } else {
            exact_total_scaled + 1
        };
        assert_eq!(total_fee, expected);
    }

    // ── header_fee_contribution / large_program_extra_bytes / app_call_fee_contribution ──

    fn v42() -> ConsensusParams {
        consensus_params_for_version(CONSENSUS_V42).unwrap()
    }

    #[test]
    fn header_fee_contribution_under_cap_is_zero() {
        let p = v42();
        assert_eq!(header_fee_contribution(100, &p), 0);
        assert_eq!(header_fee_contribution(p.max_txn_note_bytes, &p), 0);
    }

    #[test]
    fn header_fee_contribution_over_cap_charges_surcharge() {
        let p = v42();
        // 10 bytes over the free cap, 100 micros/byte surcharge.
        let over = p.max_txn_note_bytes + 10;
        assert_eq!(header_fee_contribution(over, &p), 1000);
    }

    #[test]
    fn header_fee_contribution_zero_when_size_pricing_disabled() {
        let p41 = consensus_params_for_version(CONSENSUS_V41).unwrap();
        // v41 has per_byte_txn_surcharge == 0, so any (theoretical) overage
        // contributes nothing -- and in practice can't occur since WellFormed
        // rejects it outright.
        assert_eq!(
            header_fee_contribution(p41.max_txn_note_bytes + 1000, &p41),
            0
        );
    }

    #[test]
    fn large_program_extra_bytes_under_limit_is_zero() {
        let p = v42();
        let limit = p.max_app_total_program_len * (1 + p.max_extra_app_program_pages as usize);
        assert_eq!(large_program_extra_bytes(&p, limit), 0);
        assert_eq!(large_program_extra_bytes(&p, limit - 1), 0);
    }

    #[test]
    fn large_program_extra_bytes_over_limit() {
        let p = v42();
        let limit = p.max_app_total_program_len * (1 + p.max_extra_app_program_pages as usize);
        assert_eq!(large_program_extra_bytes(&p, limit + 50), 50);
    }

    #[test]
    fn app_call_fee_contribution_charges_program_and_arg_overage() {
        let p = v42();
        let limit = p.max_app_total_program_len * (1 + p.max_extra_app_program_pages as usize);
        // 20 bytes of program overage + 5 bytes of arg overage.
        let approval_len = limit + 20;
        let clear_len = 0;
        let total_args = p.max_app_total_arg_len + 5;
        let fee = app_call_fee_contribution(&p, approval_len, clear_len, total_args);
        assert_eq!(fee, 100 * 20 + 100 * 5);
    }

    #[test]
    fn app_call_fee_contribution_zero_within_free_caps() {
        let p = v42();
        let fee = app_call_fee_contribution(&p, 100, 100, 50);
        assert_eq!(fee, 0);
    }

    // ── txn_fee_factor ───────────────────────────────────────────

    fn base_txn(txn_type: &str) -> Transaction {
        Transaction {
            txn_type: txn_type.into(),
            ..Default::default()
        }
    }

    #[test]
    fn txn_fee_factor_ordinary_payment_is_one_unit() {
        let p = v42();
        let txn = base_txn("pay");
        assert_eq!(txn_fee_factor(&txn, &p), ONE_MICROS);
    }

    /// go's `TestFeeFactor_BigNotes`.
    #[test]
    fn fee_factor_of_big_notes_is_as_in_go() {
        let v41 = consensus_params_for_version(CONSENSUS_V41).unwrap();
        for (params, note, want) in [
            (&v41, 1024, 1_000_000),
            (&future(), 1024, 1_000_000),
            (&future(), 1025, 1_000_100),
            (&future(), 1124, 1_010_000),
            (&future(), 2048, 1_102_400),
            (&future(), 4096, 1_000_000 + (4096 - 1024) * 100),
        ] {
            let mut txn = base_txn("pay");
            txn.note = serde_bytes::ByteBuf::from(vec![0u8; note]);
            assert_eq!(txn_fee_factor(&txn, params), want, "a note of {note}");
        }
    }

    /// go's `TestFeeFactor_StateProofAndHeartbeat`: (note size, grouped,
    /// challenge discount, factor).
    #[test]
    fn fee_factor_of_state_proofs_and_heartbeats_is_as_in_go() {
        let mut proof = base_txn("stpf");
        proof.note = serde_bytes::ByteBuf::from(vec![0u8; 2048]);
        assert_eq!(txn_fee_factor(&proof, &future()), 0);

        let heartbeat = |note: usize, grouped: bool, discount: bool| {
            let mut txn = heartbeat_txn(discount);
            txn.note = serde_bytes::ByteBuf::from(vec![0u8; note]);
            txn.group[0] = u8::from(grouped);
            txn
        };
        for (note, grouped, discount, want) in [
            (0, false, false, 1_000_000),
            (0, false, true, 0),
            (0, true, true, 0),
            (1024, true, false, 1_000_000),
            (1124, true, false, 1_010_000),
        ] {
            let txn = heartbeat(note, grouped, discount);
            let got = txn_fee_factor(&txn, &future());
            assert_eq!(got, want, "note {note}, {grouped}, {discount}");
        }
        // Before the explicit discount every singleton heartbeat is free.
        let v41 = consensus_params_for_version(CONSENSUS_V41).unwrap();
        assert_eq!(txn_fee_factor(&heartbeat(2048, false, false), &v41), 0);
    }

    #[test]
    fn txn_fee_factor_grouped_heartbeat_is_not_discounted() {
        let p = v42();
        let mut txn = base_txn("hb");
        txn.group = [0xAA; 32];
        assert_eq!(txn_fee_factor(&txn, &p), ONE_MICROS);
    }

    // ── txn_fee_factor: post-v42 explicit HbChallengeDiscount ────

    fn heartbeat_txn(discount: bool) -> Transaction {
        let mut txn = base_txn("hb");
        txn.heartbeat = Some(algo_types::HeartbeatTxnFields {
            hb_challenge_discount: discount,
            ..Default::default()
        });
        txn
    }

    #[test]
    fn txn_fee_factor_pre_v42_ignores_explicit_flag() {
        // Pre-v42, `HbChallengeDiscount` is meaningless to feeFactor (it is
        // rejected outright at well-formedness instead) -- the pre-v42
        // inference is grouping-only, matching go's `isSingletonHeartbeat`.
        let p41 = consensus_params_for_version(CONSENSUS_V41).unwrap();
        let mut txn = heartbeat_txn(true);
        txn.group = [0xAA; 32]; // grouped: not a singleton, so not discounted.
        assert_eq!(txn_fee_factor(&txn, &p41), ONE_MICROS);
    }

    // ── logic_sig_program_fee_contribution / summarize_fees ──────

    fn make_stxn(txn_type: &str, fee: u64) -> SignedTransaction {
        SignedTransaction {
            txn: Transaction {
                txn_type: txn_type.into(),
                fee,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    // ── signature_fee_contribution (PQ) ─────────────────────────────
    //
    // Mirrors go's `TestSignedTxnFeeFactorPQSignatureContribution`
    // (`data/transactions/signedtxn_test.go:121`): only a non-blank PQ
    // signature (top-level or LogicSig-delegated) contributes a fee
    // surcharge; every other signature category (plain sig/msig/lsig, an
    // unrecognized PQ scheme, or a PQ+regular-sig combo) contributes
    // either zero or exactly the known-scheme's fixed contribution.

    #[test]
    fn signature_fee_contribution_regular_sig_is_zero() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.sig[0] = 1;
        assert_eq!(signature_fee_contribution(&stx, &p), 0);
    }

    #[test]
    fn signature_fee_contribution_msig_is_zero() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.msig = Some(algo_types::MultisigSig {
            version: 1,
            threshold: 0,
            subsigs: Vec::new(),
        });
        assert_eq!(signature_fee_contribution(&stx, &p), 0);
    }

    #[test]
    fn signature_fee_contribution_lsig_without_pqsig_is_zero() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.lsig = Some(algo_types::LogicSig {
            logic: serde_bytes::ByteBuf::from(vec![1u8]),
            ..Default::default()
        });
        assert_eq!(signature_fee_contribution(&stx, &p), 0);
    }

    /// Issue #2041: go's `signatureFeeContribution` keys on
    /// `!Lsig.PQsig.Blank()` with no `HasProgram()` condition, and
    /// `logicSigProgramFeeContribution` counts only `len(Lsig.Logic)`
    /// (args ignored): a programless LogicSig with PQ + args is charged the PQ
    /// scheme fee and contributes zero program bytes.
    #[test]
    fn programless_lsig_fee_accounting_matches_go() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.lsig = Some(algo_types::LogicSig {
            args: Some(vec![Some(serde_bytes::ByteBuf::from(vec![9u8; 5000]))]),
            pqsig: Some(algo_types::pq::SaltedKeySig {
                scheme: algo_types::pq::SIG_SCHEME_FALCON1024,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(
            signature_fee_contribution(&stx, &p),
            p.sig_scheme_fee_contribution(algo_types::pq::SIG_SCHEME_FALCON1024)
        );
        // program_bytes (0) - free allowance (1 * LogicSigMaxSize) is negative;
        // the args do not enter the program-byte surcharge.
        let with_args = logic_sig_program_fee_contribution(&[&stx], &p);
        let mut plain = make_stxn("pay", 1000);
        plain.lsig = None;
        assert_eq!(with_args, logic_sig_program_fee_contribution(&[&plain], &p));
    }

    /// A blank orphan LogicSig (empty arg list, blank PQ envelope) carries no
    /// priced content: group fee usage is identical to the no-LogicSig group
    /// at v42 (go: `Lsig.Logic` empty, `Lsig.PQsig.Blank()`).
    #[test]
    fn blank_orphan_lsig_group_fee_usage_equals_no_lsig_at_v42() {
        let p = v42();
        let plain = make_stxn("pay", 1000);
        let mut blank = make_stxn("pay", 1000);
        blank.lsig = Some(algo_types::LogicSig {
            args: Some(Vec::new()),
            pqsig: Some(algo_types::pq::SaltedKeySig::default()),
            ..Default::default()
        });
        assert_eq!(summarize_fees(&[&blank], &p), summarize_fees(&[&plain], &p));
    }

    #[test]
    fn signature_fee_contribution_unknown_pq_scheme_is_zero() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.pqsig = Some(algo_types::pq::SaltedKeySig {
            scheme: *b"x1",
            ..Default::default()
        });
        assert_eq!(signature_fee_contribution(&stx, &p), 0);
    }

    #[test]
    fn signature_fee_contribution_top_level_pqsig_charges_known_scheme() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.pqsig = Some(algo_types::pq::SaltedKeySig {
            scheme: algo_types::pq::SIG_SCHEME_FALCON1024,
            ..Default::default()
        });
        assert_eq!(
            signature_fee_contribution(&stx, &p),
            p.sig_scheme_fee_contribution(algo_types::pq::SIG_SCHEME_FALCON1024)
        );
    }

    #[test]
    fn signature_fee_contribution_delegated_lsig_pqsig_charges_known_scheme() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.lsig = Some(algo_types::LogicSig {
            logic: serde_bytes::ByteBuf::from(vec![1u8]),
            pqsig: Some(algo_types::pq::SaltedKeySig {
                scheme: algo_types::pq::SIG_SCHEME_FALCON1024,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(
            signature_fee_contribution(&stx, &p),
            p.sig_scheme_fee_contribution(algo_types::pq::SIG_SCHEME_FALCON1024)
        );
    }

    #[test]
    fn signature_fee_contribution_delegated_lsig_unknown_pq_scheme_is_zero() {
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.lsig = Some(algo_types::LogicSig {
            logic: serde_bytes::ByteBuf::from(vec![1u8]),
            pqsig: Some(algo_types::pq::SaltedKeySig {
                scheme: *b"x1",
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(signature_fee_contribution(&stx, &p), 0);
    }

    #[test]
    fn signature_fee_contribution_top_level_pqsig_and_regular_sig_still_charges() {
        // A top-level pqsig takes precedence over a (spuriously) also-set
        // Sig field: signature_fee_contribution checks pqsig first.
        let p = v42();
        let mut stx = make_stxn("pay", 1000);
        stx.sig[0] = 1;
        stx.pqsig = Some(algo_types::pq::SaltedKeySig {
            scheme: algo_types::pq::SIG_SCHEME_FALCON1024,
            ..Default::default()
        });
        assert_eq!(
            signature_fee_contribution(&stx, &p),
            p.sig_scheme_fee_contribution(algo_types::pq::SIG_SCHEME_FALCON1024)
        );
    }

    #[test]
    fn summarize_fees_ordinary_group() {
        let p = v42();
        let a = make_stxn("pay", 1000);
        let b = make_stxn("pay", 1000);
        let group = vec![&a, &b];
        let (usage, paid) = summarize_fees(&group, &p);
        assert_eq!(usage, 2 * ONE_MICROS);
        assert_eq!(paid, 2000);
    }

    // Mirrors go's `TestSummarizeFees_BigNotes`
    // (`data/transactions/transaction_test.go:525`): a single transaction
    // whose Note exceeds the free cap pays a note surcharge that
    // `summarize_fees` folds straight into `usage`, on top of the base
    // one-unit factor -- exercised here through the actual group-level
    // entry point rather than only through the lower-level
    // `header_fee_contribution`/`fee_factor_of_big_notes_is_as_in_go`
    // building blocks the `partial` row previously relied on.
    #[test]
    fn summarize_fees_big_note_surcharge() {
        let p = v42();
        let mut a = make_stxn("pay", 10_000);
        a.txn.note = serde_bytes::ByteBuf::from(vec![0u8; p.max_txn_note_bytes + 1024]);
        let group = vec![&a];
        let (usage, paid) = summarize_fees(&group, &p);
        assert_eq!(usage, ONE_MICROS + 1024 * p.per_byte_txn_surcharge);
        assert_eq!(paid, 10_000);
    }

    // Mirrors go's `TestSummarizeFees_BigLogicSigProgram`
    // (`data/transactions/transaction_test.go:719`): a single transaction
    // with an oversized LogicSig program pays the pooled program-byte
    // surcharge through `summarize_fees`'s group-level entry point (which
    // folds in `logic_sig_program_fee_contribution` on top of each member's
    // `txn_fee_factor`), not just via the lower-level
    // `logic_sig_program_fee_contribution_is_as_in_go` unit
    // test the `partial` row previously relied on.
    #[test]
    fn summarize_fees_big_logicsig_program_surcharge() {
        let p = v42();
        let mut a = make_stxn("pay", 2_000);
        a.lsig = Some(algo_types::LogicSig {
            logic: serde_bytes::ByteBuf::from(vec![0u8; p.logic_sig_max_size as usize + 500]),
            ..Default::default()
        });
        let group = vec![&a];
        let (usage, paid) = summarize_fees(&group, &p);
        assert_eq!(usage, ONE_MICROS + 500 * p.per_byte_txn_surcharge);
        assert_eq!(paid, 2_000);
    }

    // Mirrors go's `TestFeeFactor_BigPrograms` /
    // `TestSummarizeFees_BigPrograms`
    // (`data/transactions/transaction_test.go:822` and `:1049`): an app-create
    // transaction with an approval+clear-state program total that exceeds the
    // extra-pages-adjusted free allowance pays a program-byte surcharge, both
    // directly via `txn_fee_factor` and end-to-end via `summarize_fees`.
    #[test]
    fn txn_fee_factor_big_app_programs_charges_surcharge() {
        let p = v42();
        let limit = p.max_app_total_program_len * (1 + p.max_extra_app_program_pages as usize);
        let mut txn = base_txn("appl");
        txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0u8; limit + 1024]));
        txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0u8; 0]));
        assert_eq!(
            txn_fee_factor(&txn, &p),
            ONE_MICROS + 1024 * p.per_byte_txn_surcharge
        );
    }

    #[test]
    fn summarize_fees_big_app_programs_surcharge() {
        let p = v42();
        let limit = p.max_app_total_program_len * (1 + p.max_extra_app_program_pages as usize);
        let mut a = make_stxn("appl", 10_000);
        a.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0u8; limit + 1024]));
        a.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0u8; 0]));
        let group = vec![&a];
        let (usage, paid) = summarize_fees(&group, &p);
        assert_eq!(usage, ONE_MICROS + 1024 * p.per_byte_txn_surcharge);
        assert_eq!(paid, 10_000);
    }

    fn stxn_with_program(fee: u64, program: usize, args: usize) -> SignedTransaction {
        let mut stxn = make_stxn("pay", fee);
        stxn.lsig = Some(algo_types::LogicSig {
            logic: serde_bytes::ByteBuf::from(vec![0u8; program]),
            args: Some(vec![Some(serde_bytes::ByteBuf::from(vec![0u8; args]))]),
            ..Default::default()
        });
        stxn
    }

    /// go's `TestLogicSigProgramFeeContribution`: (programs and argument sizes,
    /// charged bytes).
    #[test]
    fn logic_sig_program_fee_contribution_is_as_in_go() {
        let v41 = consensus_params_for_version(CONSENSUS_V41).unwrap();
        let future = future();
        let free = future.logic_sig_max_size as usize;
        type Case<'a> = (&'a ConsensusParams, &'a [(usize, usize)], u64);
        let cases: [Case; 8] = [
            (&v41, &[(free + 500, 0)], 0),
            (&future, &[(free, 0)], 0),
            (&future, &[(free + 1, 0)], 1),
            (&future, &[(free + 500, 0)], 500),
            (&future, &[(free, 500)], 0),
            (&future, &[(free + 100, 500)], 100),
            (&future, &[(free + 500, 0), (0, 0)], 0),
            (&future, &[(free + 250, 0), (free + 250, 0)], 500),
        ];
        for (params, sizes, bytes) in cases {
            let group: Vec<_> = sizes
                .iter()
                .map(|&(program, args)| stxn_with_program(0, program, args))
                .collect();
            let group: Vec<_> = group.iter().collect();
            assert_eq!(
                logic_sig_program_fee_contribution(&group, params),
                bytes * future.per_byte_txn_surcharge,
                "{sizes:?}"
            );
        }
    }

    /// go's `TestCheckGroupFeesBigLogicSigProgram`: the bytes a group has over
    /// its free ones are paid by any of its members.
    #[test]
    fn a_big_logic_sig_program_is_paid_by_the_group() {
        let params = future();
        let free = params.logic_sig_max_size as usize;
        let min = params.min_txn_fee;
        let cases: [(usize, &[u64], bool); 4] = [
            (free + 1, &[min], false),
            (free + 1, &[min + 1], true),
            (2 * free + 1, &[min, min], false),
            (2 * free + 1, &[min, min + 1], true),
        ];
        for (program, fees, paid) in cases {
            let mut group = vec![stxn_with_program(fees[0], program, 0)];
            group.extend(fees[1..].iter().map(|&fee| make_stxn("pay", fee)));
            let group: Vec<_> = group.iter().collect();
            match check_submitted_group_fees(&group, &params) {
                Ok(()) => assert!(paid, "{program} {fees:?}"),
                Err(e) => assert!(!paid && e.contains("fees is less than"), "{fees:?}: {e}"),
            }
        }
    }

    // ── required_fee_for_usage / required_fee_for_txn ────────────

    #[test]
    fn required_fee_for_txn_ordinary_is_min_fee() {
        let p = v42();
        let txn = base_txn("pay");
        let (fee, overflow) = required_fee_for_txn(&txn, &p);
        assert!(!overflow);
        assert_eq!(fee, p.min_txn_fee);
    }

    #[test]
    fn required_fee_for_txn_oversized_note_scales_up() {
        let p = v42();
        let mut txn = base_txn("pay");
        txn.note = serde_bytes::ByteBuf::from(vec![0u8; p.max_txn_note_bytes + 10]);
        let (fee, overflow) = required_fee_for_txn(&txn, &p);
        assert!(!overflow);
        // usage = 1e6 + 1000 micros -> exactly 1.001x min fee.
        assert_eq!(fee, p.min_txn_fee + 1);
    }

    #[test]
    fn required_fee_for_txn_singleton_heartbeat_is_free() {
        // Pre-v42: any ungrouped (singleton) heartbeat requires no fee.
        let p = consensus_params_for_version(CONSENSUS_V41).unwrap();
        let mut txn = base_txn("hb");
        txn.group = [0u8; 32];
        let (fee, overflow) = required_fee_for_txn(&txn, &p);
        assert!(!overflow);
        assert_eq!(fee, 0);
    }

    #[test]
    fn required_fee_for_txn_v42_singleton_heartbeat_without_flag_requires_full_fee() {
        // Post-v42: without the explicit flag, an ungrouped heartbeat is an
        // ordinary transaction -- no discount is inferred from grouping.
        let p = v42();
        let mut txn = heartbeat_txn(false);
        txn.group = [0u8; 32];
        let (fee, overflow) = required_fee_for_txn(&txn, &p);
        assert!(!overflow);
        assert_eq!(fee, p.min_txn_fee);
    }

    #[test]
    fn required_fee_for_txn_v42_singleton_heartbeat_with_flag_is_free() {
        let p = v42();
        let mut txn = heartbeat_txn(true);
        txn.group = [0u8; 32];
        let (fee, overflow) = required_fee_for_txn(&txn, &p);
        assert!(!overflow);
        assert_eq!(fee, 0);
    }
}
