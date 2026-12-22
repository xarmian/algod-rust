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

//! Typed errors for the `multisig` module. Variant names and Display
//! strings mirror `../go-algorand/data/transactions/multisig.go` so operator
//! tooling (CLI grep, logs, dashboards) sees identical wording across
//! Rust and Go.
//!
//! Reference: `../go-algorand/crypto/util.go` (the `errInvalid*`
//! constants exported by package crypto).

use thiserror::Error;

/// All multisig-producer-side failures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// `version != 1`. Matches Go's `errUnknownVersion`.
    #[error("unknown version")]
    UnknownVersion,
    /// `threshold == 0`, `pks.len() == 0`, or `threshold > pks.len()`.
    /// Matches Go's `errInvalidThreshold`.
    #[error("Invalid threshold")]
    InvalidThreshold,
    /// Caller-supplied signer doesn't appear in the public-key list.
    /// Matches Go's `errKeyNotExist`.
    #[error("Key does not exist")]
    KeyNotExist,
    /// `multisig_assemble` was called with fewer than 2 partials.
    /// Matches Go's `errors.New("invalid number of signatures to assemble")`.
    #[error("invalid number of signatures to assemble")]
    InvalidNumberOfSignatures,
    /// Two preimages being assembled disagree on the threshold.
    #[error("Invalid threshold")]
    ThresholdsDoNotMatch,
    /// Two preimages being assembled disagree on the version.
    #[error("Invalid version")]
    VersionsDoNotMatch,
    /// Two preimages being assembled disagree on subsig count.
    #[error("Invalid number of signatures")]
    SubsigCountDiffers,
    /// Two preimages being assembled disagree on a public key.
    #[error("Public key lists do not match")]
    KeysDoNotMatch,
    /// Two multisigs being merged carry different signatures of one key.
    /// Matches Go's `errInvalidDuplicates`.
    #[error("Invalid duplicates")]
    InvalidDuplicates,
}
