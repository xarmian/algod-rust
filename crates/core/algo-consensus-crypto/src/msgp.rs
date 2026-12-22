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

//! The entry of the msgpack decoders of go's generated `UnmarshalMsg` types
//! this crate keeps in a database or reads back from one. The readers are
//! `algo_types::go_msgp`; tests/crypto_msgp_go_parity.rs compares them with go.

/// Decode one value from the start of `data` and return the bytes after it,
/// which go ignores (`protocol.DecodeMsgp`).
pub(crate) fn decode<'a, T>(
    what: &str,
    data: &'a [u8],
    zero: T,
    decode_into: impl FnOnce(&mut &[u8], &mut T) -> algo_error::Result<()>,
) -> Result<(T, &'a [u8]), String> {
    let _session = algo_types::go_msgp::decode_session();
    let (mut rd, mut value) = (data, zero);
    decode_into(&mut rd, &mut value).map_err(|e| {
        let why = std::error::Error::source(&e).map(|s| s.to_string());
        format!("{what}: {}", why.unwrap_or_else(|| e.to_string()))
    })?;
    Ok((value, rd))
}
