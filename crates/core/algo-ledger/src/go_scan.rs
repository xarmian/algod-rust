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

//! How go reads a SQLite column: `database/sql`'s `convertAssign` over the
//! values `go-sqlite3` gives, with its error texts. SQLite keeps whatever type
//! was written, so a column can hold a value of another type than its
//! declaration says; go converts such a value through its text form.

use rusqlite::types::ValueRef;
use rusqlite::Row;

/// go's `sql: no rows in result set`.
pub(crate) const NO_ROWS: &str = "sql: no rows in result set";

/// The text go-sqlite3 gives for a SQLite error: SQLite's own message.
pub(crate) fn sqlite_text(e: &rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(_, Some(msg)) => msg.clone(),
        rusqlite::Error::SqlInputError { msg, .. } => msg.clone(),
        other => other.to_string(),
    }
}

/// `strconv.FormatFloat(f, 'g', -1, 64)`.
fn format_float(f: f64) -> String {
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..6).contains(&exp) {
        return f.to_string();
    }
    let sign = if exp < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exp.abs())
}

/// The value's text form (`asString`/`asBytes`) and its go type; `None` for
/// NULL.
fn text_form(value: ValueRef<'_>) -> Option<(Vec<u8>, &'static str)> {
    Some(match value {
        ValueRef::Null => return None,
        ValueRef::Integer(i) => (i.to_string().into_bytes(), "int64"),
        ValueRef::Real(f) => (format_float(f).into_bytes(), "float64"),
        ValueRef::Text(t) => (t.to_vec(), "string"),
        ValueRef::Blob(b) => (b.to_vec(), "[]uint8"),
    })
}

fn value<'r>(row: &'r Row<'_>, col: usize) -> Result<ValueRef<'r>, String> {
    row.get_ref(col).map_err(|e| e.to_string())
}

fn scan_error(row: &Row<'_>, col: usize, why: String) -> String {
    let name = row.as_ref().column_name(col).unwrap_or_default();
    format!("sql: Scan error on column index {col}, name \"{name}\": {why}")
}

/// Scan into a `[]byte`: NULL is empty.
pub(crate) fn scan_bytes(row: &Row<'_>, col: usize) -> Result<Vec<u8>, String> {
    Ok(text_form(value(row, col)?).map_or_else(Vec::new, |(text, _)| text))
}

/// Scan into a `string`.
pub(crate) fn scan_string(row: &Row<'_>, col: usize) -> Result<Vec<u8>, String> {
    match text_form(value(row, col)?) {
        Some((text, _)) => Ok(text),
        None => Err(scan_error(
            row,
            col,
            "converting NULL to string is unsupported".to_string(),
        )),
    }
}

fn scan_number(
    row: &Row<'_>,
    col: usize,
    kind: &str,
    parse: impl FnOnce(&str) -> Result<i128, std::num::ParseIntError>,
    range: std::ops::RangeInclusive<i128>,
) -> Result<i128, String> {
    let Some((text, go_type)) = text_form(value(row, col)?) else {
        return Err(scan_error(
            row,
            col,
            format!("converting NULL to {kind} is unsupported"),
        ));
    };
    let digits = std::str::from_utf8(&text).unwrap_or("");
    let why = match parse(digits) {
        Ok(n) if range.contains(&n) => return Ok(n),
        Ok(_) => "value out of range",
        Err(e) => match e.kind() {
            std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => {
                "value out of range"
            }
            _ => "invalid syntax",
        },
    };
    Err(scan_error(
        row,
        col,
        format!(
            "converting driver.Value type {go_type} ({}) to a {kind}: {why}",
            algo_types::go_url::go_quote_bytes(&text)
        ),
    ))
}

/// Scan into an `int` or `int32` (`strconv.ParseInt`).
pub(crate) fn scan_int(row: &Row<'_>, col: usize, kind: &str) -> Result<i64, String> {
    let range = match kind {
        "int32" => i128::from(i32::MIN)..=i128::from(i32::MAX),
        _ => i128::from(i64::MIN)..=i128::from(i64::MAX),
    };
    scan_number(row, col, kind, str::parse, range).map(|n| n as i64)
}

/// Scan into a `uint64` (`strconv.ParseUint`: no sign).
pub(crate) fn scan_uint64(row: &Row<'_>, col: usize) -> Result<u64, String> {
    let parse = |s: &str| {
        // A sign is a syntax error like any other character.
        s.strip_prefix(['+', '-'])
            .map_or(s, |_| "x")
            .parse::<i128>()
    };
    scan_number(row, col, "uint64", parse, 0..=i128::from(u64::MAX)).map(|n| n as u64)
}
