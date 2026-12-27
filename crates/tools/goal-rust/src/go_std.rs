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

//! What go's standard library and `basics` say where Rust's say something else:
//! files as goal reads and writes them, base64, base32 and addresses, with
//! go's error texts. Texts are in the lossless form of
//! [`algo_types::raw_text`].

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use algo_types::raw_text;
use algo_types::Address;

use crate::data_dir::go_os_error;

/// go's `stdinFileNameValue` / `stdoutFilenameValue` (`cmd/goal/common.go`).
pub const STDIN_STDOUT: &str = "-";

/// A path as go prints it: its bytes.
pub fn path_text(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        raw_text::encode(path.as_os_str().as_bytes()).into_owned()
    }
    #[cfg(not(unix))]
    path.display().to_string()
}

/// The path of a text that may hold any byte.
pub fn raw_path(text: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(raw_text::decode(text).into_owned()).into()
    }
    #[cfg(not(unix))]
    PathBuf::from(text)
}

/// go's `os.ReadFile`: `open <path>: ...` or `read <path>: ...` on failure.
pub fn read_os_file(path: impl AsRef<Path>) -> Result<Vec<u8>, String> {
    let path = path.as_ref();
    let failed =
        |op: &str, e: std::io::Error| format!("{op} {}: {}", path_text(path), go_os_error(&e));
    let mut file = std::fs::File::open(path).map_err(|e| failed("open", e))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).map_err(|e| failed("read", e))?;
    Ok(data)
}

/// go's `log.Error`: the line goal's logger writes to stderr, without the
/// goroutine stack go logs before it and the source position at its end.
pub fn log_error(msg: &str) {
    use crate::x509_leaf::{local_offset, rfc3339};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let offset = local_offset(secs);
    let minutes = offset.abs() / 60;
    eprintln!(
        "time=\"{}.{:06} {}{:02}{:02}\" level=error msg={}",
        &rfc3339(secs, offset)[..19],
        now.subsec_micros(),
        if offset < 0 { '-' } else { '+' },
        minutes / 60,
        minutes % 60,
        algo_types::go_url::go_quote_bytes(&raw_text::decode(msg)),
    );
}

/// goal's `readFile` (`cmd/goal/commands.go`): `-` is stdin.
pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>, String> {
    if path.as_ref().as_os_str() != STDIN_STDOUT {
        return read_os_file(path);
    }
    let mut data = Vec::new();
    std::io::stdin()
        .read_to_end(&mut data)
        .map_err(|e| format!("read /dev/stdin: {}", go_os_error(&e)))?;
    Ok(data)
}

/// goal's `writeFile` (`cmd/goal/commands.go`): `-` is stdout, any other name
/// `os.WriteFile`, whose `perm` only a file it creates gets.
pub fn write_file(path: impl AsRef<Path>, data: &[u8], perm: u32) -> Result<(), String> {
    let path = path.as_ref();
    if path.as_os_str() == STDIN_STDOUT {
        return std::io::stdout()
            .write_all(data)
            .map_err(|e| format!("write /dev/stdout: {}", go_os_error(&e)));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    write_opened(&mut options, path, data, perm)
}

/// go's `os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)` and the
/// write of `data`.
pub fn write_new_file(path: &Path, data: &[u8], perm: u32) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    write_opened(&mut options, path, data, perm)
}

fn write_opened(
    options: &mut std::fs::OpenOptions,
    path: &Path,
    data: &[u8],
    perm: u32,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(perm);
    }
    #[cfg(not(unix))]
    let _ = perm;
    let failed =
        |op: &str, e: std::io::Error| format!("{op} {}: {}", path_text(path), go_os_error(&e));
    let mut file = options.open(path).map_err(|e| failed("open", e))?;
    file.write_all(data).map_err(|e| failed("write", e))
}

/// go's `base64.StdEncoding.DecodeString`.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    algo_types::go_base64::decode(text.as_bytes())
        .map_err(|at| format!("illegal base64 data at input byte {at}"))
}

/// go's `basics.UnmarshalChecksumAddress`.
pub fn unmarshal_address(text: &str) -> Result<Address, String> {
    algo_codec::go_codec_json::go_unmarshal_checksum_address(text.as_bytes())
        .map(Address)
        .map_err(|e| raw_text::encode(&e).into_owned())
}
