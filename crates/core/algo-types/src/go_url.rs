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

//! go's `net/url` (1.27) and `ParseHostOrURL`.
//!
//! Every address of a peer goes through these in go: what is dialled, what is
//! asked over HTTP and what a redirect names. The `url` crate follows the
//! WHATWG rules and differs on host shapes, default ports, escapes and error
//! texts. Pinned to go by `algo-p2p/tests/addr_oracle.rs` and
//! `algo-network/tests/address_oracle_test.rs`.

use std::fmt;

/// Matches go's `HostColonPortPattern = regexp.MustCompile(`^[-a-zA-Z0-9.]+:\d+$`)`.
///
/// Hand-rolled rather than pulling in the `regex` crate for one fixed
/// pattern: `<host-chars>+ ':' <digits>+` with nothing else, where
/// `<host-chars>` is `[-a-zA-Z0-9.]`.
fn matches_host_colon_port(addr: &str) -> bool {
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || port.is_empty() {
        return false;
    }
    let host_ok = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    let port_ok = port.bytes().all(|b| b.is_ascii_digit());
    host_ok && port_ok
}

/// Why an address is refused: go's three sentinel errors in
/// `network/addr/addr.go`, or the error of `url.Parse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrParseError {
    /// Go: `errURLNoHost`.
    NoHost,
    /// Go: `errURLColonHost`.
    ColonHost,
    /// Go: `errMultiaddrParse`, with the reason.
    MultiaddrParse(String),
    /// The `url.Parse` error with go's text (`parse "<url>": <reason>`).
    UrlParse(String),
}

impl fmt::Display for AddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHost => f.write_str("could not parse a host from url"),
            Self::ColonHost => f.write_str("host name starts with a colon"),
            Self::MultiaddrParse(why) => write!(f, "failed to parse multiaddr: {why}"),
            Self::UrlParse(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for AddrParseError {}

/// go's `url.URL`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoUrl {
    /// Lower-cased.
    pub scheme: String,
    opaque: String,
    /// The user name and the password, unescaped.
    user: Option<(Vec<u8>, Option<Vec<u8>>)>,
    /// Unescaped, with the port.
    host: Vec<u8>,
    path: Vec<u8>,
    raw_path: String,
    omit_host: bool,
    force_query: bool,
    /// The query as written, without the `?`.
    pub raw_query: String,
    fragment: Vec<u8>,
    raw_fragment: String,
}

impl GoUrl {
    /// `URL.Host`, which includes the port.
    #[must_use]
    pub fn host(&self) -> String {
        String::from_utf8_lossy(&self.host).into_owned()
    }

    /// `URL.Hostname()`: without the port and the brackets of an IPv6 address.
    #[must_use]
    pub fn hostname(&self) -> String {
        let host = self.host();
        let host = match host.rfind(':') {
            Some(colon) if valid_optional_port(&host[colon..]) => &host[..colon],
            _ => host.as_str(),
        };
        host.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_string()
    }

    /// Appends `path` as go does (`path.Join(u.Path, path)`) and puts the
    /// genesis id in place of each `{genesisID}`, also one in the address.
    pub fn join_path(&mut self, path: &str, genesis_id: &str) {
        const MACRO: &[u8] = b"{genesisID}";
        let joined = go_path_join(&self.path, path.as_bytes());
        self.path.clear();
        let mut rest = &joined[..];
        while let Some(i) = rest.windows(MACRO.len()).position(|w| w == MACRO) {
            self.path.extend_from_slice(&rest[..i]);
            self.path.extend_from_slice(genesis_id.as_bytes());
            rest = &rest[i + MACRO.len()..];
        }
        self.path.extend_from_slice(rest);
    }

    fn escaped_path(&self) -> String {
        if self.path == b"*" {
            return "*".to_string();
        }
        go_escaped(&self.raw_path, &self.path, Enc::Path)
    }
}

/// `URL.EscapedPath` and `EscapedFragment`: the text as it was written when it
/// still stands for the value, else the value escaped.
fn go_escaped(raw: &str, value: &[u8], mode: Enc) -> String {
    let as_written = !raw.is_empty()
        && raw
            .bytes()
            .all(|c| b"!$&'()*+,;=:@[]%".contains(&c) || !should_escape(c, mode))
        && go_unescape(raw.as_bytes(), mode).is_ok_and(|v| v == value);
    if as_written {
        raw.to_string()
    } else {
        go_escape(value, mode)
    }
}

/// `URL.String()`.
impl fmt::Display for GoUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        if !self.scheme.is_empty() {
            out = format!("{}:", self.scheme);
        }
        if !self.opaque.is_empty() {
            out.push_str(&self.opaque);
        } else {
            let no_authority = self.host.is_empty() && self.user.is_none();
            if !(no_authority && (self.scheme.is_empty() || self.omit_host)) {
                if !no_authority || !self.path.is_empty() {
                    out.push_str("//");
                }
                if let Some((name, password)) = &self.user {
                    out.push_str(&go_escape(name, Enc::UserPassword));
                    if let Some(password) = password {
                        out.push(':');
                        out.push_str(&go_escape(password, Enc::UserPassword));
                    }
                    out.push('@');
                }
                out.push_str(&go_escape(&self.host, Enc::Host));
            }
            let path = self.escaped_path();
            let mut path = path.as_str();
            if self.omit_host && no_authority && path.starts_with("//") {
                out.push_str("%2F");
                path = &path[1..];
            }
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                out.push('/');
            }
            if out.is_empty() && path.split('/').next().is_some_and(|s| s.contains(':')) {
                out.push_str("./");
            }
            out.push_str(path);
        }
        if self.force_query || !self.raw_query.is_empty() {
            out.push('?');
            out.push_str(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            out.push('#');
            out.push_str(&go_escaped(
                &self.raw_fragment,
                &self.fragment,
                Enc::Fragment,
            ));
        }
        f.write_str(&out)
    }
}

/// go's `strings.ToLower`, which maps each character to one character.
#[must_use]
pub fn go_to_lower(s: &str) -> String {
    s.chars().filter_map(|c| c.to_lowercase().next()).collect()
}

/// The URL go's HTTP client asks a peer for: the scheme, host and path prefix
/// of its address and `path` (`HTTPPAddressBoundTransport.RoundTrip`).
///
/// # Errors
///
/// The address does not parse.
pub fn http_peer_url(addr: &str, path: &str) -> Result<String, AddrParseError> {
    let parsed = parse_host_or_url(addr)?;
    let url = GoUrl {
        scheme: parsed.scheme,
        host: parsed.host,
        path: go_path_join(&parsed.path, path.as_bytes()),
        ..GoUrl::default()
    };
    Ok(url.to_string())
}

/// go's `path.Join` of two elements.
fn go_path_join(a: &[u8], b: &[u8]) -> Vec<u8> {
    let joined = match (a.is_empty(), b.is_empty()) {
        (true, true) => return Vec::new(),
        (true, false) => b.to_vec(),
        (false, true) => a.to_vec(),
        (false, false) => [a, b"/", b].concat(),
    };
    // path.Clean
    let rooted = joined.first() == Some(&b'/');
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in joined.split(|&c| c == b'/') {
        match part {
            b"" | b"." => {}
            b".." if parts.last().is_some_and(|p| *p != b"..") => {
                parts.pop();
            }
            b".." if rooted => {}
            _ => parts.push(part),
        }
    }
    let mut out = if rooted { b"/".to_vec() } else { Vec::new() };
    out.extend(parts.join(&b'/'));
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

/// Parses `addr` as either a bare `host:port` pair or a full URL.
///
/// A port of go's `ParseHostOrURL` (`network/addr/addr.go`) on top of a port of
/// the part of go 1.27's `net/url.Parse` it depends on ([`go_url_parse`]); the
/// `url` crate is WHATWG-strict and differs from go on host shapes, default
/// ports and error texts, so it is not used. Pinned to go by
/// `tests/addr_oracle.rs`.
pub fn parse_host_or_url(addr: &str) -> Result<GoUrl, AddrParseError> {
    // If the entire addr is "host:port" grab that right away.
    if matches_host_colon_port(addr) {
        return Ok(GoUrl {
            scheme: "http".to_string(),
            host: addr.into(),
            ..GoUrl::default()
        });
    }
    let first_err = match go_url_parse(addr) {
        Ok(parsed) => {
            if parsed.host.is_empty() {
                return Err(AddrParseError::NoHost);
            }
            return Ok(parsed);
        }
        Err(e) => e,
    };
    if ["http:", "https:", "ws:", "wss:", "://", "//"]
        .iter()
        .any(|p| addr.starts_with(p))
    {
        return Err(AddrParseError::UrlParse(first_err));
    }
    // This turns "[::]:4601" into "http://[::]:4601" which url.Parse can do
    match go_url_parse(&format!("http://{addr}")) {
        Ok(parsed) => {
            // https://datatracker.ietf.org/doc/html/rfc1123#section-2
            // first character is relaxed to allow either a letter or a digit
            let h = &parsed.host;
            if h.first() == Some(&b':') && (h.len() < 2 || h[1] != b':') {
                return Err(AddrParseError::ColonHost);
            }
            Ok(parsed)
        }
        // return original err, not our prefix altered try
        Err(_) => Err(AddrParseError::UrlParse(first_err)),
    }
}

// --- go 1.27 net/url ---------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Enc {
    Host,
    Zone,
    Path,
    UserPassword,
    Fragment,
    QueryComponent,
}

/// go's `shouldEscape` (reference implementation of its encoding table).
fn should_escape(c: u8, mode: Enc) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if matches!(mode, Enc::Host | Enc::Zone)
        && matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        )
    {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Enc::Path => return c == b'?',
            Enc::UserPassword => return matches!(c, b'@' | b'/' | b'?' | b':'),
            Enc::Fragment => return false,
            _ => {}
        },
        _ => {}
    }
    !(mode == Enc::Fragment && matches!(c, b'!' | b'(' | b')' | b'*'))
}

/// go's `escape`, for the modes in use here (no query).
fn go_escape(s: &[u8], mode: Enc) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s {
        if should_escape(c, mode) {
            out.push_str(&format!("%{c:02X}"));
        } else {
            out.push(char::from(c));
        }
    }
    out
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

/// go's `unescape`: validates `%XX` escapes (and, for host/zone, characters)
/// and returns the unescaped bytes.
fn go_unescape(s: &[u8], mode: Enc) -> Result<Vec<u8>, String> {
    let quote = go_quote_bytes;
    let mut i = 0;
    let mut out = Vec::with_capacity(s.len());
    while i < s.len() {
        match s[i] {
            b'%' => {
                if i + 2 >= s.len()
                    || !s[i + 1].is_ascii_hexdigit()
                    || !s[i + 2].is_ascii_hexdigit()
                {
                    let end = (i + 3).min(s.len());
                    return Err(format!("invalid URL escape {}", quote(&s[i..end])));
                }
                if mode == Enc::Host && unhex(s[i + 1]) < 8 && &s[i..i + 3] != b"%25" {
                    return Err(format!("invalid URL escape {}", quote(&s[i..i + 3])));
                }
                let v = unhex(s[i + 1]) << 4 | unhex(s[i + 2]);
                if mode == Enc::Zone
                    && &s[i..i + 3] != b"%25"
                    && v != b' '
                    && should_escape(v, Enc::Host)
                {
                    return Err(format!("invalid URL escape {}", quote(&s[i..i + 3])));
                }
                out.push(v);
                i += 3;
            }
            b'+' if mode == Enc::QueryComponent => {
                out.push(b' ');
                i += 1;
            }
            c => {
                if matches!(mode, Enc::Host | Enc::Zone) && c < 0x80 && should_escape(c, mode) {
                    return Err(format!(
                        "invalid character {} in host name",
                        quote(&s[i..i + 1])
                    ));
                }
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

/// go's `strconv.Quote` (`%q`) of a string that may hold invalid UTF-8:
/// printable runes as they are, the usual escapes, `\xNN` for ASCII control
/// bytes and for every byte of an invalid sequence, `\uNNNN` / `\UNNNNNNNN` for
/// non-printable runes. Go's `IsPrint` is [`go_is_print`].
pub fn go_quote_bytes(mut b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() + 2);
    out.push('"');
    while !b.is_empty() {
        let (valid, bad) = match std::str::from_utf8(b) {
            Ok(s) => (s, 0),
            Err(e) => {
                let n = e.valid_up_to();
                (
                    std::str::from_utf8(&b[..n]).unwrap_or(""),
                    e.error_len().unwrap_or(b.len() - n),
                )
            }
        };
        for c in valid.chars() {
            push_escaped(&mut out, c, '"');
        }
        let n = valid.len();
        for byte in &b[n..n + bad] {
            out.push_str(&format!("\\x{byte:02x}"));
        }
        b = &b[n + bad..];
    }
    out.push('"');
    out
}

pub(crate) fn go_quote(s: &str) -> String {
    go_quote_bytes(s.as_bytes())
}

/// go's `strconv.QuoteRune` (`%q` of a rune).
pub(crate) fn go_quote_char(c: char) -> String {
    let mut out = String::from('\'');
    push_escaped(&mut out, c, '\'');
    out.push('\'');
    out
}

/// One rune of a text between `quote`s.
fn push_escaped(out: &mut String, c: char, quote: char) {
    match c {
        c if c == quote || c == '\\' => {
            out.push('\\');
            out.push(c);
        }
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        ' '..='~' => out.push(c),
        c if (c as u32) < 0x80 => out.push_str(&format!("\\x{:02x}", c as u32)),
        c if go_is_print(c) => out.push(c),
        c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
        c => out.push_str(&format!("\\U{:08x}", c as u32)),
    }
}

/// go 1.27 `unicode.IsPrint` for a rune >= 0x80, from the table the go oracle
/// wrote (`go_print_table.rs`, `tools/network-oracle`).
pub(crate) fn go_is_print(c: char) -> bool {
    let c = c as u32;
    crate::go_print_table::NON_PRINT
        .binary_search_by(|&(lo, hi)| {
            if c < lo {
                std::cmp::Ordering::Greater
            } else if c > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_err()
}

/// go's `getScheme`: `Ok((scheme, rest))`.
fn go_get_scheme(raw: &str) -> Result<(&str, &str), String> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Ok(("", raw));
                }
            }
            b':' => {
                if i == 0 {
                    return Err("missing protocol scheme".to_string());
                }
                return Ok((&raw[..i], &raw[i + 1..]));
            }
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

/// go's `validOptionalPort`.
fn valid_optional_port(port: &str) -> bool {
    match port.as_bytes().split_first() {
        None => true,
        Some((b':', digits)) => digits.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    }
}

/// go's `validUserinfo`.
fn valid_userinfo(s: &str) -> bool {
    s.chars().all(|r| {
        r.is_ascii_alphanumeric()
            || matches!(
                r,
                '-' | '.'
                    | '_'
                    | ':'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | '%'
                    | '@'
            )
    })
}

/// go's `netip.ParseAddr` for the IPv6 shapes `parseHost` can hand it: the
/// address is accepted only when its first `.`, `:` or `%` is a `:` and
/// `parseIPv6` succeeds (anything else is an IPv4 address or an error, which
/// `parseHost` rejects either way).
fn go_ip_literal_is_ipv6(s: &str) -> Result<(), String> {
    match s.bytes().find(|b| matches!(b, b'.' | b':' | b'%')) {
        Some(b':') => go_parse_ipv6(s),
        _ => Err(format!("ParseAddr({}): unable to parse IP", go_quote(s))),
    }
}

/// go's `netip` `parseIPv6`.
fn go_parse_ipv6(input: &str) -> Result<(), String> {
    let bare = |msg: &str| Err(format!("ParseAddr({}): {msg}", go_quote(input)));
    // go names the place where it stopped, unless that is the end
    let err = |at: &[u8], msg: &str| {
        let at = match at {
            b"" => String::new(),
            at => format!(" (at {})", go_quote_bytes(at)),
        };
        Err(format!("ParseAddr({}): {msg}{at}", go_quote(input)))
    };
    let mut s = input.as_bytes();
    if let Some(i) = s.iter().position(|&b| b == b'%') {
        if i + 1 == s.len() {
            return bare("zone must be a non-empty string");
        }
        s = &s[..i];
    }
    let mut ellipsis: i32 = -1;
    if s.len() >= 2 && s[0] == b':' && s[1] == b':' {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return Ok(());
        }
    }
    let mut i: i32 = 0;
    while i < 16 {
        let mut off = 0usize;
        let mut acc: u32 = 0;
        while off < s.len() && s[off].is_ascii_hexdigit() {
            acc = (acc << 4) + u32::from(unhex(s[off]));
            if off > 3 {
                return err(s, "each group must have 4 or less digits");
            }
            if acc > 0xffff {
                return err(s, "IPv6 field has value >=2^16");
            }
            off += 1;
        }
        if off == 0 {
            return err(s, "each colon-separated field must have at least one digit");
        }
        if off < s.len() && s[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return err(
                    s,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                );
            }
            if i + 4 > 16 {
                return err(
                    s,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                );
            }
            if let Err((msg, at)) = go_parse_ipv4_fields(s) {
                return err(at, msg);
            }
            s = &[];
            i += 4;
            break;
        }
        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        if s[0] != b':' {
            return err(s, "unexpected character, want colon");
        } else if s.len() == 1 {
            return err(s, "colon must be followed by more characters");
        }
        s = &s[1..];
        if s[0] == b':' {
            if ellipsis >= 0 {
                return err(s, "multiple :: in address");
            }
            ellipsis = i;
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return err(s, "trailing garbage after address");
    }
    if i < 16 {
        if ellipsis < 0 {
            return bare("address string too short");
        }
    } else if ellipsis >= 0 {
        return bare("the :: must expand to at least one field of zeros");
    }
    Ok(())
}

/// go's `parseIPv4Fields`: four decimal fields of at most 255 without a leading
/// zero, else the reason and the place go names.
fn go_parse_ipv4_fields(s: &[u8]) -> Result<(), (&'static str, &[u8])> {
    let mut value = 0;
    let mut dots = 0;
    let mut digits = 0;
    for (i, &c) in s.iter().enumerate() {
        match c {
            b'0'..=b'9' => {
                if digits == 1 && value == 0 {
                    return Err(("IPv4 field has octet with leading zero", b""));
                }
                value = value * 10 + u32::from(c - b'0');
                digits += 1;
                if value > 255 {
                    return Err(("IPv4 field has value >255", b""));
                }
            }
            b'.' => {
                if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                    return Err(("IPv4 field must have at least one digit", &s[i..]));
                }
                if dots == 3 {
                    return Err(("IPv4 address too long", b""));
                }
                dots += 1;
                value = 0;
                digits = 0;
            }
            _ => return Err(("unexpected character", &s[i..])),
        }
    }
    if dots < 3 {
        return Err(("IPv4 address too short", b""));
    }
    Ok(())
}

/// go's `parseHost` (go 1.27: colons in an `http`/`https` host are strict, the
/// default for a module with `go 1.27`).
fn go_parse_host(scheme: &str, host: &str) -> Result<Vec<u8>, String> {
    let open = host.rfind('[');
    if matches!(open, Some(i) if i > 0) {
        return Err("invalid IP-literal".to_string());
    }
    if open == Some(0) {
        // an IP-Literal, e.g. "[fe80::1]", "[fe80::1%25en0]", "[fe80::1]:80"
        let Some(close) = host.rfind(']') else {
            return Err("missing ']' in host".to_string());
        };
        let colon_port = &host[close + 1..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {colon_port:?} after host"));
        }
        let unescaped_colon_port = go_unescape(colon_port.as_bytes(), Enc::Host)?;
        let hostname = &host[1..close];
        let unescaped_hostname = if let Some(z) = hostname.find("%25") {
            let hb = hostname.as_bytes();
            let mut h = go_unescape(&hb[..z], Enc::Host)?;
            h.extend(go_unescape(&hb[z..], Enc::Zone)?);
            h
        } else {
            go_unescape(hostname.as_bytes(), Enc::Host)?
        };
        go_ip_literal_is_ipv6(&String::from_utf8_lossy(&unescaped_hostname))
            .map_err(|e| format!("invalid host: {e}"))?;
        return Ok([b"[", &unescaped_hostname[..], b"]", &unescaped_colon_port].concat());
    }
    if let Some(first) = host.find(':') {
        let last = host.rfind(':').unwrap_or(first);
        let i = if last != first && !(scheme == "http" || scheme == "https") {
            last
        } else {
            first
        };
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {colon_port:?} after host"));
        }
    }
    go_unescape(host.as_bytes(), Enc::Host)
}

/// The user name and password of a URL, unescaped.
type Userinfo = (Vec<u8>, Option<Vec<u8>>);

/// go's `parseAuthority`.
fn go_parse_authority(
    scheme: &str,
    authority: &str,
) -> Result<(Option<Userinfo>, Vec<u8>), String> {
    let Some((userinfo, host)) = authority.rsplit_once('@') else {
        return Ok((None, go_parse_host(scheme, authority)?));
    };
    let host = go_parse_host(scheme, host)?;
    if !valid_userinfo(userinfo) {
        return Err("net/url: invalid userinfo".to_string());
    }
    let (name, password) = match userinfo.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (userinfo, None),
    };
    let unescape = |s: &str| go_unescape(s.as_bytes(), Enc::UserPassword);
    let user = (unescape(name)?, password.map(unescape).transpose()?);
    Ok((Some(user), host))
}

/// go's `setPath` and `setFragment`: the value, and the text as written when
/// escaping the value does not give it back.
fn go_unescape_keep(s: &str, mode: Enc) -> Result<(Vec<u8>, String), String> {
    let value = go_unescape(s.as_bytes(), mode)?;
    let raw = if go_escape(&value, mode) == s {
        String::new()
    } else {
        s.to_string()
    };
    Ok((value, raw))
}

/// go's `addr.IsMultiaddr`: a libp2p multiaddr. It starts with `/`, but not
/// with `//`, which is a scheme-relative URL.
#[must_use]
pub fn is_multiaddr(addr: &str) -> bool {
    starts_as_multiaddr(addr) && crate::go_multiaddr::parse(addr).is_ok()
}

fn starts_as_multiaddr(addr: &str) -> bool {
    addr.starts_with('/') && !addr.starts_with("//")
}

/// go's `ParseHostOrURLOrMultiaddr`: the host of a `host:port` or URL, or the
/// multiaddr as it is.
///
/// # Errors
///
/// go refuses the address.
pub fn parse_host_or_url_or_multiaddr(addr: &str) -> Result<String, AddrParseError> {
    if starts_as_multiaddr(addr) {
        return match crate::go_multiaddr::parse(addr) {
            Ok(_) => Ok(addr.to_string()),
            Err(why) => Err(AddrParseError::MultiaddrParse(why)),
        };
    }
    Ok(parse_host_or_url(addr)?.host())
}

/// go's `url.QueryUnescape`.
pub(crate) fn go_query_unescape(s: &str) -> Result<Vec<u8>, String> {
    go_unescape(s.as_bytes(), Enc::QueryComponent)
}

/// go 1.27 `net/url.Parse`, with go's error text (`parse "<url>": <reason>`).
///
/// # Errors
///
/// go refuses the URL.
pub fn go_url_parse(raw: &str) -> Result<GoUrl, String> {
    // Cut off #frag
    let (u, frag) = raw.split_once('#').unwrap_or((raw, ""));
    let mut url = go_url_parse_no_frag(u).map_err(|e| format!("parse {}: {e}", go_quote(u)))?;
    if !frag.is_empty() {
        (url.fragment, url.raw_fragment) = go_unescape_keep(frag, Enc::Fragment)
            .map_err(|e| format!("parse {}: {e}", go_quote(raw)))?;
    }
    Ok(url)
}

fn go_url_parse_no_frag(raw: &str) -> Result<GoUrl, String> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err("net/url: invalid control character in URL".to_string());
    }
    let mut url = GoUrl::default();
    if raw == "*" {
        url.path = b"*".to_vec();
        return Ok(url);
    }
    let (scheme, mut rest) = go_get_scheme(raw)?;
    url.scheme = scheme.to_ascii_lowercase();
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some((r, query)) = rest.split_once('?') {
        rest = r;
        url.raw_query = query.to_string();
    }
    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            // rootless paths per RFC 3986 are opaque
            url.opaque = rest.to_string();
            return Ok(url);
        }
        // Avoid confusion with malformed schemes, like cache_object:foo/bar.
        if rest.split('/').next().is_some_and(|seg| seg.contains(':')) {
            return Err("first path segment in URL cannot contain colon".to_string());
        }
    }
    if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let authority = &rest[2..];
        let end = authority.find('/').unwrap_or(authority.len());
        (url.user, url.host) = go_parse_authority(&url.scheme, &authority[..end])?;
        rest = &authority[end..];
    } else if !url.scheme.is_empty() && rest.starts_with('/') {
        url.omit_host = true;
    }
    (url.path, url.raw_path) = go_unescape_keep(rest, Enc::Path)?;
    Ok(url)
}

/// The keys and values of a query, unescaped.
pub type QueryPairs = Vec<(Vec<u8>, Vec<u8>)>;

/// go's default of the GODEBUG setting urlmaxqueryparams.
const MAX_QUERY_PARAMS: usize = 10_000;

/// go's `URL.Query()`: the pairs in the order written. A pair that go cannot
/// read is left out, and so are all when there are too many.
#[must_use]
pub fn go_query_values(query: &str) -> QueryPairs {
    if query.matches('&').count() + 1 > MAX_QUERY_PARAMS {
        return Vec::new();
    }
    let pairs = query.split('&');
    let pairs = pairs.filter(|p| !p.is_empty() && !p.contains(';'));
    pairs
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((go_query_unescape(key).ok()?, go_query_unescape(value).ok()?))
        })
        .collect()
}

/// The path of a request as go keeps it: `URL.Path`, and whether `URL.RawPath`
/// is set because `raw` is not how go would write that path. `None` when an
/// escape is malformed, which go's server refuses before any handler.
#[must_use]
pub fn go_request_path(raw: &str) -> Option<(Vec<u8>, bool)> {
    let path = go_path_unescape(raw)?;
    let raw_path = go_escape(&path, Enc::Path) != raw;
    Some((path, raw_path))
}

/// go's `url.PathUnescape`.
#[must_use]
pub fn go_path_unescape(raw: &str) -> Option<Vec<u8>> {
    // `encodePathSegment` and `encodePath` are read alike
    go_unescape(raw.as_bytes(), Enc::Path).ok()
}

/// go's `url.ParseQuery`: the pairs in the order written, or the first error.
///
/// # Errors
///
/// go refuses the query (it also returns the pairs that were fine; no caller
/// here uses them).
pub fn go_parse_query(query: &str) -> Result<QueryPairs, String> {
    if query.matches('&').count() + 1 > MAX_QUERY_PARAMS {
        return Err("number of URL query parameters exceeded limit".to_string());
    }
    // go reports it even when an earlier pair has another error
    if query.contains(';') {
        return Err("invalid semicolon separator in query".to_string());
    }
    let unescape = |s: &str| go_unescape(s.as_bytes(), Enc::QueryComponent);
    let mut pairs = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.push((unescape(key)?, unescape(value)?));
    }
    Ok(pairs)
}
