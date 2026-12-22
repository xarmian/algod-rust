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

//! The two checks go's `crypto/x509` `Certificate.Verify` runs on the leaf
//! before it builds a chain (issue #2507), with go's error texts: the
//! validity period (`isValid`: `x509: certificate has expired or is not yet
//! valid: current time T is after|before T`) and the host name
//! (`VerifyHostname`: `HostnameError`). They come first in go, so an
//! untrusted certificate that is also expired, or for another name, is
//! reported as that and not as `signed by unknown authority`.

use std::net::IpAddr;

use algo_types::raw_text;

/// What `Verify` reads of one certificate.
#[derive(Debug, Default)]
pub struct Cert<'a> {
    pub(crate) der: &'a [u8],
    /// The `tbsCertificate` element, header included (the signed bytes).
    pub(crate) tbs: &'a [u8],
    serial: &'a [u8],
    pub(crate) issuer: &'a [u8],
    pub(crate) subject: &'a [u8],
    /// The `SubjectPublicKeyInfo`, header included.
    pub(crate) spki: &'a [u8],
    /// The `AlgorithmIdentifier` of the public key, header included.
    pub(crate) spki_alg: &'a [u8],
    /// The public key bits.
    pub(crate) public_key: &'a [u8],
    /// The `AlgorithmIdentifier` of the signature, header included.
    pub(crate) sig_alg: &'a [u8],
    pub(crate) signature: &'a [u8],
    /// `NotBefore` and `NotAfter`, Unix seconds.
    not_before: i64,
    not_after: i64,
    pub(crate) version3: bool,
    /// `basicConstraints`: whether present, `cA`, and `pathLenConstraint`.
    pub(crate) bc_valid: bool,
    pub(crate) is_ca: bool,
    pub(crate) max_path_len: Option<u64>,
    /// `keyUsage` bits (first byte), 0 when absent.
    pub(crate) key_usage: u8,
    /// `extKeyUsage` OIDs.
    pub(crate) eku: Vec<&'a [u8]>,
    pub(crate) subject_key_id: &'a [u8],
    pub(crate) authority_key_id: &'a [u8],
    /// The `subjectAltName` extension's value.
    pub(crate) san: Option<&'a [u8]>,
    dns: Vec<&'a [u8]>,
    ips: Vec<IpAddr>,
    pub(crate) has_name_constraints: bool,
    pub(crate) unhandled_critical: bool,
}

/// One DER element: its tag, its content and what follows it.
pub(crate) fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)?;
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, b.get(hdr..end)?, b.get(end..)?))
}

/// The element `b` starts with, header included, and what follows it.
fn whole(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, _, rest) = tlv(b)?;
    Some((&b[..b.len() - rest.len()], rest))
}

/// The elements of `b`, one after the other; the last is `None` when `b` is cut.
fn elements(mut b: &[u8]) -> impl Iterator<Item = Option<(u8, &[u8])>> {
    std::iter::from_fn(move || {
        if b.is_empty() {
            return None;
        }
        let Some((tag, body, rest)) = tlv(b) else {
            b = &[];
            return Some(None);
        };
        b = rest;
        Some(Some((tag, body)))
    })
}

/// The bits of a `BIT STRING` of whole bytes.
fn bit_string(b: &[u8]) -> Option<&[u8]> {
    match tlv(b)? {
        (0x03, [0, bits @ ..], _) => Some(bits),
        _ => None,
    }
}

/// The last arc of an OID below 2.5.29, `id-ce`.
fn id_ce(oid: &[u8]) -> Option<u8> {
    match oid {
        [0x55, 0x1d, n] => Some(*n),
        _ => None,
    }
}

const OID_AUTHORITY_INFO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

impl<'a> Cert<'a> {
    /// The parsed certificate, or `None` when the DER is not one this reads.
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let (_, cert, _) = tlv(der)?;
        let (tbs_tlv, after_tbs) = whole(cert)?;
        let (_, tbs, _) = tlv(tbs_tlv)?;
        let (sig_alg, signature) = whole(after_tbs)?;
        let mut c = Cert {
            der,
            tbs: tbs_tlv,
            sig_alg,
            signature: bit_string(signature)?,
            ..Cert::default()
        };
        let mut rest = tbs;
        if let (0xa0, v, after) = tlv(rest)? {
            c.version3 = tlv(v)?.1 == [2];
            rest = after;
        }
        let (_, serial, rest) = tlv(rest)?;
        let (_, _signature_algorithm, rest) = tlv(rest)?;
        let (issuer, rest) = whole(rest)?;
        let (_, validity, rest) = tlv(rest)?;
        let (t1, nb, v) = tlv(validity)?;
        let (t2, na, _) = tlv(v)?;
        let (subject, rest) = whole(rest)?;
        let (spki, rest) = whole(rest)?;
        let (spki_alg, key) = whole(tlv(spki)?.1)?;
        c.serial = serial;
        c.issuer = issuer;
        c.not_before = parse_time(t1, nb)?;
        c.not_after = parse_time(t2, na)?;
        c.subject = subject;
        c.spki = spki;
        c.spki_alg = spki_alg;
        c.public_key = bit_string(key)?;
        // the optional [1] and [2] unique ids, and [3] the extensions
        for part in elements(rest) {
            let (tag, body) = part?;
            if tag == 0xa3 {
                for ext in elements(tlv(body)?.1) {
                    c.extension(ext?.1)?;
                }
            }
        }
        Some(c)
    }

    /// go's `processExtensions` of one extension.
    fn extension(&mut self, ext: &'a [u8]) -> Option<()> {
        let (_, oid, e) = tlv(ext)?;
        let (mut tag, mut value, rest) = tlv(e)?;
        let mut critical = false;
        if tag == 0x01 {
            critical = value == [0xff];
            (tag, value, _) = tlv(rest)?;
        }
        if tag != 0x04 {
            return None;
        }
        let mut handled = true;
        match id_ce(oid) {
            Some(14) => self.subject_key_id = tlv(value)?.1,
            Some(15) => {
                let (0x03, bits, _) = tlv(value)? else {
                    return None;
                };
                self.key_usage = bits.get(1).copied().unwrap_or(0);
            }
            Some(17) => {
                self.san = Some(value);
                handled = false;
                for name in elements(tlv(value)?.1) {
                    let (tag, name) = name?;
                    match tag {
                        0x82 => self.dns.push(name),
                        0x87 if name.len() == 4 => {
                            self.ips.push(<[u8; 4]>::try_from(name).ok()?.into());
                        }
                        0x87 => self.ips.push(<[u8; 16]>::try_from(name).ok()?.into()),
                        // an email address, a URI
                        0x81 | 0x86 => {}
                        _ => continue,
                    }
                    handled = true;
                }
            }
            Some(19) => {
                self.bc_valid = true;
                let (_, mut seq, _) = tlv(value)?;
                if let Some((0x01, b, after)) = tlv(seq) {
                    self.is_ca = b == [0xff];
                    seq = after;
                }
                if let Some((0x02, n, _)) = tlv(seq) {
                    if n.len() > 4 || n.first().is_some_and(|b| b & 0x80 != 0) {
                        return None;
                    }
                    self.max_path_len = Some(n.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)));
                }
            }
            Some(30) => self.has_name_constraints = true,
            // CRL distribution points, certificate policies
            Some(31 | 32) => {}
            Some(35) => {
                if let Some((0x80, id, _)) = tlv(tlv(value)?.1) {
                    self.authority_key_id = id;
                }
            }
            Some(37) => {
                for oid in elements(tlv(value)?.1) {
                    let (0x06, oid) = oid? else {
                        return None;
                    };
                    self.eku.push(oid);
                }
            }
            _ => handled = oid == OID_AUTHORITY_INFO,
        }
        self.unhandled_critical |= critical && !handled;
        Some(())
    }

    /// go's `Subject.CommonName` (the last one) and `Subject.Organization[0]`.
    fn subject_names(&self) -> (String, Option<String>) {
        let (mut common_name, mut organization) = (String::new(), None);
        let rdns = tlv(self.subject).map_or(&[][..], |(_, rdns, _)| rdns);
        for (_, set) in elements(rdns).flatten() {
            for (_, attribute) in elements(set).flatten() {
                let Some((_, [0x55, 0x04, kind], value)) = tlv(attribute) else {
                    continue;
                };
                let Some(text) = tlv(value).and_then(|(tag, v, _)| asn1_string(tag, v)) else {
                    continue;
                };
                match kind {
                    3 => common_name = text,
                    10 if organization.is_none() => organization = Some(text),
                    _ => {}
                }
            }
        }
        (common_name, organization)
    }

    /// How go's `UnknownAuthorityError` calls this certificate.
    pub(crate) fn display_name(&self) -> String {
        let (common_name, organization) = self.subject_names();
        if !common_name.is_empty() {
            return common_name;
        }
        organization.unwrap_or_else(|| format!("serial:{}", decimal(self.serial)))
    }

    /// go's `isValid` period check at `now` (Unix seconds): the text of its
    /// error, without the `tls: failed to verify certificate: ` prefix.
    pub(crate) fn validity_error(&self, now: i64) -> Option<String> {
        let (what, other) = if now < self.not_before {
            ("before", self.not_before)
        } else if now > self.not_after {
            ("after", self.not_after)
        } else {
            return None;
        };
        Some(format!(
            "x509: certificate has expired or is not yet valid: current time {} is {what} {}",
            rfc3339(now, local_offset(now)),
            rfc3339(other, 0)
        ))
    }

    /// The checks `Verify` runs on the leaf before it builds a chain, for a
    /// server called `host` (a name or an IP address, no port): the text of
    /// its error, or `None`.
    pub fn leaf_error(&self, host: &str, now: i64) -> Option<String> {
        if self.unhandled_critical {
            return Some("x509: unhandled critical extension".to_string());
        }
        self.validity_error(now).or_else(|| self.name_error(host))
    }

    /// go's `VerifyHostname`: the text of its `HostnameError`.
    fn name_error(&self, host: &str) -> Option<String> {
        let bare = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(inner) if !inner.is_empty() => inner,
            _ => host,
        };
        if let Some(ip) = parse_addr(bare) {
            let ips: Vec<IpAddr> = self.ips.iter().map(IpAddr::to_canonical).collect();
            return (!ips.contains(&ip)).then(|| self.name_mismatch(&ip.to_string(), Some(&ips)));
        }
        let candidate = host.to_ascii_lowercase();
        let valid_candidate = valid_hostname(&candidate, false);
        let matches = |name: &&[u8]| {
            let name = name.to_ascii_lowercase();
            match std::str::from_utf8(&name) {
                Ok(pattern) if valid_candidate && valid_hostname(pattern, true) => {
                    match_hostnames(pattern, &candidate)
                }
                _ => {
                    !matches!(&name[..], b"" | b".")
                        && candidate != "."
                        && name == candidate.as_bytes()
                }
            }
        };
        if self.dns.iter().any(matches) {
            return None;
        }
        Some(self.name_mismatch(host, None))
    }

    /// The text of go's `HostnameError` for `host`, `ips` when it is one.
    fn name_mismatch(&self, host: &str, ips: Option<&[IpAddr]>) -> String {
        /// `maxNamesIncluded`.
        const MAX_NAMES: usize = 100;
        if self.san.is_none()
            && match_hostnames(
                &self.subject_names().0.to_ascii_lowercase(),
                &host.to_ascii_lowercase(),
            )
        {
            return "x509: certificate relies on legacy Common Name field, use SANs instead"
                .to_string();
        }
        let valid = match ips {
            Some([]) => {
                return format!(
                    "x509: cannot validate certificate for {host} because it doesn't contain any IP SANs"
                )
            }
            Some(ips) if ips.len() >= MAX_NAMES => {
                return format!(
                    "x509: certificate is valid for {} IP SANs, but none matched {host}",
                    ips.len()
                )
            }
            Some(ips) => {
                let ips: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
                ips.join(", ")
            }
            None if self.dns.len() >= MAX_NAMES => {
                return format!(
                    "x509: certificate is valid for {} names, but none matched {host}",
                    self.dns.len()
                )
            }
            None => raw_text::encode(&self.dns.join(&b", "[..])).into_owned(),
        };
        if valid.is_empty() {
            return format!(
                "x509: certificate is not valid for any names, but wanted to match {host}"
            );
        }
        format!("x509: certificate is valid for {valid}, not {host}")
    }
}

/// go's `netip.ParseAddr`, an IPv6 zone left out, an IPv4 address in IPv6 form
/// as the IPv4 address `net.IP` takes it for.
fn parse_addr(text: &str) -> Option<IpAddr> {
    let ip = match text.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => IpAddr::V6(ip.parse().ok()?),
        _ => text.parse().ok()?,
    };
    Some(ip.to_canonical())
}

/// go's `parseASN1String`, `None` for a type that has no text.
fn asn1_string(tag: u8, b: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, NumericString, PrintableString, IA5String
        0x0c | 0x12 | 0x13 | 0x16 => Some(raw_text::encode(b).into_owned()),
        // T61String, read as Latin-1
        0x14 => Some(b.iter().map(|&c| char::from(c)).collect()),
        // BMPString
        0x1e => {
            let units = b
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[c.len() - 1]]));
            let text: String = char::decode_utf16(units)
                .map(|r| r.unwrap_or('\u{fffd}'))
                .collect();
            Some(text.strip_suffix('\0').unwrap_or(&text).to_string())
        }
        _ => None,
    }
}

/// The decimal digits of a DER integer that is not negative.
fn decimal(b: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in b {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) * 256;
            *d = (carry % 10) as u8;
            carry /= 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

/// A `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`).
fn parse_time(tag: u8, b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| rest.get(i..i + 2)?.parse::<i64>().ok();
    let (mon, day, h, m, sec) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    Some(days_from_civil(year, mon, day) * 86400 + h * 3600 + m * 60 + sec)
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The date of a day count (the inverse of [`days_from_civil`]).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// go's `time.Format(time.RFC3339)` of `unix` in a zone `offset` seconds east
/// of UTC (`Z` at 0).
pub fn rfc3339(unix: i64, offset: i32) -> String {
    let t = unix + i64::from(offset);
    let (y, mo, d) = civil_from_days(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    let zone = if offset == 0 {
        "Z".to_string()
    } else {
        let sign = if offset < 0 { '-' } else { '+' };
        let a = offset.unsigned_abs();
        format!("{sign}{:02}:{:02}", a / 3600, a % 3600 / 60)
    };
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}{zone}",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

/// The local zone's offset east of UTC at `unix` (go prints the current time
/// in its local zone).
pub fn local_offset(unix: i64) -> i32 {
    let t = unix as libc::time_t;
    // SAFETY: `tm` is plain data that `localtime_r` fills; `t` is a valid
    // time_t.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return 0;
        }
        tm.tm_gmtoff as i32
    }
}

/// go's `validHostname`: letters, digits, `-` (not first) and `_`, a whole
/// leftmost `*` when it is a pattern, a final dot when it is not.
fn valid_hostname(host: &str, pattern: bool) -> bool {
    let host = if pattern {
        host
    } else {
        host.strip_suffix('.').unwrap_or(host)
    };
    host != "*"
        && host.split('.').enumerate().all(|(i, part)| {
            (pattern && i == 0 && part == "*")
                || (!part.is_empty()
                    && !part.starts_with('-')
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'))
        })
}

/// go's `matchHostnames` of two lower case names: `*` as the leftmost label
/// matches any one label.
fn match_hostnames(pattern: &str, host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let p: Vec<&str> = pattern.split('.').collect();
    let h: Vec<&str> = host.split('.').collect();
    !pattern.is_empty()
        && p.len() == h.len()
        && (p.iter().zip(&h).enumerate()).all(|(i, (pl, hl))| (i == 0 && *pl == "*") || pl == hl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_round_trip() {
        for t in [0i64, 1577836800, 4070908800, 1795301392, -86400] {
            let days = t.div_euclid(86400);
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(rfc3339(1577836800, 0), "2020-01-01T00:00:00Z");
        assert_eq!(rfc3339(4070908800, 0), "2099-01-01T00:00:00Z");
        assert_eq!(rfc3339(1577836800, 3600), "2020-01-01T01:00:00+01:00");
        assert_eq!(
            rfc3339(1577836800, -5 * 3600 - 1800),
            "2019-12-31T18:30:00-05:30"
        );
    }
}
