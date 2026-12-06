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

//! Peer identity management for the libp2p P2P transport.
//!
//! Mirrors go-algorand's `network/p2p/peerID.go` `GetPrivKey` semantics: a
//! node's libp2p [`Keypair`] (and therefore its [`PeerId`]) is loaded from a
//! user-supplied path, falls back to a default path inside the node's data
//! directory, and — if neither exists — a fresh Ed25519 key is generated. The
//! freshly generated key is persisted to the default path only when the
//! caller opts in (`persist_peer_id`, matching go's `cfg.P2PPersistPeerID`),
//! so ephemeral nodes (most tests, `--data-dir`-less runs) get a new PeerId
//! every start while long-running nodes keep a stable one across restarts.
//!
//! The key file is go's: a PEM `PRIVATE KEY` block holding the PKCS#8
//! encoding of the Ed25519 key (issue #2740), read and refused exactly as go's
//! `loadPrivateKeyFromFile` does (`go_oracle_rows` replays go's answers), so a
//! data directory or a `P2PPrivateKeyLocation` file moves between the two
//! nodes with the same peer ID.
//!
//! Reference: `../go-algorand/network/p2p/peerID.go` (`GetPrivKey`,
//! `loadPrivateKeyFromFile`, `writePrivateKeyToFile`, `generatePrivKey`).

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use libp2p::identity::Keypair;

use crate::errors::P2pError;

/// Default filename (relative to the node's data directory) that a
/// generated peer identity key is persisted to.
///
/// Go: `p2p.DefaultPrivKeyPath = "peerIDPrivKey.key"`.
pub const DEFAULT_PRIV_KEY_FILENAME: &str = "peerIDPrivKey.key";

/// Configuration controlling how the P2P peer identity key is sourced.
#[derive(Debug, Clone, Default)]
pub struct IdentityConfig {
    /// Explicit path to a private key file. Takes priority over everything
    /// else when set. Go: `cfg.P2PPrivateKeyLocation`.
    pub private_key_path: Option<PathBuf>,

    /// The node's data directory. When set (and `private_key_path` is not),
    /// `<data_dir>/peerIDPrivKey.key` is checked next and used as the
    /// persistence target for a freshly generated key.
    pub data_dir: Option<PathBuf>,

    /// Whether a freshly generated key should be written to the default
    /// path so the PeerId is stable across restarts. Go: `cfg.P2PPersistPeerID`.
    pub persist_peer_id: bool,
}

/// Load or create the node's libp2p [`Keypair`], following the same
/// precedence as go-algorand's `GetPrivKey`:
///
/// 1. `private_key_path`, if set — load from there (error if missing/invalid).
/// 2. `<data_dir>/peerIDPrivKey.key`, if it exists — load from there.
/// 3. Otherwise generate a new Ed25519 key, persisting it to the default
///    path when `persist_peer_id` is set and a `data_dir` is configured.
pub fn get_or_create_keypair(cfg: &IdentityConfig) -> Result<Keypair, P2pError> {
    if let Some(path) = &cfg.private_key_path {
        return load_keypair_from_file(path);
    }

    let default_path = cfg
        .data_dir
        .as_ref()
        .map(|dir| dir.join(DEFAULT_PRIV_KEY_FILENAME));

    if let Some(path) = &default_path {
        if path.exists() {
            return load_keypair_from_file(path);
        }
    }

    let keypair = Keypair::generate_ed25519();
    if cfg.persist_peer_id {
        if let Some(path) = &default_path {
            write_keypair_to_file(path, &keypair)?;
        }
    }
    Ok(keypair)
}

/// go's PEM block type for the key file (`peerID.go` `pemBlockType`).
const PEM_BLOCK_TYPE: &str = "PRIVATE KEY";

/// Read the key file at `path` as go's `loadPrivateKeyFromFile`
/// (`network/p2p/peerID.go`) does: the first PEM block of the file
/// (`pem.Decode`) must be a `PRIVATE KEY` block holding a PKCS#8 Ed25519
/// key (`x509.ParsePKCS8PrivateKey`). go reads nothing else, so neither does
/// this (issue #2740); the errors are go's texts.
fn load_keypair_from_file(path: &Path) -> Result<Keypair, P2pError> {
    let bytes = std::fs::read(path)?;
    let mut seed =
        go_key_file_seed(&bytes, &path.display().to_string()).map_err(P2pError::KeyDecode)?;
    Keypair::ed25519_from_bytes(&mut seed).map_err(|e| P2pError::KeyDecode(e.to_string()))
}

/// The Ed25519 seed in a go key file, or go's error for it. `path` is the
/// name go's PEM error carries.
fn go_key_file_seed(bytes: &[u8], path: &str) -> Result<[u8; 32], String> {
    match go_pem::decode(bytes) {
        Some((typ, der)) if typ == PEM_BLOCK_TYPE.as_bytes() => go_pkcs8::ed25519_seed(&der),
        _ => Err(format!("failed to PEM decode private key at {path}")),
    }
}

/// `keypair` as go's `writePrivateKeyToFile` writes it: `pem.Encode` of a
/// `PRIVATE KEY` block holding `x509.MarshalPKCS8PrivateKey` of the Ed25519
/// key (RFC 8410), base64 wrapped at 64 columns.
pub fn encode_go_key_file(keypair: &Keypair) -> Result<String, P2pError> {
    let ed = keypair.clone().try_into_ed25519().map_err(|e| {
        P2pError::KeyDecode(format!(
            "incompatible private key type, expecting ed25519: {e}"
        ))
    })?;
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(ed.secret().as_ref());
    let b64 = go_pem::base64_encode(&der);
    let mut out = format!("-----BEGIN {PEM_BLOCK_TYPE}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {PEM_BLOCK_TYPE}-----\n"));
    Ok(out)
}

/// Write `keypair` to `path` in go's format ([`encode_go_key_file`]),
/// creating parent directories if needed and restricting file permissions to
/// the owner on Unix (go: `os.OpenFile(path, ..., 0600)`).
pub fn write_keypair_to_file(path: &Path, keypair: &Keypair) -> Result<(), P2pError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, encode_go_key_file(keypair)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }

    Ok(())
}

/// go's `encoding/pem` decoder and the base64 it uses.
mod go_pem {
    const PEM_START: &[u8] = b"\n-----BEGIN ";
    const PEM_END: &[u8] = b"\n-----END ";
    const PEM_END_OF_LINE: &[u8] = b"-----";

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).rposition(|w| w == needle)
    }

    fn trim_right_space_tab(mut s: &[u8]) -> &[u8] {
        while let Some((&last, rest)) = s.split_last() {
            if last == b' ' || last == b'\t' {
                s = rest;
            } else {
                break;
            }
        }
        s
    }

    fn trim_space(s: &[u8]) -> &[u8] {
        let is_space = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
        let start = s.iter().position(|c| !is_space(c)).unwrap_or(s.len());
        let end = s
            .iter()
            .rposition(|c| !is_space(c))
            .map_or(start, |i| i + 1);
        &s[start..end]
    }

    /// go `getLine`: the line without its `\n` / `\r\n` and trailing spaces
    /// and tabs, the rest, and how many bytes were consumed.
    fn get_line(data: &[u8]) -> (&[u8], &[u8], usize) {
        let (mut i, j) = match data.iter().position(|&c| c == b'\n') {
            None => (data.len(), data.len()),
            Some(i) => (i, i + 1),
        };
        if j > i && i > 0 && data[i - 1] == b'\r' {
            i -= 1;
        }
        (trim_right_space_tab(&data[..i]), &data[j..], j)
    }

    /// go `pem.Decode`: the type and bytes of the first well-formed block.
    pub(super) fn decode(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut rest: &[u8] = data;
        let mut end_trailer_index: isize = 0;
        loop {
            if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
                return None;
            }
            rest = &rest[end_trailer_index as usize..];
            let mut end_index = find(rest, PEM_END)? as isize;
            end_trailer_index = end_index + PEM_END.len() as isize;
            let begin_index = match rfind(&rest[..end_index as usize], &PEM_START[1..]) {
                Some(b) if b == 0 || rest[b - 1] == b'\n' => b,
                _ => continue,
            };
            let skip = (begin_index + PEM_START.len() - 1) as isize;
            rest = &rest[skip as usize..];
            end_index -= skip;
            end_trailer_index -= skip;

            let (type_line, after, consumed) = get_line(rest);
            rest = after;
            end_index -= consumed as isize;
            end_trailer_index -= consumed as isize;
            if !type_line.ends_with(PEM_END_OF_LINE) {
                continue;
            }
            let typ = &type_line[..type_line.len() - PEM_END_OF_LINE.len()];

            let mut headers = 0usize;
            loop {
                if rest.is_empty() {
                    return None;
                }
                let (line, next, consumed) = get_line(rest);
                let Some(colon) = line.iter().position(|&c| c == b':') else {
                    break;
                };
                let _ = (trim_space(&line[..colon]), trim_space(&line[colon + 1..]));
                headers += 1;
                rest = next;
                end_index -= consumed as isize;
                end_trailer_index -= consumed as isize;
            }
            if headers > 0 && end_index < 0 {
                continue;
            }

            // go slices `rest[endTrailerIndex:]` here; a header loop that ran
            // past the END line leaves the index negative, which go would
            // panic on, but `endIndex < 0` above has already skipped that.
            if end_trailer_index < 0 {
                continue;
            }
            let end_trailer = &rest[end_trailer_index as usize..];
            let end_trailer_len = typ.len() + PEM_END_OF_LINE.len();
            if end_trailer.len() < end_trailer_len {
                continue;
            }
            let rest_of_end_line = &end_trailer[end_trailer_len..];
            let end_trailer = &end_trailer[..end_trailer_len];
            if !end_trailer.starts_with(typ) || !end_trailer.ends_with(PEM_END_OF_LINE) {
                continue;
            }
            if !get_line(rest_of_end_line).0.is_empty() {
                continue;
            }

            let mut bytes = Vec::new();
            if end_index > 0 {
                let b64: Vec<u8> = rest[..end_index as usize]
                    .iter()
                    .copied()
                    .filter(|&c| c != b' ' && c != b'\t')
                    .collect();
                match base64_decode(&b64) {
                    Some(b) => bytes = b,
                    None => continue,
                }
            }
            return Some((typ.to_vec(), bytes));
        }
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn base64_encode(data: &[u8]) -> String {
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
                if i <= chunk.len() {
                    out.push(ALPHABET[((n >> shift) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// go `base64.StdEncoding.Decode`: `\r` and `\n` are skipped anywhere,
    /// the input must be whole padded quanta, nothing may follow the padding.
    /// Non-zero trailing bits are accepted (the encoding is not `Strict`).
    pub(crate) fn base64_decode(data: &[u8]) -> Option<Vec<u8>> {
        let clean: Vec<u8> = data
            .iter()
            .copied()
            .filter(|&c| c != b'\r' && c != b'\n')
            .collect();
        if !clean.len().is_multiple_of(4) {
            return None;
        }
        let mut out = Vec::with_capacity(clean.len() / 4 * 3);
        let quanta = clean.len() / 4;
        for (q, chunk) in clean.chunks(4).enumerate() {
            let mut n = 0u32;
            let mut pad = 0;
            for (i, &c) in chunk.iter().enumerate() {
                let v = if c == b'=' {
                    // padding only in the last quantum, in its last two places
                    if q + 1 != quanta || i < 2 {
                        return None;
                    }
                    pad += 1;
                    0
                } else {
                    if pad > 0 {
                        return None;
                    }
                    ALPHABET.iter().position(|&a| a == c)? as u32
                };
                n = (n << 6) | v;
            }
            let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
            out.extend_from_slice(&bytes[..3 - pad]);
        }
        Some(out)
    }
}

/// go's `x509.ParsePKCS8PrivateKey` (`crypto/x509/pkcs8.go`) as far as
/// `loadPrivateKeyFromFile` can tell its results apart: the Ed25519 seed, or
/// the error text go returns (for a valid key of another type, the
/// `unsupported private key type` text of `peerID.go`).
mod go_pkcs8 {
    /// One DER element: tag byte, contents, the whole encoding, the rest.
    struct Tlv<'a> {
        tag: u8,
        content: &'a [u8],
        full: &'a [u8],
        rest: &'a [u8],
    }

    /// go `asn1.parseTagAndLength` plus the bounds check of `parseField`.
    fn tlv(data: &[u8]) -> Result<Tlv<'_>, String> {
        let truncated = || "asn1: syntax error: sequence truncated".to_string();
        let tag = *data.first().ok_or_else(truncated)?;
        if tag & 0x1f == 0x1f {
            return Err("asn1: structure error: tags don't match".to_string());
        }
        let first = *data.get(1).ok_or_else(truncated)?;
        let (len, header) = if first & 0x80 == 0 {
            (first as usize, 2)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 {
                return Err("asn1: syntax error: indefinite length found (not DER)".to_string());
            }
            let mut len = 0usize;
            for i in 0..n {
                let b = *data.get(2 + i).ok_or_else(truncated)?;
                if len >= 1 << 23 {
                    return Err("asn1: structure error: length too large".to_string());
                }
                len = (len << 8) | b as usize;
                if len == 0 {
                    return Err(
                        "asn1: structure error: superfluous leading zeros in length".to_string()
                    );
                }
            }
            if len < 0x80 {
                return Err("asn1: structure error: non-minimal length".to_string());
            }
            (len, 2 + n)
        };
        if data.len() - header < len {
            return Err("asn1: syntax error: data truncated".to_string());
        }
        Ok(Tlv {
            tag,
            content: &data[header..header + len],
            full: &data[..header + len],
            rest: &data[header + len..],
        })
    }

    fn expect(data: &[u8], tag: u8) -> Result<Tlv<'_>, String> {
        let t = tlv(data)?;
        if t.tag != tag {
            return Err("asn1: structure error: tags don't match".to_string());
        }
        Ok(t)
    }

    /// go `checkInteger` + `parseInt64` (an `int` field).
    fn check_int(b: &[u8]) -> Result<(), String> {
        if b.is_empty() {
            return Err("asn1: structure error: empty integer".to_string());
        }
        if b.len() > 1 && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xff && b[1] & 0x80 != 0)) {
            return Err("asn1: structure error: integer not minimally-encoded".to_string());
        }
        if b.len() > 8 {
            return Err("asn1: structure error: integer too large".to_string());
        }
        Ok(())
    }

    /// go `parseObjectIdentifier`, as the dotted string `%v` prints.
    fn oid(b: &[u8]) -> Result<String, String> {
        if b.is_empty() {
            return Err("asn1: syntax error: zero length OBJECT IDENTIFIER".to_string());
        }
        let mut parts: Vec<u64> = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let mut v: u64 = 0;
            let mut shifted = 0;
            loop {
                let c = *b
                    .get(i)
                    .ok_or_else(|| "asn1: syntax error: truncated base 128 integer".to_string())?;
                if shifted == 0 && c == 0x80 {
                    return Err(
                        "asn1: structure error: integer is not minimally encoded".to_string()
                    );
                }
                shifted += 1;
                if shifted == 5 {
                    return Err("asn1: structure error: base 128 integer too large".to_string());
                }
                v = (v << 7) | u64::from(c & 0x7f);
                i += 1;
                if c & 0x80 == 0 {
                    break;
                }
            }
            if v > i32::MAX as u64 {
                return Err("asn1: structure error: base 128 integer too large".to_string());
            }
            if parts.is_empty() {
                if v < 80 {
                    parts.push(v / 40);
                    parts.push(v % 40);
                } else {
                    parts.push(2);
                    parts.push(v - 80);
                }
            } else {
                parts.push(v);
            }
        }
        Ok(parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."))
    }

    /// go's `pkcs8` struct: version, algorithm identifier (OID and the
    /// optional parameters' full encoding), private key; later elements and
    /// bytes after the sequence are ignored, as go's `asn1.Unmarshal` does.
    fn pkcs8(der: &[u8]) -> Result<(String, Vec<u8>, &[u8]), String> {
        let seq = expect(der, 0x30)?;
        let version = expect(seq.content, 0x02)?;
        check_int(version.content)?;
        let algo = expect(version.rest, 0x30)?;
        let algorithm_tlv = expect(algo.content, 0x06)?;
        let algorithm = oid(algorithm_tlv.content)?;
        // go `Parameters asn1.RawValue` (optional): any one element
        let params = if algorithm_tlv.rest.is_empty() {
            Vec::new()
        } else {
            tlv(algorithm_tlv.rest)?.full.to_vec()
        };
        let private_key = expect(algo.rest, 0x04)?;
        Ok((algorithm, params, private_key.content))
    }

    /// The shape of go's `ecPrivateKey` (SEC 1): version and private key
    /// (the `[0]` parameters and `[1]` public key are optional).
    fn is_ec_private_key(der: &[u8]) -> bool {
        let Ok(seq) = expect(der, 0x30) else {
            return false;
        };
        let Ok(version) = expect(seq.content, 0x02) else {
            return false;
        };
        check_int(version.content).is_ok() && expect(version.rest, 0x04).is_ok()
    }

    /// The shape of go's `pkcs1PrivateKey`: version and the eight integers.
    fn is_pkcs1_private_key(der: &[u8]) -> bool {
        let Ok(seq) = expect(der, 0x30) else {
            return false;
        };
        let mut rest = seq.content;
        for _ in 0..6 {
            match expect(rest, 0x02) {
                Ok(t) => rest = t.rest,
                Err(_) => return false,
            }
        }
        true
    }

    const OID_ED25519: &str = "1.3.101.112";
    const OID_X25519: &str = "1.3.101.110";
    const OID_RSA: &str = "1.2.840.113549.1.1.1";
    const OID_ECDSA: &str = "1.2.840.10045.2.1";

    pub(super) fn ed25519_seed(der: &[u8]) -> Result<[u8; 32], String> {
        let (algorithm, params, private_key) = match pkcs8(der) {
            Ok(parsed) => parsed,
            Err(e) => {
                if is_ec_private_key(der) {
                    return Err("x509: failed to parse private key (use ParseECPrivateKey instead for this key format)".to_string());
                }
                if is_pkcs1_private_key(der) {
                    return Err("x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)".to_string());
                }
                return Err(e);
            }
        };
        match algorithm.as_str() {
            OID_ED25519 => {
                if !params.is_empty() {
                    return Err("x509: invalid Ed25519 private key parameters".to_string());
                }
                let inner = expect(private_key, 0x04)
                    .map_err(|e| format!("x509: invalid Ed25519 private key: {e}"))?;
                let seed: [u8; 32] = inner.content.try_into().map_err(|_| {
                    format!(
                        "x509: invalid Ed25519 private key length: {}",
                        inner.content.len()
                    )
                })?;
                Ok(seed)
            }
            // A key of another type is parsed by go and then refused by
            // `loadPrivateKeyFromFile` with its Go type.
            OID_RSA => {
                Err("unsupported private key type: *rsa.PrivateKey, expecting ed25519".to_string())
            }
            OID_ECDSA => Err(
                "unsupported private key type: *ecdsa.PrivateKey, expecting ed25519".to_string(),
            ),
            OID_X25519 => {
                Err("unsupported private key type: *ecdh.PrivateKey, expecting ed25519".to_string())
            }
            other => Err(format!(
                "x509: PKCS#8 wrapping contained private key with unknown algorithm: {other}"
            )),
        }
    }
}

/// Derive the raw Ed25519 signing key underlying `keypair`, so it can drive
/// `algo_network::identity`'s netidentity challenge/response/verification
/// scheme (the 3-message exchange described in that module's doc comment)
/// as its own signer.
///
/// Mirrors go-algorand's `network/p2p.PeerIDChallengeSigner`
/// (`peerID.go`), a thin adapter wrapping a libp2p `crypto.PrivKey` to
/// implement the `network` package's `identityChallengeSigner` interface
/// (`Sign`/`SignBytes`/`PublicKey`). That adapter has exactly one
/// production call site — `P2PNetwork.PeerIDSigner()`, consumed by
/// `NewHybridP2PNetwork` (`network/hybridNetwork.go:73`) to build the
/// hybrid-mode identity-challenge scheme its WS-gossip leg uses — so this
/// crate's equivalent adapter exists for the same reason: letting a node
/// running both the WS-gossip and P2P transports (`Hybrid` mode) sign
/// identity challenges/responses with the *same* key its P2P `PeerId` is
/// derived from, so a peer that connects over both transports presents the
/// same verified identity key on each, and can be recognized as a
/// duplicate connection (see issue #1133).
///
/// Where go's adapter stays an opaque object wrapping the libp2p
/// `crypto.PrivKey` trait object, algod-rust's `algo_network::identity`
/// functions take a concrete `ed25519_dalek::SigningKey` by value, so this
/// adapter extracts the raw key material once up front instead.
///
/// Returns [`P2pError::KeyDecode`] if `keypair` is not Ed25519 — the only
/// key type [`get_or_create_keypair`] (this module) ever produces or
/// loads, mirroring go's `loadPrivateKeyFromFile`/`generatePrivKey`, which
/// likewise only support Ed25519 P2P peer identities.
pub fn to_identity_signing_key(keypair: &Keypair) -> Result<SigningKey, P2pError> {
    let ed25519_keypair = keypair.clone().try_into_ed25519().map_err(|e| {
        P2pError::KeyDecode(format!(
            "P2P peer identity key is not Ed25519 ({e}); the netidentity challenge scheme \
             requires an Ed25519 signer"
        ))
    })?;
    // `ed25519::Keypair::to_bytes()` (libp2p-identity) returns
    // `secret_scalar(32) || compressed_public_point(32)` — RFC 8032
    // section 5.1.5's "expanded" concatenated format, which is exactly the
    // layout `ed25519_dalek::SigningKey::to_keypair_bytes()` produces
    // internally (libp2p-identity's ed25519 module is itself a thin
    // wrapper over `ed25519_dalek::SigningKey`). `SigningKey::from_bytes`
    // only needs the 32-byte seed half; the verifying key is re-derived
    // deterministically from it, so this reconstructs the identical
    // signer, not merely a "compatible" one.
    let raw = ed25519_keypair.to_bytes();
    let secret_seed: [u8; 32] = raw[..32]
        .try_into()
        .expect("ed25519 keypair's secret half is always 32 bytes");
    Ok(SigningKey::from_bytes(&secret_seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ephemeral_key_when_unconfigured() {
        let cfg = IdentityConfig::default();
        let kp1 = get_or_create_keypair(&cfg).expect("should generate a key");
        let kp2 = get_or_create_keypair(&cfg).expect("should generate a key");
        // Two independent calls with no persistence configured produce
        // different (ephemeral) identities.
        assert_ne!(kp1.public().to_peer_id(), kp2.public().to_peer_id());
    }

    #[test]
    fn persists_generated_key_and_reloads_same_peer_id() {
        let dir =
            std::env::temp_dir().join(format!("algo-p2p-identity-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = IdentityConfig {
            private_key_path: None,
            data_dir: Some(dir.clone()),
            persist_peer_id: true,
        };

        let kp1 = get_or_create_keypair(&cfg).expect("first call should generate + persist");
        let key_path = dir.join(DEFAULT_PRIV_KEY_FILENAME);
        assert!(key_path.exists(), "key file should be persisted to disk");

        let kp2 = get_or_create_keypair(&cfg).expect("second call should load the persisted key");
        assert_eq!(
            kp1.public().to_peer_id(),
            kp2.public().to_peer_id(),
            "reloading a persisted identity must yield the same PeerId"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn does_not_persist_when_not_requested() {
        let dir =
            std::env::temp_dir().join(format!("algo-p2p-identity-test-np-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = IdentityConfig {
            private_key_path: None,
            data_dir: Some(dir.clone()),
            persist_peer_id: false,
        };

        let _kp = get_or_create_keypair(&cfg).expect("should generate a key");
        let key_path = dir.join(DEFAULT_PRIV_KEY_FILENAME);
        assert!(
            !key_path.exists(),
            "key file must not be written unless persist_peer_id is set"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn explicit_private_key_path_errors_when_missing() {
        let cfg = IdentityConfig {
            private_key_path: Some(PathBuf::from(
                "/nonexistent/path/that/should/not/exist/key.pk8",
            )),
            data_dir: None,
            persist_peer_id: false,
        };
        let result = get_or_create_keypair(&cfg);
        assert!(result.is_err(), "missing explicit key path should error");
    }

    /// Go: `TestGetPrivKeyUserSupplied` (`network/p2p/peerID_test.go`) — the
    /// happy-path branch of `GetPrivKey`: when `P2PPrivateKeyLocation` (here,
    /// `private_key_path`) points at an existing user-supplied key file,
    /// `GetPrivKey` loads exactly that key rather than falling back to the
    /// default path or generating a fresh one. Only the missing-file error
    /// path (`explicit_private_key_path_errors_when_missing`, just above)
    /// was previously exercised — this covers the success branch, mirroring
    /// go's "write a key to a custom path, then confirm GetPrivKey loads it"
    /// sequence via this module's own `write_keypair_to_file`/
    /// `load_keypair_from_file` pair.
    #[test]
    fn explicit_private_key_path_loads_user_supplied_key() {
        let dir = std::env::temp_dir().join(format!(
            "algo-p2p-identity-user-supplied-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let custom_path = dir.join("foobar.pem");

        // Generate a key and write it to the custom path ourselves (mirrors
        // go's `generatePrivKey` + `writePrivateKeyToFile`), independent of
        // `get_or_create_keypair`'s own generation path.
        let generated = Keypair::generate_ed25519();
        write_keypair_to_file(&custom_path, &generated).expect("write should succeed");

        let cfg = IdentityConfig {
            private_key_path: Some(custom_path),
            data_dir: None,
            persist_peer_id: false,
        };
        let loaded = get_or_create_keypair(&cfg).expect("should load the user-supplied key");

        assert_eq!(
            generated.public().to_peer_id(),
            loaded.public().to_peer_id(),
            "GetPrivKey must load exactly the user-supplied key, not generate a new one"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // `to_identity_signing_key` — mirrors go's `TestPeerIDChallengeSigner`
    // (`network/p2p/peerID_test.go`).
    // -----------------------------------------------------------------------

    /// Go: `TestPeerIDChallengeSigner` asserts the adapter's `PublicKey()`
    /// equals the wrapped libp2p key's own raw public key. Same assertion
    /// here, against our adapter's derived `SigningKey::verifying_key()`.
    #[test]
    fn to_identity_signing_key_public_key_matches_keypair() {
        let keypair = Keypair::generate_ed25519();
        let signing_key =
            to_identity_signing_key(&keypair).expect("ed25519 keypair should convert");

        let expected_pub = keypair
            .public()
            .try_into_ed25519()
            .expect("public half is ed25519 too")
            .to_bytes();
        assert_eq!(signing_key.verifying_key().to_bytes(), expected_pub);
    }

    /// The adapter must reconstruct the *identical* signer, not merely a
    /// key that happens to verify: signatures it produces must match what
    /// libp2p's own `Keypair::sign` produces for the same message (go's
    /// `PeerIDChallengeSigner.SignBytes` delegates straight to the wrapped
    /// `crypto.PrivKey.Sign` for exactly this reason).
    #[test]
    fn to_identity_signing_key_signs_identically_to_libp2p() {
        use ed25519_dalek::Signer;

        let keypair = Keypair::generate_ed25519();
        let signing_key =
            to_identity_signing_key(&keypair).expect("ed25519 keypair should convert");

        let message = b"algod-rust netidentity challenge payload";
        let our_sig = signing_key.sign(message);
        let libp2p_sig = keypair.sign(message).expect("libp2p sign should succeed");

        assert_eq!(our_sig.to_bytes().as_slice(), libp2p_sig.as_slice());
        assert!(signing_key
            .verifying_key()
            .verify_strict(message, &our_sig)
            .is_ok());
    }

    /// Loading the same on-disk key twice (the normal `--p2p-persist-peer-id`
    /// path) must derive the same signing key both times — the adapter is
    /// deterministic, not tied to a single in-memory `Keypair` instance.
    #[test]
    fn to_identity_signing_key_is_deterministic_across_reload() {
        let dir = std::env::temp_dir().join(format!(
            "algo-p2p-identity-signing-key-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = IdentityConfig {
            private_key_path: None,
            data_dir: Some(dir.clone()),
            persist_peer_id: true,
        };

        let kp1 = get_or_create_keypair(&cfg).expect("first call should generate + persist");
        let kp2 = get_or_create_keypair(&cfg).expect("second call should load the persisted key");

        let key1 = to_identity_signing_key(&kp1).expect("kp1 should convert");
        let key2 = to_identity_signing_key(&kp2).expect("kp2 should convert");
        assert_eq!(key1.to_bytes(), key2.to_bytes());

        std::fs::remove_dir_all(&dir).ok();
    }
}

/// go v5.1.1's key file, replayed from `tools/p2pkey-oracle` (issue #2740):
/// `loadPrivateKeyFromFile` / `writePrivateKeyToFile` of `peerID.go` on fixed
/// inputs.
#[cfg(test)]
mod go_oracle_rows {
    use super::*;

    const ORACLE: &str = include_str!("../tests/fixtures/p2pkey_oracle.jsonl");

    fn rows() -> Vec<serde_json::Value> {
        ORACLE
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("oracle row is JSON"))
            .collect()
    }

    fn file_of(row: &serde_json::Value) -> Vec<u8> {
        go_pem::base64_decode(row["file"].as_str().expect("file").as_bytes())
            .expect("the oracle's base64")
    }

    #[test]
    fn writes_the_file_go_writes() {
        let mut n = 0;
        for row in rows().iter().filter(|r| r["kind"] == "write") {
            let mut seed = hex::decode(row["seed"].as_str().unwrap()).unwrap();
            let keypair = Keypair::ed25519_from_bytes(&mut seed).unwrap();
            assert_eq!(
                encode_go_key_file(&keypair).unwrap().as_bytes(),
                file_of(row).as_slice(),
                "{}",
                row["case"]
            );
            assert_eq!(
                keypair.public().to_peer_id().to_string(),
                row["peer_id"].as_str().unwrap()
            );
            n += 1;
        }
        assert_eq!(n, 2);
    }

    #[test]
    fn loads_or_refuses_every_file_as_go_does() {
        let mut n = 0;
        for row in rows().iter().filter(|r| r["kind"] == "load") {
            let case = row["case"].as_str().unwrap();
            let got = go_key_file_seed(&file_of(row), "KEYFILE");
            match (row.get("peer_id"), row.get("error")) {
                (Some(peer), None) => {
                    let mut seed = got.unwrap_or_else(|e| panic!("{case}: go loads it, got {e}"));
                    let keypair = Keypair::ed25519_from_bytes(&mut seed).unwrap();
                    assert_eq!(
                        keypair.public().to_peer_id().to_string(),
                        peer.as_str().unwrap(),
                        "{case}"
                    );
                }
                (None, Some(error)) => {
                    assert_eq!(got.err().as_deref(), error.as_str(), "{case}");
                }
                _ => panic!("{case}: a row has a peer ID or an error"),
            }
            n += 1;
        }
        assert_eq!(n, 29, "every load case of the oracle");
    }

    /// The file this node persists loads back with the same peer ID, and is
    /// no longer the libp2p protobuf encoding go cannot read.
    #[test]
    fn persisted_key_round_trips_in_gos_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEFAULT_PRIV_KEY_FILENAME);
        let keypair = Keypair::generate_ed25519();
        write_keypair_to_file(&path, &keypair).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");
        let loaded = load_keypair_from_file(&path).unwrap();
        assert_eq!(loaded.public().to_peer_id(), keypair.public().to_peer_id());

        std::fs::write(&path, keypair.to_protobuf_encoding().unwrap()).unwrap();
        let err = load_keypair_from_file(&path).unwrap_err().to_string();
        assert!(
            err.ends_with(&format!(
                "failed to PEM decode private key at {}",
                path.display()
            )),
            "{err}"
        );
    }
}
