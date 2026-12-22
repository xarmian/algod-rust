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

//! go's chain building for a server certificate that is a certificate
//! authority itself (issue #2532).
//!
//! webpki refuses a CA certificate as the end entity
//! (`CaUsedAsEndEntity`); go's `x509.Certificate.Verify` accepts it when it
//! chains to a trusted root. This module is that part of `Verify`
//! (`findPotentialParents`, `buildChains`, `CheckSignatureFrom`, `isValid`,
//! `checkChainForKeyUsage`) for the request `goal` makes (`ServerAuth`, the
//! system roots): the leaf itself being a root, or a path through the
//! presented intermediates to a root.
//!
//! It never relaxes a check. What it cannot judge is refused, where go may
//! accept it: name constraints, a critical policy extension, a signature of a
//! P-224 or ML-DSA key.
//!
//! `tools/goal-parsers-oracle` has go's verdict on 3,000 chains.

use aws_lc_rs::signature::{self as sig, UnparsedPublicKey, VerificationAlgorithm};
use sha2::Digest as _;

use crate::cmd::ledger::go_quote;
use crate::x509_leaf::{tlv, Cert};

/// go's `err.Error()` of what `Verify` fails with after the period and the
/// name of the leaf were checked.
type Refusal = String;

const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
const KEY_CERT_SIGN: u8 = 0x04;

const UNIMPLEMENTED: &str = "x509: cannot verify signature: algorithm unimplemented";
const LIMIT: &str =
    "x509: signature check attempts limit reached while verifying certificate chain";
/// `maxChainSignatureChecks`.
const MAX_SIGNATURE_CHECKS: usize = 100;

/// The SHA-256 of the public keys go trusts in no chain
/// (`distrustedSPKIHashes`).
const DISTRUSTED: &[&str] = &[
    "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
    "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
    "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
    "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
    "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
    "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
    "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
    "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
];

/// What signs, and what a signature says it is made with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    Ecdsa,
    Ed25519,
}

/// The hash of a signature.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

/// go's `SignatureAlgorithm`.
enum SigAlg {
    Pkcs1(Hash),
    Pss(Hash),
    Ecdsa(Hash),
    Ed25519,
    /// `InsecureAlgorithmError`, by its name.
    Insecure(&'static str),
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

/// The OID of an `AlgorithmIdentifier` and its parameters.
fn algorithm(ai: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, body, _) = tlv(ai)?;
    let (_, oid, params) = tlv(body)?;
    Some((oid, params))
}

/// `getSignatureAlgorithmFromAI`.
fn signature_algorithm(ai: &[u8]) -> Option<SigAlg> {
    use Hash::*;
    let (oid, params) = algorithm(ai)?;
    Some(match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, n] => match n {
            4 => SigAlg::Insecure("MD5-RSA"),
            5 => SigAlg::Insecure("SHA1-RSA"),
            10 => SigAlg::Pss(pss_hash(params)?),
            11 => SigAlg::Pkcs1(Sha256),
            12 => SigAlg::Pkcs1(Sha384),
            13 => SigAlg::Pkcs1(Sha512),
            _ => return None,
        },
        [0x2b, 0x0e, 0x03, 0x02, 0x1d] => SigAlg::Insecure("SHA1-RSA"),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] => SigAlg::Insecure("ECDSA-SHA1"),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, n] => SigAlg::Ecdsa(match n {
            2 => Sha256,
            3 => Sha384,
            4 => Sha512,
            _ => return None,
        }),
        o if o == OID_ED25519 && params.is_empty() => SigAlg::Ed25519,
        _ => return None,
    })
}

/// The hash of `RSASSA-PSS-params`: go takes SHA-256, SHA-384 and SHA-512, the
/// same for MGF1, with a salt as long as the hash.
fn pss_hash(params: &[u8]) -> Option<Hash> {
    let hash_of = |ai: &[u8]| -> Option<u8> {
        let (oid, params) = algorithm(ai)?;
        match oid {
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n]
                if params.is_empty() || params == [5, 0] =>
            {
                Some(*n)
            }
            _ => None,
        }
    };
    let (_, seq, _) = tlv(params)?;
    let (0xa0, hash, rest) = tlv(seq)? else {
        return None;
    };
    let (0xa1, mgf, rest) = tlv(rest)? else {
        return None;
    };
    let (0xa2, salt, rest) = tlv(rest)? else {
        return None;
    };
    let hash = hash_of(hash)?;
    let (mgf1, mgf_hash) = algorithm(mgf)?;
    if mgf1 != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08] || hash_of(mgf_hash)? != hash
    {
        return None;
    }
    if !rest.is_empty() && rest != [0xa3, 3, 2, 1, 1] {
        return None;
    }
    let (_, salt, _) = tlv(salt)?;
    match (hash, salt) {
        (1, [32]) => Some(Hash::Sha256),
        (2, [48]) => Some(Hash::Sha384),
        (3, [64]) => Some(Hash::Sha512),
        _ => None,
    }
}

fn key_kind(cert: &Cert<'_>) -> Option<KeyKind> {
    match algorithm(cert.spki_alg)?.0 {
        OID_RSA => Some(KeyKind::Rsa),
        OID_EC => Some(KeyKind::Ecdsa),
        OID_ED25519 => Some(KeyKind::Ed25519),
        _ => None,
    }
}

/// go's `CheckSignatureFrom`.
fn check_signature_from(c: &Cert<'_>, parent: &Cert<'_>) -> Result<(), Refusal> {
    let refuse = |e: &str| Err(e.to_string());
    if (parent.version3 && !parent.bc_valid)
        || (parent.bc_valid && !parent.is_ca)
        || (parent.key_usage != 0 && parent.key_usage & KEY_CERT_SIGN == 0)
    {
        return refuse(
            "x509: invalid signature: parent certificate cannot sign this kind of certificate",
        );
    }
    let (Some(kind), Some(alg)) = (key_kind(parent), signature_algorithm(c.sig_alg)) else {
        return refuse(UNIMPLEMENTED);
    };
    let curve = algorithm(parent.spki_alg)
        .and_then(|(_, params)| tlv(params))
        .map_or(&[][..], |(_, oid, _)| oid);
    use Hash::*;
    let (wants, name, verifier): (KeyKind, &str, Option<&'static dyn VerificationAlgorithm>) =
        match alg {
            SigAlg::Insecure(name) => {
                return Err(format!(
                    "x509: cannot verify signature: insecure algorithm {name}"
                ))
            }
            SigAlg::Ed25519 => (KeyKind::Ed25519, "Ed25519", Some(&sig::ED25519)),
            SigAlg::Pkcs1(h) => (
                KeyKind::Rsa,
                "RSA",
                Some(match h {
                    Sha256 => &sig::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    Sha384 => &sig::RSA_PKCS1_2048_8192_SHA384,
                    Sha512 => &sig::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                }),
            ),
            SigAlg::Pss(h) => (
                KeyKind::Rsa,
                "RSA",
                Some(match h {
                    Sha256 => &sig::RSA_PSS_2048_8192_SHA256,
                    Sha384 => &sig::RSA_PSS_2048_8192_SHA384,
                    Sha512 => &sig::RSA_PSS_2048_8192_SHA512,
                }),
            ),
            SigAlg::Ecdsa(h) => (
                KeyKind::Ecdsa,
                "ECDSA",
                match (curve, h) {
                    (OID_P256, Sha256) => Some(&sig::ECDSA_P256_SHA256_ASN1),
                    (OID_P256, Sha384) => Some(&sig::ECDSA_P256_SHA384_ASN1),
                    (OID_P256, Sha512) => Some(&sig::ECDSA_P256_SHA512_ASN1),
                    (OID_P384, Sha256) => Some(&sig::ECDSA_P384_SHA256_ASN1),
                    (OID_P384, Sha384) => Some(&sig::ECDSA_P384_SHA384_ASN1),
                    (OID_P384, Sha512) => Some(&sig::ECDSA_P384_SHA512_ASN1),
                    (OID_P521, Sha256) => Some(&sig::ECDSA_P521_SHA256_ASN1),
                    (OID_P521, Sha384) => Some(&sig::ECDSA_P521_SHA384_ASN1),
                    (OID_P521, Sha512) => Some(&sig::ECDSA_P521_SHA512_ASN1),
                    _ => None,
                },
            ),
        };
    if wants != kind {
        let has = match kind {
            KeyKind::Rsa => "*rsa.PublicKey",
            KeyKind::Ecdsa => "*ecdsa.PublicKey",
            KeyKind::Ed25519 => "ed25519.PublicKey",
        };
        return Err(format!(
            "x509: signature algorithm specifies an {name} public key, but have public key of type {has}"
        ));
    }
    let Some(verifier) = verifier else {
        return refuse(UNIMPLEMENTED);
    };
    UnparsedPublicKey::new(verifier, parent.public_key)
        .verify(c.tbs, c.signature)
        .or_else(|_| {
            refuse(match kind {
                KeyKind::Rsa => "crypto/rsa: verification error",
                KeyKind::Ecdsa => "x509: ECDSA verification failure",
                KeyKind::Ed25519 => "x509: Ed25519 verification failure",
            })
        })
}

/// go's `isValid` of a certificate above `chain`, and what this module cannot
/// judge.
fn is_valid(c: &Cert<'_>, root: bool, chain: usize, now: i64) -> Result<(), Refusal> {
    if c.unhandled_critical {
        return Err("x509: unhandled critical extension".to_string());
    }
    if let Some(e) = c.validity_error(now) {
        return Err(e);
    }
    if c.has_name_constraints {
        return Err("x509: name constraints are not supported".to_string());
    }
    if !root && !(c.bc_valid && c.is_ca) {
        return Err("x509: certificate is not authorized to sign other certificates".to_string());
    }
    if c.max_path_len.is_some_and(|max| (chain - 1) as u64 > max) {
        return Err("x509: too many intermediates for path length constraint".to_string());
    }
    Ok(())
}

/// go's `alreadyInChain`: the same subject, key and alternative names.
fn already_in_chain(candidate: &Cert<'_>, chain: &[&Cert<'_>]) -> bool {
    for c in chain {
        if candidate.subject != c.subject || candidate.spki != c.spki {
            continue;
        }
        match (candidate.san, c.san) {
            (None, None) => return true,
            (Some(a), Some(b)) if a == b => return true,
            (Some(_), Some(_)) => {}
            _ => return false,
        }
    }
    false
}

/// go's `findPotentialParents`: those named as the issuer, the likeliest by
/// their key id first.
fn potential_parents<'a>(pool: &'a [Cert<'a>], cert: &Cert<'_>) -> Vec<&'a Cert<'a>> {
    let mut found: Vec<&Cert<'_>> = pool.iter().filter(|c| c.subject == cert.issuer).collect();
    found.sort_by_key(|c| {
        if c.subject_key_id == cert.authority_key_id {
            0
        } else if c.subject_key_id.is_empty() || cert.authority_key_id.is_empty() {
            1
        } else {
            2
        }
    });
    found
}

struct Search<'a> {
    roots: &'a [Cert<'a>],
    inters: &'a [Cert<'a>],
    now: i64,
    signature_checks: usize,
    found: Vec<Vec<&'a Cert<'a>>>,
}

impl<'a> Search<'a> {
    /// go's `buildChains` from the end of `chain`: the chains go into `found`.
    fn build(&mut self, chain: &mut Vec<&'a Cert<'a>>) -> Result<(), Refusal> {
        let cur = chain[chain.len() - 1];
        let before = self.found.len();
        // the first candidate that failed, and what the last one did
        let mut hint = None;
        let mut last = Ok(());
        'candidates: for (root, pool) in [(true, self.roots), (false, self.inters)] {
            for candidate in potential_parents(pool, cur) {
                self.signature_checks += 1;
                if self.signature_checks > MAX_SIGNATURE_CHECKS {
                    last = Err(LIMIT.to_string());
                    break 'candidates;
                }
                if key_kind(candidate).is_none() || already_in_chain(candidate, chain) {
                    continue;
                }
                if let Err(e) = check_signature_from(cur, candidate) {
                    hint.get_or_insert((e, candidate));
                    continue;
                }
                last = is_valid(candidate, root, chain.len(), self.now);
                if let Err(e) = &last {
                    hint.get_or_insert((e.clone(), candidate));
                    continue;
                }
                chain.push(candidate);
                if root {
                    self.found.push(chain.clone());
                } else {
                    last = self.build(chain);
                }
                chain.pop();
                if last.as_ref().is_err_and(|e| e == LIMIT) {
                    break 'candidates;
                }
            }
        }
        if self.found.len() > before {
            return Ok(());
        }
        last?;
        let mut text = "x509: certificate signed by unknown authority".to_string();
        if let Some((why, who)) = hint {
            text += &format!(
                " (possibly because of {} while trying to verify candidate authority certificate {})",
                go_quote(&why),
                go_quote(&who.display_name())
            );
        }
        Err(text)
    }
}

/// go's `checkChainForKeyUsage` for a `ServerAuth` request.
fn allows_server_auth(chain: &[&Cert<'_>]) -> bool {
    chain
        .iter()
        .all(|c| c.eku.is_empty() || (c.eku.iter()).any(|o| *o == EKU_SERVER_AUTH || *o == EKU_ANY))
}

fn distrusted(c: &Cert<'_>) -> bool {
    DISTRUSTED.contains(&hex::encode(sha2::Sha256::digest(c.spki)).as_str())
}

/// go's `Verify` of a leaf that is a certificate authority, after
/// [`Cert::leaf_error`]: `Ok` when a chain to one of `roots` exists whose
/// certificates all allow server authentication.
pub fn verify_ca_leaf(
    leaf: &[u8],
    intermediates: &[&[u8]],
    roots: &[&[u8]],
    now: i64,
) -> Result<(), Refusal> {
    let leaf_cert = Cert::parse(leaf).ok_or("x509: malformed certificate")?;
    // certificates that do not parse are not candidates; a pool has each once
    fn pool<'a>(ders: &[&'a [u8]]) -> Vec<Cert<'a>> {
        let mut seen = std::collections::HashSet::new();
        ders.iter()
            .filter(|d| seen.insert(**d))
            .filter_map(|d| Cert::parse(d))
            .collect()
    }
    let (roots, inters) = (pool(roots), pool(intermediates));
    let mut search = Search {
        roots: &roots,
        inters: &inters,
        now,
        signature_checks: 0,
        found: Vec::new(),
    };
    if roots.iter().any(|r| r.der == leaf) {
        // go: a leaf that is a root is a chain of its own
        search.found.push(vec![&leaf_cert]);
    } else {
        search.build(&mut vec![&leaf_cert])?;
    }
    let mut incompatible = false;
    for chain in &search.found {
        if !allows_server_auth(chain) {
            incompatible = true;
        } else if !chain.iter().any(|c| distrusted(c)) {
            return Ok(());
        }
    }
    Err(if incompatible {
        "x509: certificate specifies an incompatible key usage"
    } else {
        "x509: no valid chains built"
    }
    .to_string())
}
