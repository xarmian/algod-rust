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

//! Malformed-input and trailing-byte parity corpus for the deterministic
//! Falcon layer (1024 and 512), replayed against go-algorand's answers.
//!
//! * `generate()` builds the input corpus (`tests/fixtures/falcon/
//!   parity_cases.jsonl`) from a test-side Falcon compressed-coefficient
//!   encoder that is independent of `rs::codec`, so it can express encodings
//!   the signer never produces (negative zero, an over-long unary run, bodies
//!   past the compressed maximum, padding bits set, a norm placed exactly on
//!   the `l2bound`, ...).
//! * `tools/falcon-oracle` runs every line through go-algorand's `crypto`
//!   package and `github.com/algorand/falcon` (cgo) and writes
//!   `parity_go.jsonl`.
//! * `replay_*` compare that go output to the public `falcon_*` API on every
//!   compiled backend, and (below the `lib.rs` size pre-validation) to
//!   `rs::det*` directly and, with `c-backend`, to the vendored C symbols
//!   directly.
//! * `structure_aware_fuzz` is a Rust-backend vs C-backend differential fuzz
//!   whose inputs are mutated at the decoded-coefficient level and re-encoded,
//!   so the mutants are well-formed and reach the norm check.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::rs::common::hash_to_point_vartime_bulk;
use crate::rs::shake256::Shake256;
use crate::rs::{det1024, det512, vrfy};
use crate::{
    falcon512_convert_compressed_to_ct_with, falcon512_keygen_with, falcon512_salt_version_with,
    falcon512_sign_with, falcon512_verify_code_with, falcon_convert_compressed_to_ct_with,
    falcon_keygen_with, falcon_salt_version_with, falcon_sign_with, falcon_verify_code_with,
    falcon_verify_with, FalconBackend, FalconError,
};

// ---------------------------------------------------------------------------
// Scheme parameters
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Sch {
    scheme: u32,
    logn: u32,
    pk_size: usize,
    sig_max: usize,
    ct_size: usize,
    header: u8,
    bound: u64,
}

const S1024: Sch = Sch {
    scheme: 1024,
    logn: 10,
    pk_size: 1793,
    sig_max: crate::FALCON_DET1024_SIG_COMPRESSED_MAXSIZE,
    ct_size: 1538,
    header: 0xBA,
    bound: 70_265_242,
};
const S512: Sch = Sch {
    scheme: 512,
    logn: 9,
    pk_size: 897,
    sig_max: crate::FALCON_DET512_SIG_COMPRESSED_MAXSIZE,
    ct_size: 2 + 512 * 12 / 8,
    header: 0xB9,
    bound: 34_034_726,
};

impl Sch {
    fn n(self) -> usize {
        1 << self.logn
    }
    fn keygen(self, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        if self.scheme == 1024 {
            falcon_keygen_with(FalconBackend::Rust, seed).unwrap()
        } else {
            falcon512_keygen_with(FalconBackend::Rust, seed).unwrap()
        }
    }
    fn sign(self, sk: &[u8], msg: &[u8]) -> Vec<u8> {
        if self.scheme == 1024 {
            falcon_sign_with(FalconBackend::Rust, sk, msg).unwrap()
        } else {
            falcon512_sign_with(FalconBackend::Rust, sk, msg).unwrap()
        }
    }
    fn salt(self, version: u8) -> [u8; 40] {
        let mut s = [0u8; 40];
        if self.scheme == 1024 {
            det1024::write_salt(&mut s, version);
        } else {
            det512::write_salt(&mut s, version);
        }
        s
    }
}

// ---------------------------------------------------------------------------
// Test-side Falcon compressed-coefficient codec (independent of rs::codec)
// ---------------------------------------------------------------------------

/// One coefficient as the wire carries it: sign bit, 7 low bits of the
/// magnitude, and the unary-coded high part (`high` zero bits and a one).
type Item = (bool, u32, u32);

fn items_of(coeffs: &[i16]) -> Vec<Item> {
    coeffs
        .iter()
        .map(|&c| {
            let m = i32::from(c).unsigned_abs();
            (c < 0, m & 127, m >> 7)
        })
        .collect()
}

fn bits_of(items: &[Item]) -> usize {
    items.iter().map(|&(_, _, h)| 8 + h as usize + 1).sum()
}

fn items_enc(items: &[Item]) -> Vec<u8> {
    let mut out = vec![0u8; bits_of(items).div_ceil(8)];
    let mut pos = 0usize;
    let mut put = |bit: bool, out: &mut Vec<u8>| {
        if bit {
            out[pos / 8] |= 0x80 >> (pos % 8);
        }
        pos += 1;
    };
    for &(neg, low, high) in items {
        put(neg, &mut out);
        for b in (0..7).rev() {
            put((low >> b) & 1 == 1, &mut out);
        }
        for _ in 0..high {
            put(false, &mut out);
        }
        put(true, &mut out);
    }
    out
}

/// Structural decode of exactly `n` coefficients (no value checks).
/// Returns the items and the number of bits consumed.
fn items_dec(body: &[u8], n: usize) -> Option<(Vec<Item>, usize)> {
    let total = body.len() * 8;
    let mut pos = 0usize;
    let bit = |pos: &mut usize| -> Option<bool> {
        if *pos >= total {
            return None;
        }
        let b = body[*pos / 8] & (0x80 >> (*pos % 8)) != 0;
        *pos += 1;
        Some(b)
    };
    let mut items = Vec::with_capacity(n);
    for _ in 0..n {
        let neg = bit(&mut pos)?;
        let mut low = 0u32;
        for _ in 0..7 {
            low = (low << 1) | u32::from(bit(&mut pos)?);
        }
        let mut high = 0u32;
        while !bit(&mut pos)? {
            high += 1;
        }
        items.push((neg, low, high));
    }
    Some((items, pos))
}

fn modq_enc(h: &[u16]) -> Vec<u8> {
    let mut out = vec![0u8; (h.len() * 14).div_ceil(8)];
    let mut pos = 0usize;
    for &v in h {
        for b in (0..14).rev() {
            if (v >> b) & 1 == 1 {
                out[pos / 8] |= 0x80 >> (pos % 8);
            }
            pos += 1;
        }
    }
    out
}

fn modq_dec(bytes: &[u8], n: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(n);
    let mut pos = 0usize;
    for _ in 0..n {
        let mut v = 0u16;
        for _ in 0..14 {
            v = (v << 1) | u16::from(bytes[pos / 8] & (0x80 >> (pos % 8)) != 0);
            pos += 1;
        }
        out.push(v);
    }
    out
}

fn sig_of(sch: Sch, version: u8, items: &[Item]) -> Vec<u8> {
    let mut s = vec![sch.header, version];
    s.extend(items_enc(items));
    s
}

struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

// ---------------------------------------------------------------------------
// Corpus description (JSON lines)
// ---------------------------------------------------------------------------

fn derived(id: &str, patches: &[(usize, Vec<u8>)], trunc: Option<usize>, append: &[u8]) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    if !patches.is_empty() {
        let p: Vec<Value> = patches
            .iter()
            .map(|(o, b)| json!([o, hex::encode(b)]))
            .collect();
        m.insert("patch".into(), Value::Array(p));
    }
    if let Some(t) = trunc {
        m.insert("trunc".into(), json!(t));
    }
    if !append.is_empty() {
        m.insert("append".into(), json!(hex::encode(append)));
    }
    Value::Object(m)
}

fn lit(b: &[u8]) -> Value {
    json!(hex::encode(b))
}

fn blobref(id: &str) -> Value {
    derived(id, &[], None, &[])
}

/// Contiguous runs where `modified` differs from `base` (same length).
fn diff_patches(base: &[u8], modified: &[u8]) -> Vec<(usize, Vec<u8>)> {
    assert_eq!(base.len(), modified.len());
    let mut out = Vec::new();
    let mut i = 0;
    while i < base.len() {
        if base[i] != modified[i] {
            let start = i;
            while i < base.len() && base[i] != modified[i] {
                i += 1;
            }
            out.push((start, modified[start..i].to_vec()));
        } else {
            i += 1;
        }
    }
    out
}

fn resolve(blobs: &HashMap<String, Vec<u8>>, v: &Value) -> Vec<u8> {
    if let Some(s) = v.as_str() {
        return hex::decode(s).unwrap();
    }
    let id = v["id"].as_str().unwrap();
    let mut out = blobs.get(id).unwrap_or_else(|| panic!("blob {id}")).clone();
    if let Some(ps) = v.get("patch") {
        for p in ps.as_array().unwrap() {
            let off = p[0].as_u64().unwrap() as usize;
            let b = hex::decode(p[1].as_str().unwrap()).unwrap();
            out[off..off + b.len()].copy_from_slice(&b);
        }
    }
    if let Some(t) = v.get("trunc") {
        out.truncate(t.as_u64().unwrap() as usize);
    }
    if let Some(a) = v.get("append") {
        out.extend(hex::decode(a.as_str().unwrap()).unwrap());
    }
    out
}

struct Gen {
    lines: Vec<Value>,
    blobs: HashMap<String, Vec<u8>>,
}

impl Gen {
    fn blob(&mut self, id: &str, b: &[u8]) {
        self.blobs.insert(id.to_string(), b.to_vec());
        self.lines
            .push(json!({"op": "blob", "id": id, "hex": hex::encode(b)}));
    }
    #[allow(clippy::too_many_arguments)]
    fn case(&mut self, class: &str, name: String, sch: Sch, pk: Value, sig: Value, msg: Value) {
        self.lines.push(json!({
            "op": "case", "class": class, "name": name,
            "scheme": sch.scheme, "pk": pk, "sig": sig, "msg": msg,
        }));
    }
}

fn counter(n: usize) -> Vec<u8> {
    (0..n).map(|i| i as u8).collect()
}

/// Messages whose lengths straddle the SHAKE256 rate (136) boundaries.
fn messages() -> Vec<Vec<u8>> {
    let mut v = vec![vec![], vec![0x72], counter(32)];
    for len in [135usize, 136, 137, 271, 272, 273, 10_000] {
        v.push((0..len).map(|i| (i * 7 + 3) as u8).collect());
    }
    v
}

fn seeds() -> Vec<Vec<u8>> {
    vec![vec![0u8; 32], vec![0xffu8; 32], counter(32)]
}

/// Pad a vector of squares: coefficients with exactly `target` squared
/// norm, each `|c| <= cap`, at random positions.
fn exact_norm_vec(rng: &mut Xs, n: usize, cap: i64, target: u64) -> Vec<i16> {
    let mut pos: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        pos.swap(i, rng.below(i as u64 + 1) as usize);
    }
    let mut v = vec![0i16; n];
    let mut rem = target as i64;
    for &p in &pos {
        if rem == 0 {
            break;
        }
        let mut m = (rem as f64).sqrt() as i64;
        while m * m > rem {
            m -= 1;
        }
        while (m + 1) * (m + 1) <= rem {
            m += 1;
        }
        let m = m.min(cap);
        rem -= m * m;
        v[p] = if rng.below(2) == 1 {
            -m as i16
        } else {
            m as i16
        };
    }
    assert_eq!(rem, 0, "could not place norm {target}");
    v
}

fn norm(v: &[i16]) -> u64 {
    v.iter()
        .map(|&c| (i64::from(c) * i64::from(c)) as u64)
        .sum()
}

/// Build a (pk, sig, msg) whose exact `||(s1, s2)||^2` is `total`, by
/// choosing `s2`, `s1` and solving for the public key `h = (c - s1) / s2`.
fn norm_case(sch: Sch, rng: &mut Xs, total: u64, msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let n = sch.n();
    let salt = sch.salt(0);
    let mut hd = Shake256::new();
    hd.inject(&salt);
    hd.inject(msg);
    hd.flip();
    let mut c0 = vec![0u16; n];
    hash_to_point_vartime_bulk(&mut hd, &mut c0, sch.logn);
    loop {
        let s2: Vec<i16> = (0..n)
            .map(|_| (rng.below(201) as i64 - 100) as i16)
            .collect();
        if !vrfy::is_invertible(&s2, sch.logn) {
            continue;
        }
        let a = norm(&s2);
        assert!(a < total);
        let b = total - a;
        let caps = [300i64, 700, 2000, 6144];
        let cap = *caps
            .iter()
            .find(|&&c| (c * c) as u64 * n as u64 >= b)
            .unwrap();
        let s1 = exact_norm_vec(rng, n, cap, b);
        let mut h = vec![0u16; n];
        vrfy::verify_recover(&mut h, &c0, &s1, &s2, sch.logn);
        assert_eq!(norm(&s1) + norm(&s2), total);
        let mut pk = vec![sch.logn as u8];
        pk.extend(modq_enc(&h));
        assert_eq!(pk.len(), sch.pk_size);
        return (pk, sig_of(sch, 0, &items_of(&s2)));
    }
}

fn gen_scheme(g: &mut Gen, sch: Sch) {
    let s = sch.scheme;
    let msgs = messages();
    let seeds = seeds();
    let mut keys = Vec::new();
    for (k, seed) in seeds.iter().enumerate() {
        let (pk, sk) = sch.keygen(seed);
        g.blob(&format!("pk{s}_{k}"), &pk);
        keys.push((pk, sk));
    }
    for (m, msg) in msgs.iter().enumerate() {
        g.blob(&format!("msg{s}_{m}"), msg);
    }
    // Base signatures: key x message.
    let mut sigs: Vec<Vec<Vec<u8>>> = Vec::new();
    for (k, (_, sk)) in keys.iter().enumerate() {
        let mut row = Vec::new();
        for (m, msg) in msgs.iter().enumerate() {
            let sig = sch.sign(sk, msg);
            g.blob(&format!("sig{s}_{k}_{m}"), &sig);
            row.push(sig);
        }
        sigs.push(row);
    }
    let pk = |k: usize| blobref(&format!("pk{s}_{k}"));
    let sg = |k: usize, m: usize| blobref(&format!("sig{s}_{k}_{m}"));
    let ms = |m: usize| blobref(&format!("msg{s}_{m}"));

    // 1. valid, and valid-but-wrong
    for k in 0..3 {
        for m in 0..msgs.len() {
            g.case(
                "valid",
                format!("valid k{k} m{m}"),
                sch,
                pk(k),
                sg(k, m),
                ms(m),
            );
        }
        g.case(
            "wrong_key",
            format!("wrong key k{k}"),
            sch,
            pk((k + 1) % 3),
            sg(k, 2),
            ms(2),
        );
        let mut other = msgs[2].clone();
        other[0] ^= 1;
        g.case(
            "wrong_msg",
            format!("wrong msg k{k}"),
            sch,
            pk(k),
            sg(k, 2),
            derived(&format!("msg{s}_2"), &[(0, vec![other[0]])], None, &[]),
        );
    }

    // 2. trailing bytes
    let base_len = sigs[0][2].len();
    let mut ks: Vec<usize> = (1..=24).collect();
    ks.extend([32, 33, 40, 41, 64, 100, 128, 255, 256, 257]);
    ks.extend([
        sch.sig_max - base_len,
        sch.sig_max - base_len + 1,
        sch.sig_max - base_len + 2,
        2 * sch.sig_max,
    ]);
    ks.sort_unstable();
    ks.dedup();
    for (pname, pat) in [("zero", 0x00u8), ("ff", 0xff), ("01", 0x01), ("80", 0x80)] {
        for &k in &ks {
            g.case(
                "trailing",
                format!("trailing {pname} x{k}"),
                sch,
                pk(0),
                derived(&format!("sig{s}_0_2"), &[], None, &vec![pat; k]),
                ms(2),
            );
        }
    }
    for m in [0usize, 4, 9] {
        for &k in ks.iter().step_by(3) {
            g.case(
                "trailing",
                format!("trailing zero m{m} x{k}"),
                sch,
                pk(1),
                derived(&format!("sig{s}_1_{m}"), &[], None, &vec![0u8; k]),
                ms(m),
            );
        }
    }
    // trailing bytes on the CT-lengthening boundary: a valid sig plus exactly
    // enough zero bytes to land on sig_max, sig_max+1.
    // (covered by the ks entries above)

    // 3. padding bits of the last byte
    #[allow(clippy::needless_range_loop)]
    for k in 0..3 {
        for m in 0..msgs.len() {
            let sig = &sigs[k][m];
            let (_, used) = items_dec(&sig[2..], sch.n()).unwrap();
            let pad = (sig.len() - 2) * 8 - used;
            assert!(pad < 8);
            let last = sig.len() - 1;
            let mut variants: Vec<u8> = (0..pad).map(|b| 1u8 << b).collect();
            if pad > 1 {
                variants.push((1u8 << pad) - 1);
            }
            for v in variants {
                g.case(
                    "padding_bits",
                    format!("padding k{k} m{m} mask {v:#04x}"),
                    sch,
                    pk(k),
                    derived(
                        &format!("sig{s}_{k}_{m}"),
                        &[(last, vec![sig[last] | v])],
                        None,
                        &[],
                    ),
                    ms(m),
                );
            }
        }
    }

    // 4. truncation
    let mut cuts: Vec<usize> = (1..=12).map(|k| base_len - k).collect();
    cuts.extend([base_len / 2, base_len / 4, 6, 5, 4, 3, 2, 1, 0]);
    for cut in cuts {
        g.case(
            "truncated",
            format!("truncate to {cut}"),
            sch,
            pk(0),
            derived(&format!("sig{s}_0_2"), &[], Some(cut), &[]),
            ms(2),
        );
    }

    // 5. header byte and salt-version byte, all 256 values
    for b in 0..=255u16 {
        let b = b as u8;
        g.case(
            "header_byte",
            format!("header {b:#04x}"),
            sch,
            pk(0),
            derived(&format!("sig{s}_0_2"), &[(0, vec![b])], None, &[]),
            ms(2),
        );
        g.case(
            "salt_version_byte",
            format!("salt version {b}"),
            sch,
            pk(0),
            derived(&format!("sig{s}_0_2"), &[(1, vec![b])], None, &[]),
            ms(2),
        );
    }

    // 6. cross scheme
    let (other, o) = if s == 1024 {
        (S512, 512)
    } else {
        (S1024, 1024)
    };
    let _ = other;
    // our key, other scheme's signature (needs the other scheme's blobs; they
    // are built with the same seeds, so rebuild the signature here)
    {
        let osch = other;
        let (_, osk) = osch.keygen(&seeds[0]);
        let osig = osch.sign(&osk, &msgs[2]);
        g.blob(&format!("xsig{o}_for{s}"), &osig);
        g.case(
            "cross_scheme",
            format!("{o}-sig under {s}-key"),
            sch,
            pk(0),
            blobref(&format!("xsig{o}_for{s}")),
            ms(2),
        );
        let (opk, _) = osch.keygen(&seeds[0]);
        g.blob(&format!("xpk{o}_for{s}"), &opk);
        g.case(
            "cross_scheme",
            format!("{s}-sig under {o}-key"),
            sch,
            blobref(&format!("xpk{o}_for{s}")),
            sg(0, 2),
            ms(2),
        );
    }

    // 7. tiny / garbage lengths
    let mut rng = Xs(0x1234_5678_9abc_def0 ^ u64::from(s));
    let mut tiny: Vec<Vec<u8>> = vec![
        vec![],
        vec![sch.header],
        vec![sch.header, 0],
        vec![sch.header, 0, 0],
        vec![sch.header, 0, 0, 0],
        vec![0],
        vec![0xff, 0xff],
    ];
    for len in (4..=40).chain([
        sch.sig_max - 1,
        sch.sig_max,
        sch.sig_max + 1,
        2 * sch.sig_max,
    ]) {
        let mut b = rng.bytes(len);
        b[0] = sch.header;
        tiny.push(b);
        let mut z = vec![0u8; len];
        z[0] = sch.header;
        tiny.push(z);
        let mut f = vec![0xffu8; len];
        f[0] = sch.header;
        f[1] = 0;
        tiny.push(f);
    }
    for (i, t) in tiny.iter().enumerate() {
        g.case(
            "tiny_garbage",
            format!("garbage #{i} len {}", t.len()),
            sch,
            pk(0),
            lit(t),
            ms(2),
        );
    }

    // 8. coefficient-level constructions (explicit literal signatures)
    let (base_items, _) = items_dec(&sigs[0][2][2..], sch.n()).unwrap();
    let n = sch.n();
    let put = |g: &mut Gen, class: &str, name: String, items: &[Item]| {
        g.case(class, name, sch, pk(0), lit(&sig_of(sch, 0, items)), ms(2));
    };
    put(
        g,
        "coeff",
        "all zero coefficients".into(),
        &vec![(false, 0, 0); n],
    );
    for &p in &[0usize, 1, n / 2, n - 1] {
        let mut it = base_items.clone();
        it[p] = (true, 0, 0);
        put(g, "negative_zero", format!("-0 at {p}"), &it);
        let mut it = base_items.clone();
        it[p] = (false, 0, 0);
        put(g, "coeff", format!("+0 at {p}"), &it);
    }
    for (name, item) in [
        ("m=2047", (false, 127u32, 15u32)),
        ("m=-2047", (true, 127, 15)),
        ("m=2048", (false, 0, 16)),
        ("m=-2048", (true, 0, 16)),
        ("m=2049", (false, 1, 16)),
        ("m=2175", (false, 127, 16)),
        ("m=2176", (false, 0, 17)),
        ("high=18", (false, 5, 18)),
        ("high=40", (true, 5, 40)),
        ("high=200", (false, 5, 200)),
    ] {
        for &p in &[0usize, n / 2, n - 1] {
            let mut it = base_items.clone();
            it[p] = item;
            put(g, "coeff_limit", format!("{name} at {p}"), &it);
        }
    }
    // unary run never terminated
    {
        let mut it = base_items.clone();
        it.truncate(n - 1);
        let mut body = items_enc(&it);
        body.extend(vec![0u8; 300]);
        g.case(
            "coeff_limit",
            "unterminated unary".into(),
            sch,
            pk(0),
            lit(&[vec![sch.header, 0], body].concat()),
            ms(2),
        );
    }
    // all coefficients +-2047: a decodable body of 3*n bytes, far past sig_max
    let big: Vec<Item> = (0..n).map(|i| (i % 2 == 1, 127, 15)).collect();
    put(g, "oversize_body", "all +-2047".into(), &big);
    // bodies grown by one bit at a time to land on / around sig_max
    let mut targets: Vec<usize> = Vec::new();
    for d in -3i64..=3 {
        targets.push((sch.sig_max as i64 + d) as usize);
    }
    targets.extend([sch.sig_max + 100, 2 * sch.sig_max, 3 * n - 2]);
    for t in targets {
        let mut it = base_items.clone();
        let mut i = 0usize;
        while 2 + items_enc(&it).len() < t {
            if it[i % n].2 < 15 {
                it[i % n].2 += 1;
            }
            i += 1;
            assert!(i < 100 * n);
        }
        let sig = sig_of(sch, 0, &it);
        assert_eq!(sig.len(), t);
        g.case(
            "oversize_body",
            format!("decodable body, total length {t}"),
            sch,
            pk(0),
            lit(&sig),
            ms(2),
        );
    }

    // 9. public-key variants
    let pk0 = keys[0].0.clone();
    for b in 0..=255u16 {
        let mut p = pk0.clone();
        p[0] = b as u8;
        if p[0] == pk0[0] {
            continue;
        }
        g.case(
            "pk_header",
            format!("pk header {b:#04x}"),
            sch,
            derived(&format!("pk{s}_0"), &[(0, vec![b as u8])], None, &[]),
            sg(0, 2),
            ms(2),
        );
    }
    let h0 = modq_dec(&pk0[1..], n);
    for &j in &[0usize, 1, n / 2, n - 1] {
        for &v in &[0u16, 1, 12288, 12289, 12290, 16383, 8191] {
            let mut h = h0.clone();
            h[j] = v;
            let mut p = vec![pk0[0]];
            p.extend(modq_enc(&h));
            g.case(
                "pk_coeff",
                format!("pk coefficient {j} = {v}"),
                sch,
                derived(&format!("pk{s}_0"), &diff_patches(&pk0, &p), None, &[]),
                sg(0, 2),
                ms(2),
            );
        }
    }
    for (name, p) in [
        ("all zero", {
            let mut p = vec![pk0[0]];
            p.extend(vec![0u8; pk0.len() - 1]);
            p
        }),
        ("all 0xff body", {
            let mut p = vec![pk0[0]];
            p.extend(vec![0xffu8; pk0.len() - 1]);
            p
        }),
    ] {
        g.case(
            "pk_coeff",
            format!("pk {name}"),
            sch,
            derived(&format!("pk{s}_0"), &diff_patches(&pk0, &p), None, &[]),
            sg(0, 2),
            ms(2),
        );
    }
    for len in [
        0usize,
        1,
        2,
        sch.pk_size - 1,
        sch.pk_size + 1,
        2 * sch.pk_size,
    ] {
        let cutp = if len <= sch.pk_size {
            derived(&format!("pk{s}_0"), &[], Some(len), &[])
        } else {
            derived(
                &format!("pk{s}_0"),
                &[],
                None,
                &vec![0u8; len - sch.pk_size],
            )
        };
        g.case(
            "pk_length",
            format!("pk length {len}"),
            sch,
            cutp,
            sg(0, 2),
            ms(2),
        );
    }

    // 10. norm boundary (the public key is constructed so that the signature's
    // ||(s1,s2)||^2 is exactly the stated total)
    let mut totals: Vec<(String, u64)> = Vec::new();
    for draw in 0..2 {
        for d in -3i64..=3 {
            totals.push((
                format!("bound{d:+} draw{draw}"),
                (sch.bound as i64 + d) as u64,
            ));
        }
    }
    totals.push(("bound/2".into(), sch.bound / 2));
    for (name, t) in [
        ("2^31-1", (1u64 << 31) - 1),
        ("2^31", 1 << 31),
        ("2^32-1", (1 << 32) - 1),
        ("2^32", 1 << 32),
        ("2^32+1", (1 << 32) + 1),
        ("2^32+bound", (1 << 32) + sch.bound),
        ("2^33+7", (1 << 33) + 7),
    ] {
        totals.push((name.to_string(), t));
    }
    for (name, t) in totals {
        let msg = format!("norm {name}").into_bytes();
        let (npk, nsig) = norm_case(sch, &mut rng, t, &msg);
        let want = if t <= sch.bound { 0 } else { -4 };
        let got = if s == 1024 {
            det1024::verify_compressed_det(&nsig, &npk, &msg)
        } else {
            det512::verify_compressed_det(&nsig, &npk, &msg)
        };
        assert_eq!(got, want, "constructed norm case {name} ({t})");
        g.case(
            "norm_boundary",
            format!("norm {name} = {t}"),
            sch,
            lit(&npk),
            lit(&nsig),
            lit(&msg),
        );
    }

    // 11. keygen and sign records
    for len in [0usize, 1, 31, 32, 33, 48, 1000] {
        for (v, base) in [("zero", 0u8), ("a5", 0xa5), ("counter", 1)] {
            let seed: Vec<u8> = if v == "counter" {
                (0..len).map(|i| (i * 31 + 7) as u8).collect()
            } else {
                vec![base; len]
            };
            g.lines.push(json!({
                "op": "keygen", "name": format!("keygen len {len} {v}"),
                "scheme": sch.scheme, "seed": hex::encode(&seed),
            }));
        }
    }
    for &(rs, i) in RESTART_CASES.iter().filter(|c| c.0 == sch.scheme) {
        g.lines.push(json!({
            "op": "sign", "name": format!("sign restart {rs} #{i}"),
            "scheme": sch.scheme, "seed": hex::encode([0x42u8; 32]),
            "msg": hex::encode(restart_msg(i)),
        }));
    }
    let sign_msg_lens = [
        0usize, 1, 2, 134, 135, 136, 137, 138, 271, 272, 273, 1000, 4096,
    ];
    for (si, seed) in [
        vec![0u8; 32],
        vec![0xffu8; 32],
        counter(32),
        counter(48),
        vec![7u8; 31],
        vec![9u8; 33],
    ]
    .iter()
    .enumerate()
    {
        for &len in &sign_msg_lens {
            let msg: Vec<u8> = (0..len).map(|i| (i * 13 + si) as u8).collect();
            g.lines.push(json!({
                "op": "sign", "name": format!("sign seed#{si} len {len}"),
                "scheme": sch.scheme, "seed": hex::encode(seed), "msg": hex::encode(&msg),
            }));
        }
    }
}

fn generate() -> Vec<Value> {
    let mut g = Gen {
        lines: Vec::new(),
        blobs: HashMap::new(),
    };
    gen_scheme(&mut g, S1024);
    gen_scheme(&mut g, S512);
    g.lines
}

fn fixture(name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests/fixtures/falcon");
    p.push(name);
    p
}

fn to_jsonl(lines: &[Value]) -> String {
    let mut s = String::new();
    for l in lines {
        s.push_str(&serde_json::to_string(l).unwrap());
        s.push('\n');
    }
    s
}

fn load(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(fixture(name))
        .unwrap_or_else(|e| panic!("cannot read fixture {name}: {e}"));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

fn sha_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

struct Case {
    idx: usize,
    sch: Sch,
    name: String,
    class: String,
    pk: Vec<u8>,
    sig: Vec<u8>,
    msg: Vec<u8>,
    go: Value,
}

fn sch_of(v: &Value) -> Sch {
    if v["scheme"].as_u64().unwrap() == 1024 {
        S1024
    } else {
        S512
    }
}

type Keygens = Vec<(usize, Value, Value)>;
type Signs = Vec<(usize, Value, Value, Vec<u8>)>;

fn cases_with_go() -> (Vec<Case>, Keygens, Signs) {
    let input = load("parity_cases.jsonl");
    let go = load("parity_go.jsonl");
    assert_eq!(
        input.len(),
        go.len(),
        "go output must have one line per input line"
    );
    let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut cases = Vec::new();
    let mut keygens = Vec::new();
    let mut signs = Vec::new();
    for (i, (inp, g)) in input.iter().zip(&go).enumerate() {
        assert_eq!(g["i"].as_u64().unwrap() as usize, i);
        match inp["op"].as_str().unwrap() {
            "blob" => {
                blobs.insert(
                    inp["id"].as_str().unwrap().to_string(),
                    hex::decode(inp["hex"].as_str().unwrap()).unwrap(),
                );
            }
            "case" => cases.push(Case {
                idx: i,
                sch: sch_of(inp),
                name: inp["name"].as_str().unwrap().to_string(),
                class: inp["class"].as_str().unwrap().to_string(),
                pk: resolve(&blobs, &inp["pk"]),
                sig: resolve(&blobs, &inp["sig"]),
                msg: resolve(&blobs, &inp["msg"]),
                go: g.clone(),
            }),
            "keygen" => keygens.push((i, inp.clone(), g.clone())),
            "sign" => signs.push((i, inp.clone(), g.clone(), resolve(&blobs, &inp["msg"]))),
            o => panic!("op {o}"),
        }
    }
    (cases, keygens, signs)
}

/// Describe a go verify/convert answer in one comparable token.
fn go_token(v: &Value) -> String {
    match v["cls"].as_str().unwrap() {
        "ok" => "ok".to_string(),
        "code" => format!("code {}", v["code"].as_i64().unwrap()),
        other => other.to_string(),
    }
}

/// Public-API verify result as `(accept, code)`; `None` code = no code.
fn p_verify(b: FalconBackend, c: &Case) -> Result<i32, FalconError> {
    if c.sch.scheme == 1024 {
        falcon_verify_code_with(b, &c.pk, &c.sig, &c.msg)
    } else {
        falcon512_verify_code_with(b, &c.pk, &c.sig, &c.msg)
    }
}

fn check_verify(c: &Case, got: Result<i32, String>, layer: &str, out: &mut Vec<String>) {
    let tok = go_token(&c.go["verify"]);
    let ok = match (&tok[..], &got) {
        ("ok", Ok(0)) => true,
        ("pubkey_size", Err(e)) => e.contains("pubkey size"),
        ("empty", Ok(rc)) => *rc != 0,
        (t, Ok(rc)) if t.starts_with("code ") => t == format!("code {rc}"),
        _ => false,
    };
    if !ok {
        out.push(format!(
            "[{layer}] verify #{} {} ({}): go={tok} got={got:?}",
            c.idx, c.name, c.class
        ));
    }
}

fn check_convert(c: &Case, got: Result<Vec<u8>, ConvErr>, layer: &str, out: &mut Vec<String>) {
    let tok = go_token(&c.go["convert"]);
    let ok = match (&tok[..], &got) {
        ("ok", Ok(ct)) => sha_hex(ct) == c.go["convert"]["ct_sha"].as_str().unwrap(),
        ("short", Err(ConvErr::Size)) => true,
        (t, Err(ConvErr::Code(rc))) if t.starts_with("code ") => t == format!("code {rc}"),
        _ => false,
    };
    if !ok {
        out.push(format!(
            "[{layer}] convert #{} {} ({}): len {} go={tok} got={}",
            c.idx,
            c.name,
            c.class,
            c.sig.len(),
            match &got {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("{e:?}"),
            }
        ));
    }
}

#[derive(Debug)]
enum ConvErr {
    Size,
    Code(i32),
}

fn p_convert(b: FalconBackend, c: &Case) -> Result<Vec<u8>, ConvErr> {
    let r = if c.sch.scheme == 1024 {
        falcon_convert_compressed_to_ct_with(b, &c.sig).map(|a| a.to_vec())
    } else {
        falcon512_convert_compressed_to_ct_with(b, &c.sig).map(|a| a.to_vec())
    };
    r.map_err(|e| match e {
        FalconError::InvalidSignatureSize(_) => ConvErr::Size,
        FalconError::ConvertToCtFailed(rc) => ConvErr::Code(rc),
        e => panic!("unexpected {e:?}"),
    })
}

fn rs_verify(c: &Case) -> i32 {
    if c.sch.scheme == 1024 {
        det1024::verify_compressed_det(&c.sig, &c.pk, &c.msg)
    } else {
        det512::verify_compressed_det(&c.sig, &c.pk, &c.msg)
    }
}

fn rs_convert(c: &Case) -> Result<Vec<u8>, ConvErr> {
    let mut ct = vec![0u8; c.sch.ct_size];
    let rc = if c.sch.scheme == 1024 {
        det1024::convert_compressed_to_ct(&mut ct, &c.sig)
    } else {
        det512::convert_compressed_to_ct(&mut ct, &c.sig)
    };
    if rc == 0 {
        Ok(ct)
    } else {
        Err(ConvErr::Code(rc))
    }
}

#[cfg(feature = "c-backend")]
mod cffi {
    use std::os::raw::{c_int, c_void};
    extern "C" {
        pub fn falcon_det1024_verify_compressed(
            sig: *const c_void,
            sig_len: usize,
            pubkey: *const c_void,
            data: *const c_void,
            data_len: usize,
        ) -> c_int;
        pub fn falcon_det1024_convert_compressed_to_ct(
            sig_ct: *mut c_void,
            sig: *const c_void,
            sig_len: usize,
        ) -> c_int;
        pub fn falcon_det1024_get_salt_version(sig: *const c_void) -> c_int;
        pub fn falcon_det512_verify_compressed(
            sig: *const c_void,
            sig_len: usize,
            pubkey: *const c_void,
            data: *const c_void,
            data_len: usize,
        ) -> c_int;
        pub fn falcon_det512_convert_compressed_to_ct(
            sig_ct: *mut c_void,
            sig: *const c_void,
            sig_len: usize,
        ) -> c_int;
        pub fn falcon_det512_get_salt_version(sig: *const c_void) -> c_int;
    }
}

#[cfg(feature = "c-backend")]
fn c_ptr(b: &[u8]) -> *const std::os::raw::c_void {
    if b.is_empty() {
        std::ptr::null()
    } else {
        b.as_ptr() as *const _
    }
}

/// The C library called directly, exactly as go's cgo layer calls it (no
/// size pre-validation of ours in between). `pk` must be the exact size.
#[cfg(feature = "c-backend")]
fn c_verify(c: &Case) -> i32 {
    unsafe {
        if c.sch.scheme == 1024 {
            cffi::falcon_det1024_verify_compressed(
                c.sig.as_ptr() as *const _,
                c.sig.len(),
                c.pk.as_ptr() as *const _,
                c_ptr(&c.msg),
                c.msg.len(),
            )
        } else {
            cffi::falcon_det512_verify_compressed(
                c.sig.as_ptr() as *const _,
                c.sig.len(),
                c.pk.as_ptr() as *const _,
                c_ptr(&c.msg),
                c.msg.len(),
            )
        }
    }
}

#[cfg(feature = "c-backend")]
fn c_convert(c: &Case) -> Result<Vec<u8>, ConvErr> {
    let mut ct = vec![0u8; c.sch.ct_size];
    let rc = unsafe {
        if c.sch.scheme == 1024 {
            cffi::falcon_det1024_convert_compressed_to_ct(
                ct.as_mut_ptr() as *mut _,
                c.sig.as_ptr() as *const _,
                c.sig.len(),
            )
        } else {
            cffi::falcon_det512_convert_compressed_to_ct(
                ct.as_mut_ptr() as *mut _,
                c.sig.as_ptr() as *const _,
                c.sig.len(),
            )
        }
    };
    if rc == 0 {
        Ok(ct)
    } else {
        Err(ConvErr::Code(rc))
    }
}

/// Run every layer over every case; return all mismatches vs go.
fn replay_all(cases: &[Case]) -> Vec<String> {
    let mut out = Vec::new();
    for c in cases {
        let exact_pk = c.pk.len() == c.sch.pk_size;
        // -- layer P: the public API on each compiled backend ----------------
        for &b in FalconBackend::all() {
            let layer = format!("public/{b}");
            check_verify(
                c,
                p_verify(b, c).map_err(|e| e.to_string()),
                &layer,
                &mut out,
            );
            // the bool API must agree with the code API on accept/reject
            if c.sch.scheme == 1024 {
                let accept = matches!(falcon_verify_with(b, &c.pk, &c.sig, &c.msg), Ok(true));
                if accept != (go_token(&c.go["verify"]) == "ok") {
                    out.push(format!(
                        "[{layer}] falcon_verify #{} {}: accept={accept}, go={}",
                        c.idx,
                        c.name,
                        go_token(&c.go["verify"])
                    ));
                }
            }
            check_convert(c, p_convert(b, c), &layer, &mut out);
            // salt version: go answers sig[1] (0 when shorter than 2 bytes)
            let salt = if c.sch.scheme == 1024 {
                falcon_salt_version_with(b, &c.sig)
            } else {
                falcon512_salt_version_with(b, &c.sig)
            };
            let want = c.go["salt"].as_u64().unwrap() as u8;
            if salt != Ok(want) {
                out.push(format!(
                    "[{layer}] salt_version #{} {}: len {} go={want} got={salt:?}",
                    c.idx,
                    c.name,
                    c.sig.len()
                ));
            }
        }
        // -- layer D: rs::det* directly, no lib.rs size pre-validation -------
        if exact_pk {
            check_verify(c, Ok(rs_verify(c)), "rs-direct", &mut out);
        }
        if c.sig.len() >= 2 {
            check_convert(c, rs_convert(c), "rs-direct", &mut out);
            let s = if c.sch.scheme == 1024 {
                det1024::get_salt_version(&c.sig)
            } else {
                det512::get_salt_version(&c.sig)
            };
            if s != c.go["salt"].as_i64().unwrap() as i32 {
                out.push(format!("[rs-direct] salt #{} {}", c.idx, c.name));
            }
        }
        // -- layer D: the C library directly ---------------------------------
        #[cfg(feature = "c-backend")]
        {
            if exact_pk {
                check_verify(c, Ok(c_verify(c)), "c-direct", &mut out);
            }
            if c.sig.len() >= 2 {
                check_convert(c, c_convert(c), "c-direct", &mut out);
                let s = unsafe {
                    if c.sch.scheme == 1024 {
                        cffi::falcon_det1024_get_salt_version(c.sig.as_ptr() as *const _)
                    } else {
                        cffi::falcon_det512_get_salt_version(c.sig.as_ptr() as *const _)
                    }
                };
                if s != c.go["salt"].as_i64().unwrap() as i32 {
                    out.push(format!("[c-direct] salt #{} {}", c.idx, c.name));
                }
            }
        }
    }
    out
}

fn histogram(cases: &[Case]) -> BTreeMap<String, usize> {
    let mut h = BTreeMap::new();
    for c in cases {
        *h.entry(format!(
            "{} verify {}",
            c.sch.scheme,
            go_token(&c.go["verify"])
        ))
        .or_insert(0) += 1;
        *h.entry(format!(
            "{} convert {}",
            c.sch.scheme,
            go_token(&c.go["convert"])
        ))
        .or_insert(0) += 1;
    }
    h
}

#[test]
fn regen() {
    if std::env::var("REGEN_FALCON_PARITY_CORPUS").is_err() {
        return;
    }
    let lines = generate();
    std::fs::write(fixture("parity_cases.jsonl"), to_jsonl(&lines)).unwrap();
    eprintln!("wrote {} corpus lines", lines.len());
}

/// The committed input is exactly what the generator produces (so the
/// fixture cannot drift from the code that documents it).
#[test]
fn committed_input_matches_generator() {
    let want = to_jsonl(&generate());
    let have = std::fs::read_to_string(fixture("parity_cases.jsonl")).unwrap();
    assert!(
        want == have,
        "parity_cases.jsonl is stale; regenerate with REGEN_FALCON_PARITY_CORPUS=1 and rerun tools/falcon-oracle"
    );
}

#[test]
fn replay_malformed_input_corpus_against_go() {
    let (cases, _, _) = cases_with_go();
    let hist = histogram(&cases);
    for (k, v) in &hist {
        eprintln!("{v:6}  {k}");
    }
    eprintln!("{} cases", cases.len());
    let mismatches = replay_all(&cases);
    for m in mismatches.iter().take(40) {
        eprintln!("MISMATCH {m}");
    }
    assert!(
        mismatches.is_empty(),
        "{} mismatches against go (first: {})",
        mismatches.len(),
        mismatches.first().cloned().unwrap_or_default()
    );
}

#[test]
fn replay_keygen_and_sign_against_go() {
    let (_, keygens, signs) = cases_with_go();
    for &b in FalconBackend::all() {
        for (i, inp, g) in &keygens {
            let seed = hex::decode(inp["seed"].as_str().unwrap()).unwrap();
            let (pk, sk) = if inp["scheme"] == 1024 {
                falcon_keygen_with(b, &seed).unwrap()
            } else {
                falcon512_keygen_with(b, &seed).unwrap()
            };
            assert_eq!(g["ok"], json!(true), "#{i}");
            assert_eq!(
                sha_hex(&pk),
                g["pk_sha"].as_str().unwrap(),
                "{b} #{i} {inp}"
            );
            assert_eq!(
                sha_hex(&sk),
                g["sk_sha"].as_str().unwrap(),
                "{b} #{i} {inp}"
            );
        }
        for (i, inp, g, msg) in &signs {
            let seed = hex::decode(inp["seed"].as_str().unwrap()).unwrap();
            let (sch, sig) = if inp["scheme"] == 1024 {
                let (_, sk) = falcon_keygen_with(b, &seed).unwrap();
                (S1024, falcon_sign_with(b, &sk, msg).unwrap())
            } else {
                let (_, sk) = falcon512_keygen_with(b, &seed).unwrap();
                (S512, falcon512_sign_with(b, &sk, msg).unwrap())
            };
            let _ = sch;
            assert_eq!(g["ok"], json!(true), "#{i}");
            assert_eq!(sig.len() as u64, g["sig_len"].as_u64().unwrap(), "{b} #{i}");
            assert_eq!(
                sha_hex(&sig),
                g["sig_sha"].as_str().unwrap(),
                "{b} #{i} {inp}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Structure-aware differential fuzz: Rust backend vs vendored C backend
// ---------------------------------------------------------------------------

type FuzzOut = (
    Result<i32, FalconError>,
    Result<Vec<u8>, FalconError>,
    Result<u8, FalconError>,
);

#[cfg(feature = "c-backend")]
fn fuzz_run(sch: Sch, b: FalconBackend, pk: &[u8], sig: &[u8], msg: &[u8]) -> FuzzOut {
    if sch.scheme == 1024 {
        (
            falcon_verify_code_with(b, pk, sig, msg),
            falcon_convert_compressed_to_ct_with(b, sig).map(|a| a.to_vec()),
            falcon_salt_version_with(b, sig),
        )
    } else {
        (
            falcon512_verify_code_with(b, pk, sig, msg),
            falcon512_convert_compressed_to_ct_with(b, sig).map(|a| a.to_vec()),
            falcon512_salt_version_with(b, sig),
        )
    }
}

/// Mutations act on the decoded coefficients / public-key polynomial and are
/// re-encoded with the test-side encoder, so most mutants are well-formed and
/// reach the norm check instead of dying in the decoder.
/// `FALCON_PARITY_FUZZ_ITERS` sets the iteration count per scheme (default
/// 3000; the audit ran 1,000,000 in release mode).
#[cfg(feature = "c-backend")]
#[test]
fn structure_aware_fuzz() {
    let iters: usize = std::env::var("FALCON_PARITY_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    let seed: u64 = std::env::var("FALCON_PARITY_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5EED_FA1C);
    let mut hist: BTreeMap<String, usize> = BTreeMap::new();
    for sch in [S1024, S512] {
        let mut rng = Xs(seed ^ u64::from(sch.scheme));
        let n = sch.n();
        let (pk0, sk0) = sch.keygen(&[0x42u8; 32]);
        let msg0 = b"structure aware fuzz".to_vec();
        let sig0 = sch.sign(&sk0, &msg0);
        let (items0, _) = items_dec(&sig0[2..], n).unwrap();
        let h0 = modq_dec(&pk0[1..], n);
        for it in 0..iters {
            let (pk, sig, msg, kname): (Vec<u8>, Vec<u8>, Vec<u8>, &str) = match it % 6 {
                0 => {
                    let ml = rng.below(40) as usize;
                    let m = rng.bytes(ml);
                    let total = (sch.bound as i64 + rng.below(401) as i64 - 200) as u64;
                    let (pk, sig) = norm_case(sch, &mut rng, total, &m);
                    (pk, sig, m, "norm")
                }
                1 => {
                    let mut items = items0.clone();
                    for _ in 0..1 + rng.below(3) {
                        let p = rng.below(n as u64) as usize;
                        let c = items[p];
                        items[p] = match rng.below(8) {
                            0 => (c.0, (c.1 + 1) & 127, c.2),
                            1 => (!c.0, c.1, c.2),
                            2 => (false, 0, 0),
                            3 => (true, 0, 0),
                            4 => (rng.below(2) == 1, 127, 15),
                            5 => (rng.below(2) == 1, rng.below(128) as u32, 16),
                            6 => (c.0, c.1, c.2 + 1 + rng.below(20) as u32),
                            _ => (
                                rng.below(2) == 1,
                                rng.below(128) as u32,
                                rng.below(4) as u32,
                            ),
                        };
                    }
                    (pk0.clone(), sig_of(sch, 0, &items), msg0.clone(), "coeff")
                }
                2 => {
                    let mut sig = sig0.clone();
                    match rng.below(5) {
                        0 => {
                            let p = rng.below(sig.len() as u64) as usize;
                            sig[p] ^= 1 << rng.below(8);
                        }
                        1 => sig.truncate(rng.below(sig.len() as u64) as usize),
                        2 => {
                            let k = 1 + rng.below(40) as usize;
                            sig.extend(rng.bytes(k));
                        }
                        3 => {
                            let k = 1 + rng.below(40) as usize;
                            sig.extend(vec![0u8; k]);
                        }
                        _ => {
                            let l = sig.len() - 1;
                            sig[l] |= 1 << rng.below(8);
                        }
                    }
                    (pk0.clone(), sig, msg0.clone(), "bytes")
                }
                3 => {
                    let mut h = h0.clone();
                    for _ in 0..1 + rng.below(3) {
                        let p = rng.below(n as u64) as usize;
                        h[p] = match rng.below(4) {
                            0 => rng.below(12289) as u16,
                            1 => 12289 + rng.below(4094) as u16,
                            2 => 16383,
                            _ => (h[p] + 1) % 12289,
                        };
                    }
                    let mut pk = vec![pk0[0]];
                    pk.extend(modq_enc(&h));
                    (pk, sig0.clone(), msg0.clone(), "pk")
                }
                4 => {
                    let items: Vec<Item> = (0..n)
                        .map(|_| {
                            let hi = if rng.below(50) == 0 {
                                rng.below(20)
                            } else {
                                rng.below(2)
                            };
                            (rng.below(2) == 1, rng.below(128) as u32, hi as u32)
                        })
                        .collect();
                    (pk0.clone(), sig_of(sch, 0, &items), msg0.clone(), "random")
                }
                _ => {
                    let mut sig = sig0.clone();
                    sig[0] = rng.next() as u8;
                    sig[1] = rng.next() as u8;
                    (pk0.clone(), sig, msg0.clone(), "hdr")
                }
            };
            let r = fuzz_run(sch, FalconBackend::Rust, &pk, &sig, &msg);
            let c = fuzz_run(sch, FalconBackend::C, &pk, &sig, &msg);
            assert_eq!(r.0, c.0, "verify differs: {} {kname} iter {it}", sch.scheme);
            assert_eq!(
                r.1, c.1,
                "convert differs: {} {kname} iter {it}",
                sch.scheme
            );
            assert_eq!(r.2, c.2, "salt differs: {} {kname} iter {it}", sch.scheme);
            let vtok = match &r.0 {
                Ok(c) => format!("{c}"),
                Err(e) => format!("{e}"),
            };
            let ctok = match &r.1 {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("{e}"),
            };
            *hist
                .entry(format!("{} {kname:6} verify {vtok}", sch.scheme))
                .or_insert(0) += 1;
            *hist
                .entry(format!("{} {kname:6} convert {ctok}", sch.scheme))
                .or_insert(0) += 1;
        }
    }
    for (k, v) in &hist {
        eprintln!("{v:8}  {k}");
    }
    if iters >= 3000 {
        for s in ["1024", "512"] {
            for want in [
                format!("{s} norm   verify 0"),
                format!("{s} norm   verify -4"),
                format!("{s} coeff  verify -3"),
                format!("{s} coeff  verify -4"),
                format!("{s} coeff  convert ok"),
                format!("{s} bytes  verify -3"),
                format!("{s} pk     verify -3"),
            ] {
                assert!(hist.contains_key(&want), "outcome never exercised: {want}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// falcon v0.2.0's own known-answer tests (tests/test_deterministic*_kat.h)
// ---------------------------------------------------------------------------

/// Quoted hex strings of a `static const char *const NAME[]` in a KAT header.
fn kat_array(text: &str, name: &str) -> Vec<Vec<u8>> {
    let start = text.find(&format!("{name}[]")).expect("kat array");
    let body = &text[start..];
    let end = body.find("};").unwrap();
    body[..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|h| hex::decode(h).unwrap())
        .collect()
}

/// Replays the 512 compressed + 32 CT known answers falcon's own C test suite
/// checks (`falcon_det*_sign_compressed` / `convert_compressed_to_ct` with
/// the `key-NNNN` / `msg-NNNN` derivations of `test_inner`) on every backend:
/// keygen from the 8-byte seed, SHAKE256-derived message, signature bytes,
/// salt version, verify, and the CT form.
#[test]
fn replay_falcon_known_answer_tests() {
    for (sch, file, arr) in [
        (S1024, "test_deterministic1024_kat.h", "FALCON_DET1024_KAT"),
        (S512, "test_deterministic512_kat.h", "FALCON_DET512_KAT"),
    ] {
        let mut path = fixture("kat");
        path.push(file);
        let text = std::fs::read_to_string(path).unwrap();
        let sigs = kat_array(&text, arr);
        let cts = kat_array(&text, &format!("{arr}_CT"));
        assert_eq!(sigs.len(), 512);
        assert_eq!(cts.len(), 32);
        for &b in FalconBackend::all() {
            for (len, want) in sigs.iter().enumerate() {
                let mut mrng = Shake256::prng_from_seed(format!("msg-{len:04}").as_bytes());
                let msg = mrng.extract_vec(len);
                let seed = format!("key-{len:04}");
                let (pk, sk, sig, code, ct, salt) = if sch.scheme == 1024 {
                    let (pk, sk) = falcon_keygen_with(b, seed.as_bytes()).unwrap();
                    let sig = falcon_sign_with(b, &sk, &msg).unwrap();
                    let code = falcon_verify_code_with(b, &pk, &sig, &msg).unwrap();
                    let ct = falcon_convert_compressed_to_ct_with(b, &sig)
                        .unwrap()
                        .to_vec();
                    let salt = falcon_salt_version_with(b, &sig).unwrap();
                    (pk, sk, sig, code, ct, salt)
                } else {
                    let (pk, sk) = falcon512_keygen_with(b, seed.as_bytes()).unwrap();
                    let sig = falcon512_sign_with(b, &sk, &msg).unwrap();
                    let code = falcon512_verify_code_with(b, &pk, &sig, &msg).unwrap();
                    let ct = falcon512_convert_compressed_to_ct_with(b, &sig)
                        .unwrap()
                        .to_vec();
                    let salt = falcon512_salt_version_with(b, &sig).unwrap();
                    (pk, sk, sig, code, ct, salt)
                };
                let _ = (pk, sk);
                assert_eq!(&sig, want, "{b} {} KAT data_len={len}", sch.scheme);
                assert_eq!(code, 0);
                assert_eq!(salt, 0);
                if len < 32 {
                    assert_eq!(ct, cts[len], "{b} {} CT KAT {len}", sch.scheme);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Signing restarts (the `sign_dyn` retry loop)
// ---------------------------------------------------------------------------

fn restarts() -> u64 {
    crate::rs::sign::SIGN_RESTARTS.with(|c| c.get())
}

/// Message `i` of the restart search for a scheme.
fn restart_msg(i: usize) -> Vec<u8> {
    format!("restart search message {i}").into_bytes()
}

/// Search (FALCON_PARITY_RESTART_SEARCH=N signatures per scheme; release mode
/// recommended) for messages whose signing needs at least one restart of the
/// Gaussian sampler loop. Prints `scheme index restarts` lines; the committed
/// list in `RESTART_CASES` came from this.
#[test]
fn find_sign_restarts() {
    let n: usize = std::env::var("FALCON_PARITY_RESTART_SEARCH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    for sch in [S1024, S512] {
        let (_, sk) = sch.keygen(&[0x42u8; 32]);
        let mut found = 0;
        let mut total = 0u64;
        for i in 0..n {
            let before = restarts();
            sch.sign(&sk, &restart_msg(i));
            let r = restarts() - before;
            total += r;
            if r > 0 && found < 8 {
                eprintln!("RESTART {} {} {}", sch.scheme, i, r);
                found += 1;
            }
        }
        eprintln!("scheme {}: {n} signs, {total} restarts", sch.scheme);
    }
}

/// (scheme, message index) pairs, signed with seed `[0x42; 32]`, that need at
/// least one restart; their go signatures are in the corpus as `sign restart`
/// records.
const RESTART_CASES: &[(u32, usize)] = &[
    (512, 264620),
    (512, 353192),
    (512, 556624),
    (512, 581632),
    (512, 882504),
    (512, 1122182),
    (512, 1193092),
];

#[test]
fn restart_cases_really_restart() {
    for &(scheme, i) in RESTART_CASES {
        let sch = if scheme == 1024 { S1024 } else { S512 };
        let (_, sk) = sch.keygen(&[0x42u8; 32]);
        let before = restarts();
        sch.sign(&sk, &restart_msg(i));
        assert!(
            restarts() > before,
            "{scheme} message {i} no longer restarts"
        );
    }
}
