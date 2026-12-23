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

//! Repeats the steps `tools/cadaver-oracle` took with go's tracer, compares the
//! files, and reads the service's file go read. Issue #2907.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use algo_agreement::trace::{Cadaver, CadaverReader, CadaverRecord};
use algo_agreement::*;
use algo_types::{Round, CONSENSUS_V41};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoRow {
    name: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    err: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    sizes: BTreeMap<String, usize>,
    #[serde(default)]
    commit: String,
    #[serde(default)]
    counts: BTreeMap<String, usize>,
}

fn rows() -> Vec<GoRow> {
    let rows = include_str!("fixtures/cadaver/go.jsonl").lines();
    rows.map(|r| serde_json::from_str(r).unwrap()).collect()
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("algo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn files(&self) -> (BTreeMap<String, String>, BTreeMap<String, usize>) {
        std::fs::read_dir(&self.0)
            .unwrap()
            .map(|f| {
                let f = f.unwrap();
                let name = f.file_name().into_string().unwrap();
                let b = std::fs::read(f.path()).unwrap();
                (
                    (name.clone(), hex::encode(Sha256::digest(&b))),
                    (name, b.len()),
                )
            })
            .unzip()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn steps(cadaver: &mut Cadaver, steps: std::ops::Range<u64>) {
    for i in steps {
        let player = Player {
            round: Round(100 + i / 50),
            period: Period(i / 25 % 2),
            step: SOFT,
            ..zero_player()
        };
        let event = Event::Timeout(TimeoutEvent {
            t: EventType::Timeout,
            random_entropy: i << 40,
            round: player.round,
            proto: ConsensusVersionView {
                err: None,
                version: CONSENSUS_V41.into(),
            },
        });
        let round = player.round;
        cadaver.trace_input(&player, &event).unwrap();
        let actions = [Action::Rezero(RezeroAction { round })];
        cadaver.trace_output(&actions).unwrap();
    }
}

/// go's `player{}`.
fn zero_player() -> Player {
    Player {
        deadline: Deadline::default(),
        ..Player::default()
    }
}

fn open(size: u64, dir: &Path, commit: &str) -> Result<Option<Cadaver>, trace::CadaverError> {
    Cadaver::open(size, dir, commit)
}

#[test]
fn files_are_filled_rotated_and_reopened_as_go_does() {
    let rows = rows();
    let row = |name: &str| rows.iter().find(|r| r.name == name).unwrap();
    let dir = Dir::new("cadaver-files");
    let mut cadaver = None;
    for (name, range) in [
        ("filling", 0..400),
        ("rotated", 400..1000),
        ("rotated twice", 1000..1600),
        ("restarted", 1600..1610),
    ] {
        let row = row(name);
        if name == "restarted" {
            cadaver = None;
        }
        let cadaver = cadaver.get_or_insert_with(|| {
            open(row.size, &dir.0, &row.commit)
                .unwrap()
                .expect("it is on")
        });
        steps(cadaver, range);
        let (files, sizes) = dir.files();
        assert_eq!(sizes, row.sizes, "{name}");
        assert_eq!(files, row.files, "{name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.0.join("agreement.cdv")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o666);
    }

    // The two files together are one trace, which goes on after the rotation.
    let mut trace = std::fs::read(dir.0.join("agreement.cdv.archive")).unwrap();
    trace.extend(std::fs::read(dir.0.join("agreement.cdv")).unwrap());
    let records = CadaverReader::new(&trace[..]).read_all().unwrap();
    let metas: Vec<_> = records
        .iter()
        .filter_map(|r| match r {
            CadaverRecord::Meta(m) => Some(m.num_opened),
            CadaverRecord::EndOfSequence => Some(u64::MAX),
            _ => None,
        })
        .collect();
    assert_eq!(metas.len(), 4, "{metas:?}");
    assert_eq!(metas[1], metas[0] + 1);
    assert_eq!(metas[2..], [u64::MAX, 0]);
}

#[test]
fn what_go_refuses_is_refused() {
    let dir = Dir::new("cadaver-refused");
    let mut seen = 0;
    for row in rows() {
        let dir = match &row.name[..] {
            "refused" => dir.0.clone(),
            "missing" => dir.0.join("missing"),
            _ => continue,
        };
        let err = open(row.size, &dir, "").unwrap_err().to_string();
        let root = dir.display().to_string();
        let err = err.replace(&root, "DIR/missing").replace('\\', "/");
        assert_eq!(err, row.err, "{}", row.size);
        seen += 1;
    }
    assert_eq!(seen, 5);
    assert!(dir.files().0.is_empty());
    assert!(open(0, &dir.0, "").unwrap().is_none());
    let off = rows().into_iter().find(|r| r.name == "off").unwrap();
    assert_eq!(off.files, dir.files().0);
}

/// go's reader read this file, which the service wrote, and go's writer wrote
/// the same bytes for what it had read.
#[test]
fn the_file_go_read_holds_what_go_found() {
    let gz = &include_bytes!("fixtures/cadaver/service.cdv.gz")[..];
    let mut file = Vec::new();
    GzDecoder::new(gz).read_to_end(&mut file).unwrap();
    let mut counts = BTreeMap::new();
    let mut count = |what: String| *counts.entry(what).or_default() += 1;
    for r in CadaverReader::new(&file[..]).read_all().unwrap() {
        match r {
            CadaverRecord::Player(_) => count("player".into()),
            CadaverRecord::Event(e) => count(trace::event_name(e.t)),
            CadaverRecord::Action(actions) => {
                actions.iter().for_each(|a| count(trace::action_name(a.t)));
            }
            CadaverRecord::EventPayload(_) => count("payload".into()),
            _ => {}
        }
    }
    let row = rows().into_iter().find(|r| r.name == "service").unwrap();
    assert_eq!(counts, row.counts);
}
