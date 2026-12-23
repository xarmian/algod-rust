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

//! `autopsy` subcommand — read cadaver binary trace logs produced by the
//! agreement service and render a human-readable round-by-round timeline.
//!
//! The files are go's (`agreement/cadaver.go`), so go-algorand's
//! `tools/debug/coroner` reads them too, and this command reads go's. Like go's
//! `PrepareAutopsy` it streams `.cdv.archive` first, then the active `.cdv`.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use algo_agreement::trace::{
    action_name, event_name, CadaverReader, CadaverRecord, PlayerSnapshot,
};
use anyhow::Context;
use serde::Serialize;

/// Output format for the rendered timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutopsyFormat {
    /// Human-readable plain-text timeline (default).
    Text,
    /// JSON array of records, suitable for scripting / further analysis.
    Json,
}

/// Run the `autopsy` command.
///
/// `cadaver_path` may point at the active `.cdv` file; if a sibling
/// `.cdv.archive` exists it is read first (matching Go's
/// `PrepareAutopsy` precedence). When `cadaver_path` ends in
/// `.cdv.archive` we read just that file (assumes the user explicitly
/// asked for the archive).
pub fn run(cadaver_path: &Path, format: AutopsyFormat) -> anyhow::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    render_to(cadaver_path, format, &mut out)
}

/// Same as [`run`] but writes to a caller-provided sink. Exposed so the
/// smoke tests can capture the rendered output without going through
/// `stdout`.
pub fn render_to(
    cadaver_path: &Path,
    format: AutopsyFormat,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let inputs = resolve_inputs(cadaver_path)?;
    if inputs.is_empty() {
        anyhow::bail!("no cadaver files found for path {}", cadaver_path.display(),);
    }
    let reader = open_chained_reader(&inputs)?;
    let cadaver = CadaverReader::new(reader);
    let records = cadaver
        .read_all()
        .with_context(|| format!("reading cadaver records from {inputs:?}"))?;

    match format {
        AutopsyFormat::Text => write_text(&records, out)?,
        AutopsyFormat::Json => write_json(&records, out)?,
    }
    Ok(())
}

/// Resolve a user-supplied path into the ordered list of files to
/// stream. If `<base>.cdv.archive` exists alongside the requested
/// active `.cdv`, it precedes the active file. Mirrors Go's
/// `PrepareAutopsy` behavior.
fn resolve_inputs(cadaver_path: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let path_str = cadaver_path.to_string_lossy();
    if path_str.ends_with(".cdv.archive") {
        // Explicitly an archive file — read just that.
        if !cadaver_path.exists() {
            anyhow::bail!("cadaver archive not found: {}", cadaver_path.display());
        }
        return Ok(vec![cadaver_path.to_path_buf()]);
    }

    let mut inputs = Vec::new();
    let archive = PathBuf::from(format!("{path_str}.archive"));
    if archive.exists() {
        inputs.push(archive);
    }
    if cadaver_path.exists() {
        inputs.push(cadaver_path.to_path_buf());
    }
    Ok(inputs)
}

/// Chain readers for every file in `inputs` so a single pass through
/// `CadaverReader` consumes archive + active back-to-back.
fn open_chained_reader(inputs: &[PathBuf]) -> anyhow::Result<Box<dyn Read>> {
    let mut readers: Vec<Box<dyn Read>> = Vec::with_capacity(inputs.len());
    for path in inputs {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        readers.push(Box::new(BufReader::new(f)));
    }
    Ok(readers
        .into_iter()
        .reduce(|acc, next| Box::new(acc.chain(next)))
        .expect("inputs is non-empty"))
}

// ---------------------------------------------------------------------------
// Text renderer
// ---------------------------------------------------------------------------

fn write_text(records: &[CadaverRecord], out: &mut dyn Write) -> io::Result<()> {
    let mut current_scope: Option<PlayerSnapshot> = None;
    // Run boundaries are demarcated by `EndOfSequence`, NOT by `Meta`.
    // Cadaver rotation writes a fresh `Meta` without an `EndOfSequence`
    // and the writer keeps its `prev_round` / `prev_period` across the
    // rotation (see `algo_agreement::trace::Cadaver::try_setup` /
    // `init_file`), so the next event/action may not be preceded by a
    // new `Player`. Treating `Meta` as a hard run boundary therefore
    // (a) inflates the displayed run count and (b) drops scope from
    // post-rotation records. Use `EndOfSequence` for the boundary and
    // present mid-run `Meta` as informational file-rotation markers.
    let mut run_index: u32 = 0;
    let mut waiting_for_run_header = true;

    for rec in records {
        match rec {
            CadaverRecord::Meta(meta) => {
                if waiting_for_run_header {
                    if run_index > 0 {
                        writeln!(out)?;
                    }
                    writeln!(
                        out,
                        "== run #{} (num_opened={}, version={}) ==",
                        run_index, meta.num_opened, meta.version_commit_hash,
                    )?;
                    waiting_for_run_header = false;
                } else {
                    writeln!(
                        out,
                        "-- file rotated (num_opened={}, version={}) --",
                        meta.num_opened, meta.version_commit_hash,
                    )?;
                }
                // Intentionally do NOT clear `current_scope`: rotation
                // continues the same logical scope from the writer's
                // perspective.
            }
            CadaverRecord::Player(scope) => {
                writeln!(
                    out,
                    "[ R{} P{} S{} ] player",
                    scope.round.0, scope.period.0, scope.step,
                )?;
                current_scope = Some(*scope);
            }
            CadaverRecord::Event(event) => {
                writeln!(
                    out,
                    "{} event {}: {} bytes",
                    fmt_scope(current_scope.as_ref()),
                    event_name(event.t),
                    event.encoded.len(),
                )?;
            }
            CadaverRecord::Action(actions) => {
                let names: Vec<_> = actions.iter().map(|a| action_name(a.t)).collect();
                writeln!(
                    out,
                    "{} actions: {}",
                    fmt_scope(current_scope.as_ref()),
                    names.join(", "),
                )?;
            }
            CadaverRecord::EventPayload(payload) | CadaverRecord::PendingPayload(_, payload) => {
                writeln!(
                    out,
                    "{} payload: {} bytes",
                    fmt_scope(current_scope.as_ref()),
                    payload.len(),
                )?;
            }
            CadaverRecord::EndOfSequence => {
                writeln!(out, "-- end of sequence --")?;
                run_index += 1;
                current_scope = None;
                waiting_for_run_header = true;
            }
        }
    }
    Ok(())
}

fn fmt_scope(scope: Option<&PlayerSnapshot>) -> String {
    match scope {
        Some(s) => format!("[ R{} P{} S{} ]", s.round.0, s.period.0, s.step),
        None => "[      ]".to_string(),
    }
}

// ---------------------------------------------------------------------------
// JSON renderer
// ---------------------------------------------------------------------------

/// Wire shape used by `--json`. Kept lean: events/actions report their
/// payload byte length rather than the raw bytes (autopsy is a triage
/// tool, not a deserializer for arbitrary user types).
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonRecord<'a> {
    Meta {
        num_opened: u64,
        version_commit_hash: &'a str,
    },
    Player {
        round: u64,
        period: u64,
        step: u64,
    },
    Event {
        #[serde(flatten)]
        scope: JsonScope,
        event: String,
        payload_bytes: usize,
    },
    Action {
        #[serde(flatten)]
        scope: JsonScope,
        actions: Vec<JsonAction>,
    },
    /// The bytes of a proposal that was not decoded yet; it belongs to the
    /// next event or player.
    Payload {
        #[serde(flatten)]
        scope: JsonScope,
        payload_bytes: usize,
    },
    EndOfSequence,
}

#[derive(Debug, Serialize)]
struct JsonScope {
    round: Option<u64>,
    period: Option<u64>,
    step: Option<u64>,
}

impl From<Option<PlayerSnapshot>> for JsonScope {
    fn from(scope: Option<PlayerSnapshot>) -> Self {
        Self {
            round: scope.map(|s| s.round.0),
            period: scope.map(|s| s.period.0),
            step: scope.map(|s| s.step),
        }
    }
}

#[derive(Debug, Serialize)]
struct JsonAction {
    action: String,
    payload_bytes: usize,
}

fn write_json(records: &[CadaverRecord], out: &mut dyn Write) -> io::Result<()> {
    // Same scope-preservation rules as the text renderer: only
    // `EndOfSequence` resets the active scope; `Meta` is informational
    // (file rotation can land mid-run without resetting the writer's
    // `prev_round` / `prev_period`).
    let mut current_scope: Option<PlayerSnapshot> = None;
    let mapped: Vec<JsonRecord> = records
        .iter()
        .map(|rec| match rec {
            CadaverRecord::Meta(meta) => JsonRecord::Meta {
                num_opened: meta.num_opened,
                version_commit_hash: &meta.version_commit_hash,
            },
            CadaverRecord::Player(scope) => {
                current_scope = Some(*scope);
                JsonRecord::Player {
                    round: scope.round.0,
                    period: scope.period.0,
                    step: scope.step,
                }
            }
            CadaverRecord::Event(event) => JsonRecord::Event {
                scope: current_scope.into(),
                event: event_name(event.t),
                payload_bytes: event.encoded.len(),
            },
            CadaverRecord::Action(actions) => JsonRecord::Action {
                scope: current_scope.into(),
                actions: actions
                    .iter()
                    .map(|a| JsonAction {
                        action: action_name(a.t),
                        payload_bytes: a.encoded.len(),
                    })
                    .collect(),
            },
            CadaverRecord::EventPayload(payload) | CadaverRecord::PendingPayload(_, payload) => {
                JsonRecord::Payload {
                    scope: current_scope.into(),
                    payload_bytes: payload.len(),
                }
            }
            CadaverRecord::EndOfSequence => {
                current_scope = None;
                JsonRecord::EndOfSequence
            }
        })
        .collect();

    serde_json::to_writer_pretty(&mut *out, &mapped)
        .map_err(|e| io::Error::other(e.to_string()))?;
    writeln!(out)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use algo_agreement::trace::{Cadaver, CADAVER_SIZE_MINIMUM};
    use algo_agreement::{
        Action, Event, EventType, Period, Player, RezeroAction, Step, TimeoutEvent,
    };
    use algo_types::Round;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir(label: &str) -> PathBuf {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!("algo-autopsy-test-{label}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).expect("create tmp dir");
        dir
    }

    fn open(dir: &Path) -> Cadaver {
        let cadaver = Cadaver::open(CADAVER_SIZE_MINIMUM, dir, "fixture-commit");
        cadaver.expect("open cadaver").expect("it is on")
    }

    /// A timeout at (`round`, `period`, `step`) and a rezero that comes of it.
    fn trace(cadaver: &mut Cadaver, (round, period, step): (u64, u64, u64)) {
        let player = Player {
            round: Round(round),
            period: Period(period),
            step: Step(step),
            ..Player::default()
        };
        let event = Event::Timeout(TimeoutEvent {
            t: EventType::Timeout,
            ..TimeoutEvent::default()
        });
        cadaver.trace_input(&player, &event).expect("write event");
        let actions = [Action::Rezero(RezeroAction {
            round: Round(round),
        })];
        cadaver.trace_output(&actions).expect("write actions");
    }

    /// Two scopes in one run, and one in a second.
    fn write_fixture(label: &str) -> PathBuf {
        let dir = unique_dir(label);
        let mut cadaver = open(&dir);
        trace(&mut cadaver, (7, 0, 1));
        trace(&mut cadaver, (7, 1, 3));
        drop(cadaver);
        trace(&mut open(&dir), (8, 0, 1));
        dir
    }

    fn render(dir: &Path, format: AutopsyFormat) -> String {
        let mut sink: Vec<u8> = Vec::new();
        render_to(&dir.join("agreement.cdv"), format, &mut sink).expect("render");
        String::from_utf8(sink).expect("utf-8 output")
    }

    #[test]
    fn render_text_against_fixture_cadaver() {
        let dir = write_fixture("text");
        assert_eq!(
            render(&dir, AutopsyFormat::Text),
            "== run #0 (num_opened=0, version=fixture-commit) ==
[ R7 P0 S1 ] player
[ R7 P0 S1 ] event timeout: 47 bytes
[ R7 P0 S1 ] actions: rezero
[ R7 P1 S3 ] player
[ R7 P1 S3 ] event timeout: 47 bytes
[ R7 P1 S3 ] actions: rezero
-- end of sequence --

== run #1 (num_opened=0, version=fixture-commit) ==
[ R8 P0 S1 ] player
[ R8 P0 S1 ] event timeout: 47 bytes
[ R8 P0 S1 ] actions: rezero
"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_json_against_fixture_cadaver() {
        let dir = write_fixture("json");
        let json = render(&dir, AutopsyFormat::Json);
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let scope = |kind: &str, round: u64, period: u64, step: u64| serde_json::json!({"kind": kind, "round": round, "period": period, "step": step});
        let mut event = scope("event", 7, 1, 3);
        event["event"] = "timeout".into();
        event["payload_bytes"] = 47.into();
        let mut action = scope("action", 7, 1, 3);
        action["actions"] = serde_json::json!([{"action": "rezero", "payload_bytes": 8}]);
        assert_eq!(value[4], scope("player", 7, 1, 3));
        assert_eq!(value[5], event);
        assert_eq!(value[6], action);
        assert_eq!(value[7]["kind"], "end_of_sequence");
        assert_eq!(value[8]["version_commit_hash"], "fixture-commit");
        assert_eq!(value.as_array().unwrap().len(), 12);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A rotation starts a file within the same run: the `Meta` there is not a
    /// new run, and what follows it still belongs to the last player, of which
    /// the new file says nothing.
    #[test]
    fn scope_is_kept_across_a_rotation() {
        let dir = unique_dir("rotation");
        let mut cadaver = open(&dir);
        while !dir.join("agreement.cdv.archive").exists() {
            trace(&mut cadaver, (42, 0, 1));
        }
        for _ in 0..3 {
            trace(&mut cadaver, (42, 0, 1));
        }
        let text = render(&dir, AutopsyFormat::Text);
        assert_eq!(text.matches("== run #").count(), 1);
        assert_eq!(text.matches("-- file rotated (num_opened=1").count(), 1);
        assert!(!text.contains("-- end of sequence --"));
        assert!(!text.contains("[      ]"));

        let json: serde_json::Value =
            serde_json::from_str(&render(&dir, AutopsyFormat::Json)).unwrap();
        let entries = json.as_array().unwrap();
        let of = |kind: &'static str| entries.iter().filter(move |e| e["kind"] == kind);
        assert_eq!((of("meta").count(), of("player").count()), (2, 1));
        assert!(of("event").chain(of("action")).all(|e| e["round"] == 42));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The file of a service, with payloads that were not decoded yet, that
    /// go's own reader has read (`tools/cadaver-oracle`).
    #[test]
    fn renders_a_service_cadaver() {
        let dir = unique_dir("service");
        let gz = include_bytes!(
            "../../../../crates/core/algo-agreement/tests/fixtures/cadaver/service.cdv.gz"
        );
        let mut file = File::create(dir.join("agreement.cdv")).unwrap();
        io::copy(&mut flate2::read::GzDecoder::new(&gz[..]), &mut file).unwrap();
        let text = render(&dir, AutopsyFormat::Text);
        assert_eq!(text.matches(" payload: ").count(), 13);
        assert_eq!(text.matches(" event votePresent: ").count(), 49);
        assert!(
            text.contains(" actions: relay, ensure, rezero, assemble"),
            "{text}"
        );
        let json: serde_json::Value =
            serde_json::from_str(&render(&dir, AutopsyFormat::Json)).unwrap();
        let payloads = json.as_array().unwrap().iter();
        assert_eq!(payloads.filter(|e| e["kind"] == "payload").count(), 13);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `resolve_inputs` returns the archive first when both files exist
    /// (matches Go's `PrepareAutopsy` ordering).
    #[test]
    fn resolve_inputs_archive_first_then_active() {
        let dir = unique_dir("resolve");
        let active = dir.join("node.cdv");
        let archive = dir.join("node.cdv.archive");
        fs::write(&active, b"x").unwrap();
        fs::write(&archive, b"x").unwrap();

        let inputs = resolve_inputs(&active).expect("resolve");
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0], archive);
        assert_eq!(inputs[1], active);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Pointing directly at a `.cdv.archive` file reads just that file.
    #[test]
    fn resolve_inputs_archive_path_returns_archive_only() {
        let dir = unique_dir("archive-only");
        let archive = dir.join("node.cdv.archive");
        fs::write(&archive, b"x").unwrap();

        let inputs = resolve_inputs(&archive).expect("resolve");
        assert_eq!(inputs, vec![archive]);

        let _ = fs::remove_dir_all(&dir);
    }
}
