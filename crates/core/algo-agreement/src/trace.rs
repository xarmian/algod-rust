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

//! The cadaver: a binary trace of every event the agreement service submits to
//! the player and of the actions that come out (go `agreement/cadaver.go`).
//!
//! Off by default; `config.json`'s `CadaverSizeTarget` switches it on and
//! `CadaverDirectory` says where. The file is go's to the byte, so that go's
//! own tool (`tools/debug/coroner`) reads it, as `algod-rust autopsy` does.
//!
//! A file is a sequence of msgpack values. Each entry is its type and then:
//!
//! * `Meta`: [`CadaverMetadata`], after each opening of a file;
//! * `Player`: the whole player, when the round or period changed;
//! * `Event`: the event's type and the event;
//! * `Action`: the number of actions, then the type of each and the action;
//! * `EndOfSequence`: nothing. It comes before the `Meta` of a file that had
//!   content, so between two runs of the node;
//! * `EventPayload` and `PendingPayload`: the bytes of a proposal that is not
//!   decoded yet, before the event or player it belongs to.
//!
//! When the file reaches the size target, it becomes `<name>.cdv.archive` and
//! a new one is started.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rmp::encode::{write_bin, write_uint};
use rmpv::Value;
use serde::Deserialize;
use tracing::{info, warn};

use crate::actions::{Action, ActionType};
use crate::cadaver_codec;
use crate::events::{Event, EventType, MessageEvent};
use crate::player::Player;
use crate::step::Period;
use algo_types::Round;

/// go's `cadaverEntryType`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadaverEntryType {
    Meta = 0,
    Player = 1,
    Event = 2,
    Action = 3,
    EndOfSequence = 4,
    EventPayload = 5,
    PendingPayload = 6,
}

/// What a cadaver file starts with (go `CadaverMetadata`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct CadaverMetadata {
    /// How many files this run of the node opened before.
    pub num_opened: u64,
    pub version_commit_hash: String,
}

/// go's `cadaverSizeMinimum`.
pub const CADAVER_SIZE_MINIMUM: u64 = 100 * 1024;

/// go's `defaultCadaverName`.
const CADAVER_NAME: &str = "agreement";

/// Why a node with a cadaver does not start.
#[derive(Debug, thiserror::Error)]
pub enum CadaverError {
    #[error("agreement: cadaver filesize too large: int64({0}) < 0")]
    SizeTargetTooLarge(u64),
    #[error("agreement: cadaver filesize too small: {0} < {CADAVER_SIZE_MINIMUM}")]
    SizeTargetTooSmall(u64),
    #[error("cadaver: failed to create file {path}: open {path}: {err}")]
    Create { path: String, err: String },
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Write(io::Error),
}

/// An OS error as go prints it: `no such file or directory`.
fn go_errno(e: &io::Error) -> String {
    let text = e.to_string();
    let text = text.split(" (os error").next().unwrap_or_default();
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_ascii_lowercase())
        .into_iter()
        .chain(chars)
        .collect()
}

/// The writer.
#[derive(Debug)]
pub struct Cadaver {
    path: PathBuf,
    size_target: u64,
    version_commit_hash: String,
    out: Option<CadaverHandle>,
    num_opened: u64,
    /// A file could not be opened or renamed: nothing is written any more.
    failed: bool,
    prev_round: Round,
    prev_period: Period,
}

impl Cadaver {
    /// Opens the cadaver of a node whose `CadaverSizeTarget` is `size_target`
    /// (go `makeTracer`); 0 means none.
    pub fn open(
        size_target: u64,
        directory: &Path,
        version_commit_hash: &str,
    ) -> Result<Option<Self>, CadaverError> {
        if size_target == 0 {
            return Ok(None);
        }
        if size_target > i64::MAX as u64 {
            return Err(CadaverError::SizeTargetTooLarge(size_target));
        }
        if size_target < CADAVER_SIZE_MINIMUM {
            return Err(CadaverError::SizeTargetTooSmall(size_target));
        }
        let mut cadaver = Self {
            path: directory.join(format!("{CADAVER_NAME}.cdv")),
            size_target,
            version_commit_hash: version_commit_hash.to_string(),
            out: None,
            num_opened: 0,
            failed: false,
            prev_round: Round(0),
            prev_period: Period(0),
        };
        info!("agreement: cadaver set to {}", cadaver.path.display());
        cadaver.init()?;
        Ok(Some(cadaver))
    }

    fn init(&mut self) -> Result<(), CadaverError> {
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&self.path).map_err(|e| CadaverError::Create {
            path: self.path.display().to_string(),
            err: go_errno(&e),
        })?;
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666))?;
        let bytes_written = file.metadata()?.len();

        let mut entry = Vec::new();
        if bytes_written > 0 {
            entry.push(CadaverEntryType::EndOfSequence as u8);
        }
        entry.push(CadaverEntryType::Meta as u8);
        entry.extend(cadaver_codec::metadata(
            self.num_opened,
            &self.version_commit_hash,
        ));
        self.num_opened += 1;
        self.out
            .insert(CadaverHandle {
                file,
                bytes_written,
            })
            .write_all(&entry)
            .map_err(CadaverError::Write)
    }

    fn archive_path(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(".archive");
        name.into()
    }

    /// The file to write to, after changing it for a new one if it is full
    /// (go `trySetup`).
    fn try_setup(&mut self) -> io::Result<Option<&mut CadaverHandle>> {
        if self.failed {
            return Ok(None);
        }
        let full = |out: &CadaverHandle| out.bytes_written >= self.size_target;
        if self.out.as_ref().is_some_and(full) {
            self.out = None;
            match std::fs::rename(&self.path, self.archive_path()) {
                Ok(()) => {}
                // someone deleted the file
                Err(e) if e.kind() == io::ErrorKind::NotFound => info!("{e}"),
                Err(e) => {
                    warn!("{e}");
                    self.failed = true;
                    return Ok(None);
                }
            }
            match self.init() {
                Ok(()) => {}
                Err(CadaverError::Write(e)) => return Err(e),
                Err(e) => {
                    warn!("{e}");
                    self.failed = true;
                    return Ok(None);
                }
            }
        }
        Ok(self.out.as_mut())
    }

    /// Records `event`, which `player` is about to handle (go `traceInput`).
    pub fn trace_input(&mut self, player: &Player, event: &Event) -> io::Result<()> {
        let changed = (player.round, player.period) != (self.prev_round, self.prev_period);
        let Some(out) = self.try_setup()? else {
            return Ok(());
        };
        let mut entry = Vec::new();
        if changed {
            for (index, tail) in player.pending.entries() {
                if let Some(payload) = tail.and_then(deferred_payload) {
                    entry.push(CadaverEntryType::PendingPayload as u8);
                    write_uint(&mut entry, index)?;
                    write_bin(&mut entry, payload)?;
                }
            }
            entry.push(CadaverEntryType::Player as u8);
            entry.extend(cadaver_codec::player(player));
        }
        if let Event::Message(e) = event {
            let received = match (e.t, e.tail.as_deref()) {
                (EventType::PayloadPresent, _) => Some(e),
                (_, Some(tail)) if tail.t == EventType::PayloadPresent => Some(tail),
                _ => None,
            };
            if let Some(payload) = received.and_then(deferred_payload) {
                entry.push(CadaverEntryType::EventPayload as u8);
                write_bin(&mut entry, payload)?;
            }
        }
        entry.push(CadaverEntryType::Event as u8);
        write_uint(&mut entry, event.event_type() as u64)?;
        entry.extend(cadaver_codec::event(event));
        out.write_all(&entry)?;
        (self.prev_round, self.prev_period) = (player.round, player.period);
        Ok(())
    }

    /// Records what came out of the event [`Self::trace_input`] recorded last
    /// (go `traceOutput`).
    pub fn trace_output(&mut self, actions: &[Action]) -> io::Result<()> {
        let Some(out) = self.try_setup()? else {
            return Ok(());
        };
        let mut entry = vec![CadaverEntryType::Action as u8];
        write_uint(&mut entry, actions.len() as u64)?;
        for action in actions {
            write_uint(&mut entry, action.action_type() as u64)?;
            entry.extend(cadaver_codec::action(action));
        }
        out.write_all(&entry)
    }
}

fn deferred_payload(e: &MessageEvent) -> Option<&Arc<[u8]>> {
    e.input.unauthenticated_proposal.deferred_payload.as_ref()
}

#[derive(Debug)]
struct CadaverHandle {
    file: File,
    bytes_written: u64,
}

impl CadaverHandle {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.file.write_all(buf)?;
        self.bytes_written += buf.len() as u64;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

/// Where the player was.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct PlayerSnapshot {
    pub round: Round,
    pub period: Period,
    pub step: u64,
}

/// An event or an action: go's number for its type, and its encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typed {
    pub t: u64,
    pub encoded: Vec<u8>,
}

/// An entry of a cadaver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CadaverRecord {
    Meta(CadaverMetadata),
    Player(PlayerSnapshot),
    Event(Typed),
    Action(Vec<Typed>),
    EndOfSequence,
    EventPayload(Vec<u8>),
    PendingPayload(u64, Vec<u8>),
}

/// Why a cadaver could not be read.
#[derive(Debug, thiserror::Error)]
pub enum CadaverReadError {
    #[error("cadaver: {0}")]
    Value(#[from] rmpv::decode::Error),
    #[error("cadaver: {0}")]
    Struct(#[from] rmpv::ext::Error),
    #[error("cadaver: expected {0}")]
    Expected(&'static str),
    #[error("cadaver: unknown entry type {0}")]
    EntryType(u64),
}

fn name<T>(types: &[T], t: u64) -> String
where
    T: Copy + std::fmt::Display,
{
    let name = usize::try_from(t).ok().and_then(|t| types.get(t));
    name.map_or_else(|| format!("type {t}"), T::to_string)
}

/// The name of an event's type, of those the service submits to the player.
pub fn event_name(t: u64) -> String {
    use EventType::*;
    const TYPES: [EventType; 10] = [
        None,
        VotePresent,
        PayloadPresent,
        BundlePresent,
        VoteVerified,
        PayloadVerified,
        BundleVerified,
        RoundInterruption,
        Timeout,
        FastTimeout,
    ];
    if t == CheckpointReached as u64 {
        return CheckpointReached.to_string();
    }
    name(&TYPES, t)
}

/// The name of an action's type.
pub fn action_name(t: u64) -> String {
    use ActionType::*;
    const TYPES: [ActionType; 16] = [
        Noop,
        Ignore,
        Broadcast,
        Relay,
        Disconnect,
        BroadcastVotes,
        VerifyVote,
        VerifyPayload,
        VerifyBundle,
        Ensure,
        StageDigest,
        Rezero,
        Attest,
        Assemble,
        Repropose,
        Checkpoint,
    ];
    name(&TYPES, t)
}

/// Reads the entries of a cadaver one after the other.
pub struct CadaverReader<R: Read> {
    inner: R,
}

impl<R: Read> CadaverReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    fn value(&mut self) -> Result<Value, CadaverReadError> {
        Ok(rmpv::decode::read_value(&mut self.inner)?)
    }

    fn uint(&mut self) -> Result<u64, CadaverReadError> {
        let v = self.value()?;
        v.as_u64().ok_or(CadaverReadError::Expected("a number"))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, CadaverReadError> {
        match self.value()? {
            Value::Binary(b) => Ok(b),
            _ => Err(CadaverReadError::Expected("bytes")),
        }
    }

    fn typed(&mut self) -> Result<Typed, CadaverReadError> {
        let t = self.uint()?;
        let mut encoded = Vec::new();
        rmpv::encode::write_value(&mut encoded, &self.value()?).expect("write to a Vec");
        Ok(Typed { t, encoded })
    }

    /// The next entry, or `None` at the end of the file.
    pub fn next_entry(&mut self) -> Result<Option<CadaverRecord>, CadaverReadError> {
        let t = match self.value() {
            Err(CadaverReadError::Value(rmpv::decode::Error::InvalidMarkerRead(e)))
                if e.kind() == io::ErrorKind::UnexpectedEof =>
            {
                return Ok(None);
            }
            t => t?.as_u64(),
        };
        Ok(Some(match t {
            Some(0) => CadaverRecord::Meta(rmpv::ext::from_value(self.value()?)?),
            Some(1) => CadaverRecord::Player(rmpv::ext::from_value(self.value()?)?),
            Some(2) => CadaverRecord::Event(self.typed()?),
            Some(3) => {
                let n = self.uint()?;
                CadaverRecord::Action((0..n).map(|_| self.typed()).collect::<Result<_, _>>()?)
            }
            Some(4) => CadaverRecord::EndOfSequence,
            Some(5) => CadaverRecord::EventPayload(self.bytes()?),
            Some(6) => CadaverRecord::PendingPayload(self.uint()?, self.bytes()?),
            Some(t) => return Err(CadaverReadError::EntryType(t)),
            None => return Err(CadaverReadError::Expected("an entry type")),
        }))
    }

    /// Every entry that is left.
    pub fn read_all(mut self) -> Result<Vec<CadaverRecord>, CadaverReadError> {
        std::iter::from_fn(|| self.next_entry().transpose()).collect()
    }
}
