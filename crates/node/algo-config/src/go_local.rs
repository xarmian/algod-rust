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

//! go's `config.Local` as `encoding/json` and `cmd/algocfg` see it: the fields
//! in declaration order with their go types, `loadConfigFromFile`'s decoding
//! rules and texts, and `SaveNonDefaultValuesToFile`'s file format.

use serde_json::{Map, Value};

/// The go type of a `config.Local` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GoType {
    Bool,
    Int,
    Int64,
    Uint,
    Uint32,
    Uint64,
    Str,
    Duration,
    MapBool,
}

impl GoType {
    /// The type in go's error texts.
    fn name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Int64 => "int64",
            Self::Uint => "uint",
            Self::Uint32 => "uint32",
            Self::Uint64 => "uint64",
            Self::Str => "string",
            Self::Duration => "time.Duration",
            Self::MapBool => "map[string]bool",
        }
    }

    /// Whether `encoding/json` decodes `value` into this type.
    fn takes(self, value: &Value) -> bool {
        match self {
            Self::Bool => value.is_boolean(),
            Self::Str => value.is_string(),
            Self::Int | Self::Int64 | Self::Duration => value.is_i64(),
            Self::Uint | Self::Uint64 => value.is_u64(),
            Self::Uint32 => value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
            Self::MapBool => value
                .as_object()
                .is_some_and(|m| m.values().all(|v| v.is_boolean() || v.is_null())),
        }
    }
}

/// Every field of go's `config.Local`, in its order (`config/localTemplate.go`).
#[rustfmt::skip]
pub(crate) const GO_FIELDS: &[(&str, GoType)] = &[
    ("Version", GoType::Uint32),
    ("Archival", GoType::Bool),
    ("GossipFanout", GoType::Int),
    ("NetAddress", GoType::Str),
    ("ReconnectTime", GoType::Duration),
    ("PublicAddress", GoType::Str),
    ("MaxConnectionsPerIP", GoType::Int),
    ("PeerPingPeriodSeconds", GoType::Int),
    ("TLSCertFile", GoType::Str),
    ("TLSKeyFile", GoType::Str),
    ("BaseLoggerDebugLevel", GoType::Uint32),
    ("CadaverSizeTarget", GoType::Uint64),
    ("CadaverDirectory", GoType::Str),
    ("HotDataDir", GoType::Str),
    ("ColdDataDir", GoType::Str),
    ("TrackerDBDir", GoType::Str),
    ("BlockDBDir", GoType::Str),
    ("CatchpointDir", GoType::Str),
    ("StateproofDir", GoType::Str),
    ("CrashDBDir", GoType::Str),
    ("LogFileDir", GoType::Str),
    ("LogArchiveDir", GoType::Str),
    ("IncomingConnectionsLimit", GoType::Int),
    ("P2PHybridIncomingConnectionsLimit", GoType::Int),
    ("BroadcastConnectionsLimit", GoType::Int),
    ("AnnounceParticipationKey", GoType::Bool),
    ("PriorityPeers", GoType::MapBool),
    ("ReservedFDs", GoType::Uint64),
    ("EndpointAddress", GoType::Str),
    ("EnablePrivateNetworkAccessHeader", GoType::Bool),
    ("RestReadTimeoutSeconds", GoType::Int),
    ("RestWriteTimeoutSeconds", GoType::Int),
    ("DNSBootstrapID", GoType::Str),
    ("LogSizeLimit", GoType::Uint64),
    ("LogArchiveName", GoType::Str),
    ("LogArchiveMaxAge", GoType::Str),
    ("CatchupFailurePeerRefreshRate", GoType::Int),
    ("NodeExporterListenAddress", GoType::Str),
    ("EnableMetricReporting", GoType::Bool),
    ("EnableTopAccountsReporting", GoType::Bool),
    ("EnableAgreementReporting", GoType::Bool),
    ("EnableAgreementTimeMetrics", GoType::Bool),
    ("NodeExporterPath", GoType::Str),
    ("FallbackDNSResolverAddress", GoType::Str),
    ("TxPoolExponentialIncreaseFactor", GoType::Uint64),
    ("SuggestedFeeBlockHistory", GoType::Int),
    ("TxBacklogServiceRateWindowSeconds", GoType::Int),
    ("TxBacklogReservedCapacityPerPeer", GoType::Int),
    ("TxBacklogAppTxRateLimiterMaxSize", GoType::Int),
    ("TxBacklogAppTxPerSecondRate", GoType::Int),
    ("TxBacklogRateLimitingCongestionPct", GoType::Int),
    ("TxBacklogAppRateLimitingCongestionPct", GoType::Int),
    ("EnableTxBacklogAppRateLimiting", GoType::Bool),
    ("TxBacklogAppRateLimitingCountERLDrops", GoType::Bool),
    ("EnableTxBacklogRateLimiting", GoType::Bool),
    ("TxBacklogSize", GoType::Int),
    ("TxPoolSize", GoType::Int),
    ("TxSyncTimeoutSeconds", GoType::Int64),
    ("TxSyncIntervalSeconds", GoType::Int64),
    ("IncomingMessageFilterBucketCount", GoType::Int),
    ("IncomingMessageFilterBucketSize", GoType::Int),
    ("OutgoingMessageFilterBucketCount", GoType::Int),
    ("OutgoingMessageFilterBucketSize", GoType::Int),
    ("EnableOutgoingNetworkMessageFiltering", GoType::Bool),
    ("EnableIncomingMessageFilter", GoType::Bool),
    ("DeadlockDetection", GoType::Int),
    ("DeadlockDetectionThreshold", GoType::Int),
    ("RunHosted", GoType::Bool),
    ("CatchupParallelBlocks", GoType::Uint64),
    ("EnableAssembleStats", GoType::Bool),
    ("EnableProcessBlockStats", GoType::Bool),
    ("SuggestedFeeSlidingWindowSize", GoType::Uint32),
    ("TxSyncServeResponseSize", GoType::Int),
    ("UseXForwardedForAddressField", GoType::Str),
    ("ForceRelayMessages", GoType::Bool),
    ("ConnectionsRateLimitingWindowSeconds", GoType::Uint),
    ("ConnectionsRateLimitingCount", GoType::Uint),
    ("EnableRequestLogger", GoType::Bool),
    ("PeerConnectionsUpdateInterval", GoType::Int),
    ("HeartbeatUpdateInterval", GoType::Int),
    ("EnableProfiler", GoType::Bool),
    ("EnableRuntimeMetrics", GoType::Bool),
    ("EnableNetDevMetrics", GoType::Bool),
    ("TelemetryToLog", GoType::Bool),
    ("DNSSecurityFlags", GoType::Uint32),
    ("EnablePingHandler", GoType::Bool),
    ("DisableOutgoingConnectionThrottling", GoType::Bool),
    ("NetworkProtocolVersion", GoType::Str),
    ("CatchpointInterval", GoType::Uint64),
    ("CatchpointFileHistoryLength", GoType::Int),
    ("EnableGossipService", GoType::Bool),
    ("EnableLedgerService", GoType::Bool),
    ("EnableBlockService", GoType::Bool),
    ("EnableGossipBlockService", GoType::Bool),
    ("CatchupHTTPBlockFetchTimeoutSec", GoType::Int),
    ("CatchupGossipBlockFetchTimeoutSec", GoType::Int),
    ("CatchupLedgerDownloadRetryAttempts", GoType::Int),
    ("CatchupBlockDownloadRetryAttempts", GoType::Int),
    ("EnableDeveloperAPI", GoType::Bool),
    ("OptimizeAccountsDatabaseOnStartup", GoType::Bool),
    ("CatchpointTracking", GoType::Int64),
    ("LedgerSynchronousMode", GoType::Int),
    ("AccountsRebuildSynchronousMode", GoType::Int),
    ("MaxCatchpointDownloadDuration", GoType::Duration),
    ("MinCatchpointFileDownloadBytesPerSecond", GoType::Uint64),
    ("NetworkMessageTraceServer", GoType::Str),
    ("VerifiedTranscationsCacheSize", GoType::Int),
    ("DisableLocalhostConnectionRateLimit", GoType::Bool),
    ("BlockServiceCustomFallbackEndpoints", GoType::Str),
    ("CatchupBlockValidateMode", GoType::Int),
    ("EnableAccountUpdatesStats", GoType::Bool),
    ("AccountUpdatesStatsInterval", GoType::Duration),
    ("ParticipationKeysRefreshInterval", GoType::Duration),
    ("DisableNetworking", GoType::Bool),
    ("ForceFetchTransactions", GoType::Bool),
    ("EnableVerbosedTransactionSyncLogging", GoType::Bool),
    ("TransactionSyncDataExchangeRate", GoType::Uint64),
    ("TransactionSyncSignificantMessageThreshold", GoType::Uint64),
    ("ProposalAssemblyTime", GoType::Duration),
    ("RestConnectionsSoftLimit", GoType::Uint64),
    ("RestConnectionsHardLimit", GoType::Uint64),
    ("MaxAPIResourcesPerAccount", GoType::Uint64),
    ("AgreementIncomingVotesQueueLength", GoType::Uint64),
    ("AgreementIncomingProposalsQueueLength", GoType::Uint64),
    ("AgreementIncomingBundlesQueueLength", GoType::Uint64),
    ("MaxAcctLookback", GoType::Uint64),
    ("MaxBlockHistoryLookback", GoType::Uint64),
    ("EnableUsageLog", GoType::Bool),
    ("MaxAPIBoxPerApplication", GoType::Uint64),
    ("TxIncomingFilteringFlags", GoType::Uint32),
    ("EnableExperimentalAPI", GoType::Bool),
    ("DisableLedgerLRUCache", GoType::Bool),
    ("EnableFollowMode", GoType::Bool),
    ("EnableTxnEvalTracer", GoType::Bool),
    ("StorageEngine", GoType::Str),
    ("TxIncomingFilterMaxSize", GoType::Uint64),
    ("BlockServiceMemCap", GoType::Uint64),
    ("EnableP2P", GoType::Bool),
    ("EnableP2PHybridMode", GoType::Bool),
    ("P2PHybridNetAddress", GoType::Str),
    ("EnableDHTProviders", GoType::Bool),
    ("DHTMode", GoType::Str),
    ("P2PPersistPeerID", GoType::Bool),
    ("P2PPrivateKeyLocation", GoType::Str),
    ("DisableAPIAuth", GoType::Bool),
    ("GoMemLimit", GoType::Uint64),
    ("EnableVoteCompression", GoType::Bool),
    ("StatefulVoteCompressionTableSize", GoType::Uint),
    ("EnableBatchVerification", GoType::Bool),
];

/// The fields only algod-rust has. They are accepted by their exact name and
/// written after go's.
const OWN_FIELDS: &[(&str, GoType)] = &[
    ("EnableStateProofWorker", GoType::Bool),
    ("FalconBackend", GoType::Str),
];

pub(crate) fn fields() -> impl Iterator<Item = &'static (&'static str, GoType)> {
    GO_FIELDS.iter().chain(OWN_FIELDS)
}

pub(crate) fn field_type(name: &str) -> Option<GoType> {
    fields().find(|(n, _)| *n == name).map(|(_, t)| *t)
}

/// `json.NewDecoder(f).Decode(&local)`: the keys that name a field, under
/// their exact name. As in go, a key matches without regard to case, a `null`
/// leaves the default, unknown keys and what follows the object are ignored,
/// and the last of several equal keys counts.
pub(crate) fn decode(text: &str) -> Result<Map<String, Value>, String> {
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<Entries>();
    let entries = match values.next() {
        None => return Err("EOF".to_string()),
        Some(Err(e)) if e.is_eof() => return Err("unexpected EOF".to_string()),
        Some(Err(e)) => return Err(e.to_string()),
        Some(Ok(entries)) => entries.0?,
    };
    let mut out = Map::new();
    let mut first_error = None;
    for (key, value) in entries {
        let field = fields()
            .find(|(name, _)| *name == key)
            .or_else(|| fields().find(|(name, _)| name.eq_ignore_ascii_case(&key)));
        let Some((name, go_type)) = field else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        if go_type.takes(&value) {
            out.insert((*name).to_string(), value);
        } else if first_error.is_none() {
            first_error = Some(format!(
                "json: cannot unmarshal {} into Go struct field Local.{name} of type {}",
                kind(&value, *go_type),
                go_type.name()
            ));
        }
    }
    first_error.map_or(Ok(out), Err)
}

/// The value in go's `UnmarshalTypeError`: a number is quoted when its type is
/// right and only its value does not fit.
fn kind(value: &Value, go_type: GoType) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(_) => "bool".to_string(),
        Value::Number(n) => match go_type {
            GoType::Bool | GoType::Str | GoType::MapBool => "number".to_string(),
            _ => format!("number {n}"),
        },
        Value::String(_) => "string".to_string(),
        Value::Array(_) => "array".to_string(),
        Value::Object(_) => "object".to_string(),
    }
}

/// The top-level object with its keys in file order, or go's text for another
/// kind of value.
struct Entries(Result<Vec<(String, Value)>, String>);

impl<'de> serde::Deserialize<'de> for Entries {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl V {
            fn other<E>(what: &str) -> Result<Entries, E> {
                Ok(Entries(Err(format!(
                    "json: cannot unmarshal {what} into Go value of type config.Local"
                ))))
            }
        }
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Entries;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Entries, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = m.next_entry()? {
                    entries.push(entry);
                }
                Ok(Entries(Ok(entries)))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut s: A,
            ) -> Result<Entries, A::Error> {
                while s.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Self::other("array")
            }
            // `null` is no value for a struct: every field keeps its default
            fn visit_unit<E>(self) -> Result<Entries, E> {
                Ok(Entries(Ok(Vec::new())))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Entries, E> {
                Self::other("bool")
            }
            fn visit_str<E>(self, _: &str) -> Result<Entries, E> {
                Self::other("string")
            }
            fn visit_u64<E>(self, _: u64) -> Result<Entries, E> {
                Self::other("number")
            }
            fn visit_i64<E>(self, _: i64) -> Result<Entries, E> {
                Self::other("number")
            }
            fn visit_f64<E>(self, _: f64) -> Result<Entries, E> {
                Self::other("number")
            }
        }
        d.deserialize_any(V)
    }
}

/// go's `codecs.WriteNonDefaultValues` with nothing to always include: the
/// indented JSON of `full` less the lines whose field equals `default`. It
/// goes line by line like go's, which cannot write a map that has entries.
pub(crate) fn non_default_json(
    full: &Map<String, Value>,
    default: &Map<String, Value>,
) -> Result<String, String> {
    let mut lines = vec!["{".to_string()];
    let mut nested = false;
    for (name, _) in fields() {
        let Some(value) = full.get(*name) else {
            continue;
        };
        let line = format!("\t\"{name}\": {},", json_value(value));
        if nested {
            return Err(format!(
                "error processing serialized object - should be at EOF: {line}"
            ));
        }
        nested = value.as_object().is_some_and(|m| !m.is_empty());
        if default.get(*name) != Some(value) {
            lines.push(line);
        }
    }
    if let Some(last) = lines.last_mut().filter(|l| l.ends_with(',')) {
        last.pop();
    }
    lines.push("}".to_string());
    Ok(lines.join("\n"))
}

/// A value as go's encoder writes it with `SetEscapeHTML(false)`.
fn json_value(value: &Value) -> String {
    value
        .to_string()
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// `fmt.Sprintf("%v", field)`.
pub(crate) fn format_value(value: &Value, go_type: GoType) -> String {
    match (value, go_type) {
        (Value::String(s), _) => s.clone(),
        (Value::Number(n), GoType::Duration) => format_duration(n.as_i64().unwrap_or_default()),
        (Value::Object(m), _) => {
            let entries: Vec<String> = m.iter().map(|(k, v)| format!("{k}:{v}")).collect();
            format!("map[{}]", entries.join(" "))
        }
        (other, _) => other.to_string(),
    }
}

/// go's `time.Duration.String()`.
fn format_duration(ns: i64) -> String {
    let abs = ns.unsigned_abs();
    let sign = if ns < 0 { "-" } else { "" };
    let fraction = |n: u64, unit: u64| {
        let digits = unit.ilog10() as usize;
        let tail = format!("{:0digits$}", n % unit);
        let tail = tail.trim_end_matches('0');
        if digits == 0 || tail.is_empty() {
            (n / unit).to_string()
        } else {
            format!("{}.{tail}", n / unit)
        }
    };
    match abs {
        0 => "0s".to_string(),
        1..=999 => format!("{sign}{abs}ns"),
        1_000..=999_999 => format!("{sign}{}\u{b5}s", fraction(abs, 1_000)),
        1_000_000..=999_999_999 => format!("{sign}{}ms", fraction(abs, 1_000_000)),
        _ => {
            const SECOND: u64 = 1_000_000_000;
            let (hours, minutes) = (abs / (3600 * SECOND), abs / (60 * SECOND) % 60);
            let seconds = fraction(abs % (60 * SECOND), SECOND);
            if hours > 0 {
                format!("{sign}{hours}h{minutes}m{seconds}s")
            } else if minutes > 0 {
                format!("{sign}{minutes}m{seconds}s")
            } else {
                format!("{sign}{seconds}s")
            }
        }
    }
}

/// go's `setFieldValue` (`cmd/algocfg/setCommand.go`), with the texts of
/// `strconv`. A number too large for a `uint32` field loses its high bits, as
/// `reflect.Value.SetUint` does.
pub(crate) fn parse_value(go_type: GoType, raw: &str) -> Result<Value, String> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let failed = |func: &str, valid: bool| {
        let why = if valid {
            "value out of range"
        } else {
            "invalid syntax"
        };
        format!("strconv.{func}: parsing {}: {why}", quote(raw))
    };
    match go_type {
        GoType::Bool => match raw {
            "t" | "true" | "True" | "TRUE" | "1" => Ok(Value::Bool(true)),
            "f" | "false" | "False" | "FALSE" | "0" => Ok(Value::Bool(false)),
            _ => Err(format!("could not parse value {} as bool", quote(raw))),
        },
        GoType::Str => Ok(Value::String(raw.to_string())),
        GoType::Int | GoType::Int64 | GoType::Duration => {
            let valid = digits(raw.strip_prefix(['+', '-']).unwrap_or(raw));
            match raw.parse::<i64>() {
                Ok(n) if valid => Ok(n.into()),
                _ => Err(failed("ParseInt", valid)),
            }
        }
        GoType::Uint | GoType::Uint32 | GoType::Uint64 => {
            let valid = digits(raw);
            match raw.parse::<u64>() {
                Ok(n) if valid && go_type == GoType::Uint32 => Ok((n as u32).into()),
                Ok(n) if valid => Ok(n.into()),
                _ => Err(failed("ParseUint", valid)),
            }
        }
        GoType::MapBool => {
            Err("unsupported parameter type 'map' - unable to set value".to_string())
        }
    }
}

/// `strconv.Quote` for a value from the command line.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            c if c.is_control() && (c as u32) < 0x80 => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
