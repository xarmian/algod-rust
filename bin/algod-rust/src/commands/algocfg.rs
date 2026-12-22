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

//! `algod-rust algocfg`: go-algorand's `cmd/algocfg` (`getCommand.go`,
//! `setCommand.go`, `resetCommand.go`, `profileCommand.go`), with its output,
//! its exit codes and its handling of several data directories
//! (`cmd/util/datadir`). The field lookup, the value rules and the profiles are
//! in `algo_config::algocfg`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use algo_config::algocfg::{
    config_for_profile, get_property, profile_names, reset_property, set_property, shell_quote,
};
use algo_config::{ConfigError, Local, CONFIG_FILENAME};

use crate::cli::{AlgocfgAction, AlgocfgProfileAction};

const NO_DATA_DIRECTORY: &str = "Data directory not specified.  Please use -d or set $ALGORAND_DATA in your environment. Exiting.";

/// The streams a run talks to.
pub struct Io<'a> {
    pub stdin: &'a mut dyn BufRead,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
}

/// Why a command stopped.
enum Failure {
    /// go's `reportWarnf`: said on stdout, and the next data directory is still
    /// handled.
    Warning(String),
    /// go's `reportErrorf`: said on stderr, and nothing else is done.
    Fatal(String),
    /// Our own output could not be written.
    Output(std::io::Error),
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Self::Output(e)
    }
}

/// Run one `algocfg` command and return its exit code. `environment` is
/// `$ALGORAND_DATA`.
pub fn run(
    action: &AlgocfgAction,
    data_dirs: &[String],
    environment: &str,
    io: &mut Io<'_>,
) -> std::io::Result<i32> {
    let (code, message) = match run_all(action, data_dirs, environment, io) {
        Ok(true) => return Ok(0),
        Ok(false) => return Ok(1),
        Err(Failure::Output(e)) => return Err(e),
        Err(Failure::Fatal(m) | Failure::Warning(m)) => (1, m),
    };
    writeln!(io.stderr, "{message}")?;
    Ok(code)
}

fn run_all(
    action: &AlgocfgAction,
    data_dirs: &[String],
    environment: &str,
    io: &mut Io<'_>,
) -> Result<bool, Failure> {
    match action {
        AlgocfgAction::Profile {
            action: AlgocfgProfileAction::List,
        } => {
            let profiles = profile_names();
            let longest = profiles.keys().map(|k| k.len()).max().unwrap_or(0);
            for (name, profile) in &profiles {
                writeln!(io.stdout, "{name:<longest$}  {}", profile.description)?;
            }
            return Ok(true);
        }
        AlgocfgAction::Profile {
            action: AlgocfgProfileAction::Print { name },
        } => {
            let json = profile(name)?.to_json_minimized().map_err(|e| {
                Failure::Fatal(format!(
                    "Error writing config file to stdout: {}",
                    e.go_text()
                ))
            })?;
            writeln!(io.stdout, "{json}")?;
            return Ok(true);
        }
        _ => {}
    }

    let dirs = resolve(data_dirs, environment)?;
    let mut ok = true;
    for dir in &dirs {
        if dirs.len() > 1 {
            writeln!(io.stdout, "[Data Directory: {}]", dir.display())?;
        }
        match run_one(action, dir, io) {
            Err(Failure::Warning(message)) => {
                writeln!(io.stdout, "Warning: {message}")?;
                ok = false;
            }
            result => result?,
        }
    }
    io.stdout.flush()?;
    Ok(ok)
}

/// go's `datadir.GetDataDirs`: the first directory falls back to
/// `$ALGORAND_DATA` and is made absolute, the others are used as given.
fn resolve(data_dirs: &[String], environment: &str) -> Result<Vec<PathBuf>, Failure> {
    let first = match data_dirs.first().filter(|d| !d.is_empty()) {
        Some(dir) => std::path::absolute(dir)
            .map_err(|e| Failure::Fatal(format!("Absolute path conversion error: {e}")))?,
        None if environment.is_empty() => {
            return Err(Failure::Fatal(NO_DATA_DIRECTORY.to_string()))
        }
        None => PathBuf::from(environment),
    };
    Ok(std::iter::once(first)
        .chain(data_dirs.iter().skip(1).map(PathBuf::from))
        .collect())
}

fn run_one(action: &AlgocfgAction, dir: &Path, io: &mut Io<'_>) -> Result<(), Failure> {
    match action {
        AlgocfgAction::Get { parameter } => {
            write!(io.stdout, "{}", get(dir, parameter)?)?;
            Ok(())
        }
        AlgocfgAction::String { parameter } => {
            writeln!(io.stdout, "{}", shell_quote(&get(dir, parameter)?))?;
            Ok(())
        }
        AlgocfgAction::Set { parameter, value } => {
            let mut cfg = load(dir)?;
            set_property(&mut cfg, parameter, value).map_err(|e| {
                Failure::Warning(format!(
                    "Error setting property '{parameter}' -> {value} - {}",
                    e.go_text()
                ))
            })?;
            save(&cfg, dir).map_err(Failure::Warning)
        }
        AlgocfgAction::Reset { parameter } => {
            let mut cfg = load(dir)?;
            reset_property(&mut cfg, parameter).map_err(|e| {
                Failure::Warning(format!(
                    "Error resetting property '{parameter}' - {}",
                    e.go_text()
                ))
            })?;
            save(&cfg, dir).map_err(Failure::Warning)
        }
        AlgocfgAction::Profile { action } => match action {
            AlgocfgProfileAction::Set { name, yes } => set_profile(name, dir, *yes, io),
            AlgocfgProfileAction::List | AlgocfgProfileAction::Print { .. } => {
                unreachable!("handled without a data directory")
            }
        },
    }
}

fn get(dir: &Path, parameter: &str) -> Result<String, Failure> {
    get_property(&load(dir)?, parameter).map_err(|e| {
        Failure::Warning(format!(
            "Error retrieving property '{parameter}' - {}",
            e.go_text()
        ))
    })
}

fn profile(name: &str) -> Result<Local, Failure> {
    config_for_profile(name).map_err(|e| Failure::Fatal(e.go_text()))
}

fn set_profile(name: &str, dir: &Path, force: bool, io: &mut Io<'_>) -> Result<(), Failure> {
    let cfg = profile(name)?;
    let path = dir.join(CONFIG_FILENAME);
    if !force && path.exists() {
        write!(
            io.stdout,
            "A config.json file already exists at {}\nWould you like to overwrite it? (Y/n)",
            path.display()
        )?;
        io.stdout.flush()?;
        let mut answer = String::new();
        let read = io.stdin.read_line(&mut answer).map_err(|e| e.to_string());
        if let Err(e) = read.and_then(|_| {
            answer
                .ends_with('\n')
                .then_some(())
                .ok_or_else(|| "EOF".to_string())
        }) {
            return Err(Failure::Fatal(format!("Failed to read response: {e}")));
        }
        if answer.trim().to_lowercase() == "n" {
            writeln!(io.stdout, "Exiting without overwriting existing config.")?;
            return Ok(());
        }
    }
    save(&cfg, dir).map_err(Failure::Fatal)
}

/// go's `LoadConfigFromDisk` as `algocfg` uses it: a missing file gives the
/// defaults, with `Version` 0.
fn load(dir: &Path) -> Result<Local, Failure> {
    match Local::load_from_path(&dir.join(CONFIG_FILENAME)) {
        Err(ConfigError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(Local {
                version: 0,
                ..Local::default()
            })
        }
        loaded => loaded.map_err(|e| {
            Failure::Warning(format!(
                "Error loading config file from '{}' - {}",
                dir.display(),
                e.go_text()
            ))
        }),
    }
}

fn save(cfg: &Local, dir: &Path) -> Result<(), String> {
    let path = dir.join(CONFIG_FILENAME);
    cfg.save_non_default_to_path(&path).map_err(|e| {
        format!(
            "Error saving updated config file '{}' - {}",
            path.display(),
            e.go_text()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    /// Run a command line; gives the exit code, stdout and stderr.
    fn algocfg(args: &[String], environment: &str, stdin: &str) -> (i32, String, String) {
        let line = ["algod-rust", "algocfg"]
            .into_iter()
            .chain(args.iter().map(String::as_str));
        let cli = Cli::try_parse_from(line).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        let Commands::Algocfg { action, datadir } = cli.command else {
            panic!("not an algocfg command: {args:?}")
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = run(
            &action,
            &datadir,
            environment,
            &mut Io {
                stdin: &mut stdin.as_bytes(),
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        )
        .unwrap();
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    /// go walks its profiles in random order.
    #[cfg(unix)]
    fn unordered(text: &str) -> Vec<String> {
        let mut parts: Vec<String> = text
            .split(['\n', ','])
            .flat_map(|l| l.split("valid profiles:"))
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        parts.sort();
        parts
    }

    /// Every row of `algocfg.jsonl`, made by `tools/algocfg-oracle` with go's own
    /// `algocfg`: each field with each kind of value, each profile, config files
    /// that go accepts and refuses, and the data directory rules.
    #[cfg(unix)]
    #[test]
    fn matches_go_on_every_command_line() {
        use serde_json::Value;

        let rows: Vec<Value> = include_str!("../../tests/fixtures/algocfg.jsonl")
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(rows.len() > 1800);

        let check = |row: &Value| -> Option<String> {
            let tmp = tempfile::tempdir().unwrap();
            let dir = std::path::absolute(tmp.path()).unwrap();
            let dir = dir.to_str().unwrap();
            let string = |key: &str| {
                let text = row[key].as_str().unwrap_or_default();
                text.replace("<DIR>", dir)
            };
            let file = tmp.path().join(CONFIG_FILENAME);
            if let Some(config) = row["config"].as_str() {
                std::fs::write(&file, config).unwrap();
            }
            let args: Vec<String> = row["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().replace("<DIR>", dir))
                .collect();
            let (code, stdout, stderr) = algocfg(&args, &string("env"), &string("stdin"));
            let after = std::fs::read_to_string(&file).ok();
            let same_text = if args[..2] == ["profile", "list"] {
                unordered(&stdout) == unordered(&string("stdout")) && stderr.is_empty()
            } else if string("stderr").starts_with("unknown profile") {
                stdout == string("stdout") && unordered(&stderr) == unordered(&string("stderr"))
            } else {
                stdout == string("stdout") && stderr == string("stderr")
            };
            let same = i64::from(code) == row["code"].as_i64().unwrap()
                && same_text
                && after.as_deref() == row["after"].as_str();
            (!same).then(|| {
                format!("go:   {row}\nrust: {code} {stdout:?} {stderr:?} after {after:?}\n")
            })
        };
        let bad: Vec<String> = std::thread::scope(|scope| {
            let threads: Vec<_> = rows
                .chunks(rows.len().div_ceil(8))
                .map(|part| scope.spawn(|| part.iter().filter_map(check).collect::<Vec<_>>()))
                .collect();
            threads
                .into_iter()
                .flat_map(|t| t.join().unwrap())
                .collect()
        });
        assert!(
            bad.is_empty(),
            "{} rows differ from go:\n{}",
            bad.len(),
            bad[..bad.len().min(12)].concat()
        );

        // The rows name every field of go's config.Local, and ours has no other
        // field but its own.
        let go: std::collections::BTreeSet<&str> = rows
            .iter()
            .filter(|r| r["args"][0] == "get" && r["code"] == 0)
            .map(|r| r["args"][2].as_str().unwrap())
            .collect();
        let Value::Object(ours) = serde_json::to_value(Local::default()).unwrap() else {
            unreachable!()
        };
        let own: Vec<&str> = ours
            .keys()
            .map(String::as_str)
            .filter(|k| !go.contains(k))
            .collect();
        assert_eq!(own, ["EnableStateProofWorker", "FalconBackend"]);
        assert_eq!(ours.len(), go.len() + 2);
    }

    /// `string` is this program's own: `get`, quoted for a shell.
    #[test]
    fn string_quotes_the_value_for_a_shell() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_str().unwrap();
        let line = |args: &[&str]| {
            let mut all: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            all.extend(["-d".to_string(), dir.to_string()]);
            algocfg(&all, "", "")
        };
        let ok = |out: &str| (0, out.to_string(), String::new());
        assert_eq!(line(&["set", "-p", "TLSCertFile", "-v", "a'b c"]), ok(""));
        assert_eq!(
            line(&["string", "-p", "TLSCertFile"]),
            ok("'a'\"'\"'b c'\n")
        );
        // The older name of `reset`.
        assert_eq!(line(&["delete", "-p", "TLSCertFile"]), ok(""));
        assert_eq!(line(&["get", "-p", "TLSCertFile"]), ok(""));
        let (code, out, _) = line(&["string", "-p", "Nope"]);
        assert_eq!(code, 1);
        assert!(out.contains("unknown property named 'Nope'"), "{out}");
    }
}
