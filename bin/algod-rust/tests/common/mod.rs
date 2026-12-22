// Copyright (c) 2026 Algod DAO
// SPDX-License-Identifier: MIT
// See the LICENSE-MIT file in the repository root for the full license text.

//! Helpers shared by the tests that start real `algod-rust` processes.

use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

/// How long a node may take to leave after SIGTERM.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// Stops a node the way an operator does, with SIGTERM, and checks that it
/// leaves with exit code 0. Does nothing for a process that is already gone.
///
/// `Child::kill` (SIGKILL) is for tests that simulate a crash: a killed
/// process also never writes its coverage profile, so everything it ran would
/// be reported as not covered (issue #2875).
///
/// A failing test calls this from `Drop`; it then only stops the process, as a
/// second panic would hide the first one.
pub fn stop_node(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    terminate(child);
    let deadline = Instant::now() + STOP_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(status) => break status,
            Err(_) => break None,
        }
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if cfg!(unix) && !std::thread::panicking() {
        let status = status.expect("the node did not stop within 30 s of SIGTERM");
        assert!(status.success(), "the node stopped with {status}");
    }
}

#[cfg(unix)]
fn terminate(child: &Child) {
    // SAFETY: `kill` takes no pointers. The child has not been waited for, so
    // its process id cannot have been given to another process.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
}

/// Windows has no SIGTERM for a process without a console.
#[cfg(not(unix))]
fn terminate(child: &mut Child) {
    let _ = child.kill();
}

/// Writes `<data_dir>/config.json` with `settings` (a JSON object) and without
/// DNS bootstrap, as go does for its local networks (`cfg.DNSBootstrapID = ""`
/// in `netdeploy/networkTemplate.go`): with the default a test node looks for
/// public relays and dials them.
#[allow(dead_code)] // not every test binary starts a node with a config
pub fn write_local_config(data_dir: &Path, settings: &str) {
    let mut config: serde_json::Value = serde_json::from_str(settings).expect("config settings");
    config["DNSBootstrapID"] = serde_json::json!("");
    std::fs::write(data_dir.join("config.json"), config.to_string()).expect("write config.json");
}
