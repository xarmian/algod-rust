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

//! The names of a data dir's accounts, its default account and its default
//! wallet: go's `AccountsList` (`cmd/goal/accountsList.go`).
//!
//! The file is `<data dir>/<genesis ID>/accountList.json`, or
//! `~/.algorand/<genesis ID>/accountList.json` when the data dir's
//! `system.json` says it is shared. It is read as go's `json.Unmarshal` reads
//! it (what a file of the wrong shape leaves is kept, a file that is no JSON
//! gives an empty list) and written as `json.MarshalIndent` writes it.
//!
//! An `Err` of this module is a text goal prints before it exits 1. A file
//! that cannot be read or written is none: goal logs it and goes on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use algo_types::raw_text;

use crate::consensus_json::{fold_name, JsonDecoder};
use crate::goal_client::{ensure_goal_client, libgoal_data_dir, ClientType};
use crate::{data_dir, go_std};

/// go's `AccountsList`. Its texts are in the lossless form of [`raw_text`].
#[derive(Debug, Clone)]
pub struct AccountsList {
    /// Address to name; `None` is go's nil map (`"Accounts": null`).
    accounts: Option<BTreeMap<String, String>>,
    pub default_account: String,
    pub default_wallet_id: String,
    /// The one of the file once that is read: it decides where the list is
    /// written.
    data_dir: String,
}

impl AccountsList {
    fn new_empty(data_dir: &Path) -> Self {
        Self {
            accounts: Some(BTreeMap::new()),
            default_account: String::new(),
            default_wallet_id: String::new(),
            data_dir: go_std::path_text(data_dir),
        }
    }

    /// go's `makeAccountsList`.
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let mut list = Self::new_empty(data_dir);
        let path = list.file_name()?;
        if path.metadata().is_ok() {
            match go_std::read_os_file(&path) {
                Ok(raw) => list.unmarshal(&raw),
                Err(e) => go_std::log_error(&e),
            }
        }
        Ok(list)
    }

    /// go's `accountListFileName`, which builds a client for the data dir
    /// (and so creates its cache directory).
    fn file_name(&self) -> Result<PathBuf, String> {
        let dir = go_std::raw_path(&self.data_dir);
        ensure_goal_client(&dir, ClientType::Dynamic)?;
        let genesis_id = data_dir::read_genesis_id(&libgoal_data_dir(&dir)?).map_err(|e| {
            format!(
                "Error determining kmd folder ({e}). Ensure the node is running in {}.",
                self.data_dir
            )
        })?;
        let base = if data_dir::is_algorand_data_private(&dir) {
            dir
        } else {
            data_dir::global_config_file_root()
                .ok_or("unable to find config root: HOME is not set")?
        };
        Ok(base
            .join(go_std::raw_path(&genesis_id))
            .join("accountList.json"))
    }

    /// go's `json.Unmarshal(raw, &accountList)`, its error ignored: nothing of
    /// a text that is not JSON, all but the values of a wrong type otherwise.
    fn unmarshal(&mut self, raw: &[u8]) {
        let Some(mut json) = JsonDecoder::of_document(raw) else {
            return;
        };
        json.members(|json, key| match fold_name(&key).as_str() {
            "ACCOUNTS" if json.null() => self.accounts = None,
            "ACCOUNTS" => {
                let accounts = &mut self.accounts;
                let is_object = json.members(|json, address| {
                    let name = json.text().unwrap_or_default();
                    accounts
                        .get_or_insert_default()
                        .insert(raw_text::encode_str(&address).into_owned(), name);
                });
                if is_object {
                    accounts.get_or_insert_default();
                }
            }
            "DEFAULTACCOUNT" => json.text_into(&mut self.default_account),
            "DEFAULTWALLETID" => json.text_into(&mut self.default_wallet_id),
            "DATADIR" => json.text_into(&mut self.data_dir),
            _ => json.skip(),
        });
    }

    /// go's `json.MarshalIndent(accountList, "", "  ")` and a newline.
    fn marshal(&self) -> String {
        let accounts = match &self.accounts {
            None => "null".to_string(),
            Some(map) if map.is_empty() => "{}".to_string(),
            Some(map) => {
                let entry = |(k, v): (&String, &String)| {
                    format!("    {}: {}", json_string(k), json_string(v))
                };
                let entries: Vec<_> = map.iter().map(entry).collect();
                format!("{{\n{}\n  }}", entries.join(",\n"))
            }
        };
        format!(
            "{{\n  \"Accounts\": {accounts},\n  \"DefaultAccount\": {},\n  \
             \"DefaultWalletID\": {},\n  \"DataDir\": {}\n}}\n",
            json_string(&self.default_account),
            json_string(&self.default_wallet_id),
            json_string(&self.data_dir),
        )
    }

    /// go's `dumpList`.
    fn save(&self) -> Result<(), String> {
        let path = self.file_name()?;
        if let Err(e) = go_std::write_file(&path, self.marshal().as_bytes(), 0o644) {
            go_std::log_error(&e);
            crate::formatting::print_raw(&e);
        }
        Ok(())
    }

    fn entries(&self) -> impl Iterator<Item = (&String, &String)> {
        self.accounts.iter().flatten()
    }

    /// go's `isDefault`.
    pub fn is_default(&self, address: &str) -> bool {
        self.default_account == address
    }

    /// go's `setDefaultWalletID`.
    pub fn set_default_wallet_id(&mut self, id: &str) -> Result<(), String> {
        self.default_wallet_id = id.to_string();
        self.save()
    }

    /// go's `setDefault`: the account of that name; none leaves the default.
    pub fn set_default(&mut self, account_name: &str) -> Result<(), String> {
        let named = self.entries().find(|(_, name)| *name == account_name);
        if let Some(address) = named.map(|(address, _)| address.clone()) {
            self.default_account = address;
        }
        self.save()
    }

    /// go's `addAccount` of a name [`is_valid_name`] passed; the first account
    /// is the default one.
    pub fn add_account(&mut self, account_name: &str, address: &str) -> Result<(), String> {
        let Some(accounts) = &mut self.accounts else {
            eprintln!("panic: assignment to entry in nil map");
            std::process::exit(2);
        };
        if accounts.is_empty() {
            self.default_account = address.to_string();
        }
        accounts.insert(address.to_string(), account_name.to_string());
        self.save()
    }

    /// go's `removeAccount`.
    pub fn remove_account(&mut self, address: &str) -> Result<(), String> {
        if let Some(accounts) = &mut self.accounts {
            accounts.remove(address);
        }
        self.save()
    }

    /// go's `getNameByAddress`: the address itself when it has no name.
    pub fn name_for(&self, address: &str) -> String {
        let named = self.accounts.as_ref().and_then(|a| a.get(address));
        named.map_or(address, String::as_str).to_string()
    }

    /// go's `getAddressByName`: the name itself when no account has it.
    pub fn address_for(&self, account_name: &str) -> String {
        let named = self.entries().find(|(_, name)| *name == account_name);
        named
            .map_or(account_name, |(address, _)| address)
            .to_string()
    }

    /// go's `isTaken`.
    pub fn is_taken(&self, account_name: &str) -> bool {
        self.entries().any(|(_, name)| name == account_name)
    }

    /// go's `rename`.
    pub fn rename(&mut self, old_name: &str, new_name: &str) -> Result<(), String> {
        let mut names = self.accounts.iter_mut().flat_map(BTreeMap::values_mut);
        if let Some(name) = names.find(|name| *name == old_name) {
            *name = new_name.to_string();
        }
        self.save()
    }

    /// go's `getUnnamed`: the first free `Unnamed-<n>`.
    pub fn next_unnamed(&self) -> String {
        (0..)
            .map(|i: u64| format!("Unnamed-{i}"))
            .find(|name| !self.is_taken(name))
            .expect("a free name")
    }
}

/// go's `isValidName`.
pub fn is_valid_name(name: &str) -> Result<(), String> {
    if go_std::unmarshal_address(name).is_ok() {
        return Err("An Algorand address cannot be used as an account name.".to_string());
    }
    Ok(())
}

/// go's `encoding/json` of a string: a byte that is not UTF-8 is `\ufffd`.
fn json_string(text: &str) -> String {
    let bytes = raw_text::decode(text);
    let mut out = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        let quoted = serde_json::to_string(chunk.valid()).expect("a string is JSON");
        let escaped = algo_codec::json_escape::escape_json_like_go(&quoted);
        out.push_str(&escaped[1..escaped.len() - 1]);
        out.push_str(&"\\ufffd".repeat(chunk.invalid().len()));
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const GENESIS: &str = r#"{"id":"v1","network":"net","proto":"future","alloc":[],"rwd":"FEESINKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANY3ZN3I","fees":"FEESINKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANY3ZN3I"}"#;

    /// A private data dir with a genesis file and the genesis directory.
    fn data_dir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("genesis.json"), GENESIS).unwrap();
        fs::create_dir(tmp.path().join("net-v1")).unwrap();
        tmp
    }

    #[test]
    fn a_saved_list_is_loaded() {
        let tmp = data_dir();
        let mut list = AccountsList::load(tmp.path()).expect("no file yet");
        assert_eq!(list.next_unnamed(), "Unnamed-0");
        list.add_account("Unnamed-0", "A").unwrap();
        list.add_account("bob", "B").unwrap();
        list.rename("bob", "eve").unwrap();
        list.set_default_wallet_id("id").unwrap();

        let list = AccountsList::load(tmp.path()).unwrap();
        assert_eq!(list.default_wallet_id, "id");
        assert!(list.is_default("A"), "the first account");
        assert_eq!(list.next_unnamed(), "Unnamed-1");
        assert_eq!(
            (list.name_for("B"), list.name_for("C")),
            ("eve".into(), "C".into())
        );
        assert_eq!(
            (list.address_for("eve"), list.address_for("bob")),
            ("B".into(), "bob".into())
        );
    }

    /// go's `accountListFileName` exits with `errorGenesisIDFail` when
    /// `genesis.json` is missing (issue #2436).
    #[test]
    fn load_without_genesis_fails_with_gos_text() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dd = tmp.path();
        let os_error = go_std::read_os_file(dd.join("genesis.json")).unwrap_err();
        assert_eq!(
            AccountsList::load(dd).unwrap_err(),
            format!(
                "Error determining kmd folder ({os_error}). Ensure the node is running in {}.",
                dd.display()
            )
        );
    }

    #[test]
    fn a_shared_data_dir_keeps_the_list_in_the_config_root() {
        let tmp = data_dir();
        fs::write(
            tmp.path().join("system.json"),
            br#"{"shared_server": true}"#,
        )
        .unwrap();
        let list = AccountsList::new_empty(tmp.path());
        // no HOME in the test's environment is fine too
        if let Ok(path) = list.file_name() {
            assert!(!path.starts_with(tmp.path()), "{path:?}");
            assert!(path.ends_with("net-v1/accountList.json"), "{path:?}");
        }
    }

    /// A name can hold any byte; go's `encoding/json` writes one that is not
    /// UTF-8 as `\ufffd` and U+FFFD itself as it is.
    #[test]
    fn names_are_written_as_go_writes_them() {
        let name = raw_text::encode(b"a\xff\xe2\x82<\xef\xbf\xbd\x01").into_owned();
        assert_eq!(
            json_string(&name),
            "\"a\\ufffd\\ufffd\\ufffd\\u003c\u{fffd}\\u0001\""
        );
    }
}
