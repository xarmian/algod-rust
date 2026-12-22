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

//! `goal asset`: `../go-algorand/cmd/goal/asset.go`, each command in go's
//! order of reads, checks and requests, with go's texts.

use std::process::ExitCode;

use algo_types::{Address, AssetParams, Transaction, TxnType};

use crate::accounts_list::AccountsList;
use crate::cmd::clerk::{check_tx_validity_period_flags, exit, report_info};
use crate::cmd::submit::{cannot_construct, optional_address, request_fail, Client};
use crate::formatting::{asset_decimals_fmt, printable, report_info_text};
use crate::go_std;
use crate::groups::asset::{
    AssetLookupArgs, ConfigArgs, CreateArgs, DestroyArgs, FreezeArgs, InfoArgs, OptinArgs, SendArgs,
};
use crate::groups::TxnArgs;
use crate::print_raw;

/// The start of the commands that make a transaction.
fn start(txn: &TxnArgs) -> Result<(Client, AccountsList), String> {
    check_tx_validity_period_flags(txn.valid_rounds, txn.last_valid)?;
    let client = Client::full()?;
    let accounts = client.accounts()?;
    Ok((client, accounts))
}

/// go's `lookupAssetID`: `--assetid`, or the asset with the unit name
/// `--unitname` among those `creator` (`--creator`, resolved) created.
fn lookup_asset_id(
    client: &Client,
    creator: &str,
    creator_given: bool,
    lookup: &AssetLookupArgs,
) -> Result<u64, String> {
    let unit_name = match (lookup.asset_id, &lookup.unit_name) {
        (Some(_), Some(_)) => {
            return Err(
                "Only one of [--assetid] or [--unitname and --creator] should be specified"
                    .to_string(),
            )
        }
        (Some(id), None) => return Ok(id),
        (None, None) => {
            return Err(
                "Missing required parameter [--assetid] or [--unitname and --creator] must be \
                 specified"
                    .to_string(),
            )
        }
        (None, Some(unit_name)) => unit_name,
    };
    if !creator_given {
        return Err(
            "Asset creator must be specified if finding asset by name. Use the asset's integer \
             identifier [--assetid] if the creator account is unknown."
                .to_string(),
        );
    }
    let account = client
        .get_json(
            &format!("/v2/accounts/{creator}"),
            &[("exclude", "none"), ("format", "json")],
            &crate::go_codec_json::ACCOUNT,
        )
        .map_err(request_fail)?;
    // go dereferences the list of an account without one; here it is empty.
    let created = account["created-assets"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let index = |asset: &serde_json::Value| asset["index"].as_u64().unwrap_or(0);
    let mut matches = created
        .iter()
        .filter(|asset| asset["params"]["unit-name"].as_str().unwrap_or("") == unit_name);
    let found = matches.next().map(index).ok_or_else(|| {
        // go prints a pointer for the params.
        let assets: Vec<String> = created
            .iter()
            .map(|a| format!("{{{} 0xc000000000}}", index(a)))
            .collect();
        format!(
            "No matches for asset unit name {unit_name} in creator {creator}; assets [{}]",
            assets.join(" ")
        )
    })?;
    if matches.next().is_some() {
        return Err(format!(
            "Multiple matches for asset unit name {unit_name} in creator {creator}"
        ));
    }
    Ok(found)
}

fn asset_txn(txn_type: TxnType) -> Transaction {
    Transaction {
        txn_type,
        ..Transaction::default()
    }
}

/// [`Client::fill`] and [`Client::submit`].
fn send_txn(
    client: &Client,
    txn: Transaction,
    sender: &str,
    args: &TxnArgs,
    wallet: Option<&str>,
) -> Result<Option<serde_json::Value>, String> {
    let txn = client.fill(txn, sender, args)?;
    client.submit(txn, args, wallet, None)
}

pub fn run_create(args: CreateArgs, wallet: Option<String>) -> ExitCode {
    exit(create(args, wallet.as_deref()))
}

fn create(args: CreateArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    check_tx_validity_period_flags(args.txn.valid_rounds, args.txn.last_valid)?;
    let roles = [
        ("manager", &args.manager, args.no_manager),
        ("reserve", &args.reserve, args.no_reserve),
        ("freezer", &args.freezer, args.no_freezer),
        ("clawback", &args.clawback, args.no_clawback),
    ];
    for (role, name, none) in &roles {
        if *none && name.as_deref().is_some_and(|n| !n.is_empty()) {
            return Err(format!(
                "The [--{role}] flag and the [--no-{role}] flag are mutually exclusive, do not \
                 provide both flags."
            ));
        }
    }

    let client = Client::full()?;
    let accounts = client.accounts()?;
    let creator = accounts.address_for(&args.creator);
    let metadata_hash = match args.asset_metadata_b64.as_str() {
        "" => Vec::new(),
        text => go_std::base64_decode(text)
            .map_err(|e| format!("Cannot base64-decode metadata hash {text}: {e}"))?,
    };

    let params = (|| {
        let mut addresses = [None; 4];
        for (address, (_, name, none)) in addresses.iter_mut().zip(&roles) {
            if !none {
                let text = name
                    .as_ref()
                    .map_or_else(|| creator.clone(), |name| accounts.address_for(name));
                *address = optional_address(&text)?;
            }
        }
        let [manager, reserve, freeze, clawback] = addresses;
        asset_params(&client, &args, &metadata_hash).map(|params| AssetParams {
            manager,
            reserve,
            freeze,
            clawback,
            ..params
        })
    })()
    .map_err(cannot_construct)?;

    let txn = Transaction {
        asset_params: Some(params).filter(|p| *p != AssetParams::default()),
        ..asset_txn(TxnType::Acfg)
    };
    let committed = send_txn(&client, txn, &creator, &args.txn, wallet)?;
    if let Some(index) = committed.and_then(|t| t["asset-index"].as_u64()) {
        if index != 0 {
            report_info(&format!("Created asset with asset index {index}"));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The rest of go's `MakeUnsignedAssetCreateTx`: the limits of the node's
/// consensus version on the parameters.
fn asset_params(
    client: &Client,
    args: &CreateArgs,
    metadata_hash: &[u8],
) -> Result<AssetParams, String> {
    let (_, mut consensus) = client.suggested()?;
    if !consensus.asset {
        // to allow creating assets during catchup
        consensus = crate::cmd::clerk::client_consensus_params(
            &client.data_dir,
            algo_types::consensus::CONSENSUS_CURRENT_VERSION,
        )
        .map_err(|_| "unknown consensus version")?;
    }
    let too_long = |text: &str, max: usize| text.len() > max;
    if too_long(&args.asset_url, consensus.max_asset_url_bytes) {
        return Err(format!(
            "asset url {} is too long (max {} bytes)",
            args.asset_url, consensus.max_asset_url_bytes
        ));
    }
    let mut hash = [0u8; 32];
    hash.get_mut(..metadata_hash.len())
        .ok_or_else(|| {
            format!(
                "asset metadata hash {} too long (max 32 bytes)",
                hex::encode(metadata_hash)
            )
        })?
        .copy_from_slice(metadata_hash);
    if too_long(&args.unit_name, consensus.max_asset_unit_name_bytes) {
        return Err(format!(
            "asset unit name {} too long (max {} bytes)",
            args.unit_name, consensus.max_asset_unit_name_bytes
        ));
    }
    if too_long(&args.name, consensus.max_asset_name_bytes) {
        return Err(format!(
            "asset name {} too long (max {} bytes)",
            args.name, consensus.max_asset_name_bytes
        ));
    }
    if args.decimals > consensus.max_asset_decimals {
        return Err(format!(
            "asset decimal precision too high (max {})",
            consensus.max_asset_decimals
        ));
    }
    Ok(AssetParams {
        total: args.total,
        decimals: args.decimals,
        default_frozen: args.default_frozen,
        unit_name: args.unit_name.clone().into_bytes(),
        asset_name: args.name.clone().into_bytes(),
        url: args.asset_url.clone().into_bytes(),
        metadata_hash: Some(hash).filter(|h| *h != [0; 32]),
        ..AssetParams::default()
    })
}

pub fn run_destroy(args: DestroyArgs, wallet: Option<String>) -> ExitCode {
    exit(destroy(args, wallet.as_deref()))
}

fn destroy(args: DestroyArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let (client, accounts) = start(&args.txn)?;
    let creator = args.creator.as_deref().unwrap_or("");
    let manager = match args.manager.as_str() {
        "" if creator.is_empty() => {
            return Err("Missing required parameter [--manager] or [--creator]".to_string())
        }
        "" => creator,
        manager => manager,
    };
    let creator = accounts.address_for(creator);
    let manager = accounts.address_for(manager);
    let txn = Transaction {
        config_asset: lookup_asset_id(&client, &creator, args.creator.is_some(), &args.lookup)?,
        ..asset_txn(TxnType::Acfg)
    };
    send_txn(&client, txn, &manager, &args.txn, wallet)?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_config(args: ConfigArgs, wallet: Option<String>) -> ExitCode {
    exit(config(args, wallet.as_deref()))
}

fn config(args: ConfigArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let (client, accounts) = start(&args.txn)?;
    let creator = match args.creator.as_deref().unwrap_or("") {
        "" => &args.manager,
        creator => creator,
    };
    let creator = accounts.address_for(creator);
    let manager = accounts.address_for(&args.manager);
    let index = lookup_asset_id(&client, &creator, args.creator.is_some(), &args.lookup)?;

    let params = (|| {
        let asset = crate::algod_rest::asset_information(&client.rt, &client.endpoint(), index)?;
        let params = &asset["params"];
        if !creator.is_empty() && params["creator"].as_str().unwrap_or("") != creator {
            return Err(format!("creator {creator} does not match asset ID {index}"));
        }
        let role = |new: &Option<String>, now: &str| match new {
            Some(new) => optional_address(&accounts.address_for(new)),
            None => optional_address(params[now].as_str().unwrap_or("")),
        };
        Ok(AssetParams {
            manager: role(&args.new_manager, "manager")?,
            reserve: role(&args.new_reserve, "reserve")?,
            freeze: role(&args.new_freezer, "freeze")?,
            clawback: role(&args.new_clawback, "clawback")?,
            ..AssetParams::default()
        })
    })()
    .map_err(cannot_construct)?;

    let txn = Transaction {
        config_asset: index,
        asset_params: Some(params).filter(|p| *p != AssetParams::default()),
        ..asset_txn(TxnType::Acfg)
    };
    send_txn(&client, txn, &manager, &args.txn, wallet)?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_send(args: SendArgs, wallet: Option<String>) -> ExitCode {
    exit(send(args, wallet.as_deref()))
}

fn send(args: SendArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let (client, accounts) = start(&args.txn)?;
    let from = match args.from.as_str() {
        "" => &accounts.default_account,
        from => from,
    };
    let from = accounts.address_for(from);
    let to = accounts.address_for(&args.to);
    let creator = accounts.address_for(args.creator.as_deref().unwrap_or(""));
    let asset = lookup_asset_id(&client, &creator, args.creator.is_some(), &args.lookup)?;
    let (sender, clawback_from) = match args.clawback.as_str() {
        "" => (from, String::new()),
        clawback => (accounts.address_for(clawback), from),
    };
    let close_to = match args.close_to.as_str() {
        "" => String::new(),
        close_to => accounts.address_for(close_to),
    };
    let txn = asset_send_txn(asset, args.amount, &to, &close_to, &clawback_from)
        .map_err(cannot_construct)?;
    send_txn(&client, txn, &sender, &args.txn, wallet)?;
    Ok(ExitCode::SUCCESS)
}

/// go's `MakeUnsignedAssetSendTx`.
fn asset_send_txn(
    asset: u64,
    amount: u64,
    to: &str,
    close_to: &str,
    clawback_from: &str,
) -> Result<Transaction, String> {
    Ok(Transaction {
        xaid: asset,
        asset_amount: amount,
        asset_receiver: optional_address(to)?,
        asset_close_to: optional_address(close_to)?,
        asset_sender: optional_address(clawback_from)?,
        ..asset_txn(TxnType::Axfer)
    })
}

pub fn run_optin(args: OptinArgs, wallet: Option<String>) -> ExitCode {
    exit(optin(args, wallet.as_deref()))
}

fn optin(args: OptinArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let (client, accounts) = start(&args.txn)?;
    let creator = accounts.address_for(args.creator.as_deref().unwrap_or(""));
    let asset = lookup_asset_id(&client, &creator, args.creator.is_some(), &args.lookup)?;
    // go does not look the account's name up.
    let account = match args.account.as_str() {
        "" => &accounts.default_account,
        account => account,
    };
    let txn = asset_send_txn(asset, 0, account, "", "").map_err(cannot_construct)?;
    send_txn(&client, txn, account, &args.txn, wallet)?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_freeze(args: FreezeArgs, wallet: Option<String>) -> ExitCode {
    exit(freeze(args, wallet.as_deref()))
}

fn freeze(args: FreezeArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let (client, accounts) = start(&args.txn)?;
    let freezer = accounts.address_for(&args.freezer);
    let creator = accounts.address_for(args.creator.as_deref().unwrap_or(""));
    let account = accounts.address_for(&args.account);
    let asset = lookup_asset_id(&client, &creator, args.creator.is_some(), &args.lookup)?;
    let account = go_std::unmarshal_address(&account).map_err(cannot_construct)?;
    let txn = Transaction {
        freeze_asset: asset,
        freeze_account: Some(account).filter(|a| *a != Address::ZERO),
        asset_frozen: args.freeze,
        ..asset_txn(TxnType::Afrz)
    };
    send_txn(&client, txn, &freezer, &args.txn, wallet)?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_info(args: InfoArgs) -> ExitCode {
    exit(info(args))
}

fn info(args: InfoArgs) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let creator = client
        .accounts()?
        .address_for(args.creator.as_deref().unwrap_or(""));
    let index = lookup_asset_id(&client, &creator, args.creator.is_some(), &args.lookup)?;

    let asset = crate::algod_rest::asset_information(&client.rt, &client.endpoint(), index)
        .map_err(request_fail)?;
    let params = &asset["params"];
    let text = |field: &str| params[field].as_str().unwrap_or("");
    let number = |field: &str| params[field].as_u64().unwrap_or(0);
    let (reserve, defaulting) = match text("reserve") {
        "" => (text("creator"), " (Empty. Defaulting to creator)"),
        reserve => (reserve, ""),
    };

    // A reserve that does not hold the asset (404) holds nothing.
    let holding = client.get_json(
        &format!("/v2/accounts/{reserve}/assets/{index}"),
        &[],
        &crate::go_codec_json::ACCOUNT_ASSET,
    );
    let reserve_amount = match holding {
        Ok(r) => r["asset-holding"]["amount"].as_u64().unwrap_or(0),
        Err(e) if crate::algod_rest::http_error_status(&e) == Some(404) => 0,
        Err(e) => return Err(request_fail(e)),
    };

    let units = params["unit-name"]
        .as_str()
        .map_or_else(|| "units".to_string(), printable);
    let amount = |amount| format!("{} {units}", asset_decimals_fmt(amount, number("decimals")));
    let name = params["name"]
        .as_str()
        .map_or_else(|| "<unnamed>".to_string(), printable);
    print_raw!(
        "Asset ID:         {index}\n\
         Creator:          {}\n\
         Asset name: {name}\n\
         {}\
         Maximum issue:    {}\n\
         Reserve amount:   {}\n\
         Issued:           {}\n\
         Decimals:         {}\n\
         Default frozen:   {}\n\
         URL: {}\n\
         Manager address:  {}\n\
         Reserve address:  {reserve}{defaulting}\n\
         Freeze address:   {}\n\
         Clawback address: {}\n",
        text("creator"),
        report_info_text(&format!("Unit name:        {units}")),
        amount(number("total")),
        amount(reserve_amount),
        amount(number("total").wrapping_sub(reserve_amount)),
        number("decimals"),
        params["default-frozen"] == true,
        printable(text("url")),
        text("manager"),
        text("freeze"),
        text("clawback"),
    );
    Ok(ExitCode::SUCCESS)
}
