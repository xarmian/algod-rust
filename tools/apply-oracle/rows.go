// Copyright (c) 2026 Algod DAO
//
// Based on go-algorand. Copyright (C) 2019-2026 Algorand Foundation Ltd.
//
// This file is part of algod-rust.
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

package main

import (
	"encoding/hex"

	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/ledger/store/trackerdb"
	"github.com/algorand/go-algorand/protocol"
)

// rowLine is a row of resources that has the named halves, after it had others.
type rowLine struct {
	App    bool   `json:"app"`
	From   string `json:"from"`
	Holds  string `json:"holds"`
	Params string `json:"params"`
	Row    string `json:"row"`
}

// rows prints the row go keeps for every pair of halves, coming from every
// other pair.
func rows() {
	holdings := map[string]*basics.AssetHolding{
		"": nil, "zero": {}, "amount": {Amount: 5}, "frozen": {Frozen: true},
	}
	assets := map[string]*basics.AssetParams{
		"": nil, "zero": {}, "total": {Total: 9, UnitName: "u"}, "manager": {Manager: a},
	}
	locals := map[string]*basics.AppLocalState{
		"": nil, "zero": {}, "schema": {Schema: basics.StateSchema{NumUint: 2}},
		"key": {KeyValue: basics.TealKeyValue{"k": {Type: basics.TealUintType}}},
	}
	apps := map[string]*basics.AppParams{
		"": nil, "zero": {}, "program": {ApprovalProgram: []byte{6}, ClearStateProgram: []byte{6}},
		"version": {Version: 1}, "sponsor": {SizeSponsor: a}, "global": {GlobalState: basics.TealKeyValue{"k": {Type: basics.TealUintType}}},
	}
	for from := range pairs(holdings, assets) {
		for to := range pairs(holdings, assets) {
			row := trackerdb.MakeResourcesData(7)
			for _, now := range [][2]string{from, to} {
				h, p := holdings[now[0]], assets[now[1]]
				row.SetAssetData(ledgercore.AssetParamsDelta{Params: p, Deleted: p == nil && row.IsOwning()},
					ledgercore.AssetHoldingDelta{Holding: h, Deleted: h == nil && row.IsHolding()})
			}
			printRow(false, from, to, row)
		}
	}
	for from := range pairs(locals, apps) {
		for to := range pairs(locals, apps) {
			row := trackerdb.MakeResourcesData(7)
			for _, now := range [][2]string{from, to} {
				l, p := locals[now[0]], apps[now[1]]
				row.SetAppData(ledgercore.AppParamsDelta{Params: p, Deleted: p == nil && row.IsOwning()},
					ledgercore.AppLocalStateDelta{LocalState: l, Deleted: l == nil && row.IsHolding()})
			}
			printRow(true, from, to, row)
		}
	}
}

func pairs[H, P any](holds map[string]H, params map[string]P) map[[2]string]bool {
	out := map[[2]string]bool{}
	for h := range holds {
		for p := range params {
			out[[2]string{h, p}] = true
		}
	}
	return out
}

func printRow(app bool, from, to [2]string, row trackerdb.ResourcesData) {
	if to == [2]string{} {
		if !row.IsEmpty() {
			panic("a row without halves stays")
		}
		return
	}
	print(rowLine{app, from[0] + "/" + from[1], to[0], to[1], hex.EncodeToString(protocol.Encode(&row))})
}
