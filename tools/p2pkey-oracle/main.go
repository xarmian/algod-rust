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

// Parity oracle for algod-rust issue #2740: go-algorand v5.1.1-stable's P2P
// identity key file (network/p2p/peerID.go). loadPrivateKeyFromFile and
// writePrivateKeyToFile below are copied verbatim from that file (they use
// only the standard library and go-libp2p, so this program builds without
// libsodium); the rest feeds them fixed inputs and prints one JSON object per
// case: the file go writes for a seed, and for each input file the peer ID
// go loads from it or the error it returns. The Rust test
// crates/node/algo-p2p/src/identity.rs (`go_oracle_rows`) replays them.
//
// Run from a go-algorand checkout at the pin (no `make libsodium` needed):
//
//	mkdir -p ../go-algorand/cmd/p2pkey-oracle
//	cp tools/p2pkey-oracle/main.go ../go-algorand/cmd/p2pkey-oracle/
//	(cd ../go-algorand && go run ./cmd/p2pkey-oracle) \
//	   > crates/node/algo-p2p/tests/fixtures/p2pkey_oracle.jsonl
//	rm -r ../go-algorand/cmd/p2pkey-oracle
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// --- copied from network/p2p/peerID.go (v5.1.1-stable) ---

const pemBlockType = "PRIVATE KEY"

func loadPrivateKeyFromFile(path string) (crypto.PrivKey, error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(bytes)
	if p == nil || p.Type != pemBlockType {
		return nil, fmt.Errorf("failed to PEM decode private key at %s", path)
	}

	ak, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, err
	}
	sk, ok := ak.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type: %T, expecting ed25519", ak)
	}
	// We only support Ed25519 keys
	return crypto.UnmarshalEd25519PrivateKey(sk)
}

func writePrivateKeyToFile(path string, privKey crypto.PrivKey) error {
	bytes, err := privKey.Raw()
	if err != nil {
		return err
	}
	if len(bytes) != ed25519.PrivateKeySize {
		return fmt.Errorf("incompatible ed25519 private key length: %d", len(bytes))
	}
	key := ed25519.PrivateKey(bytes)
	derBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	p := pem.Block{
		Type:  pemBlockType,
		Bytes: derBytes,
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()

	return pem.Encode(f, &p)
}

// --- the oracle ---

// The file path go names in its PEM error; the Rust test passes the same.
const keyPath = "KEYFILE"

type row struct {
	Case   string `json:"case"`
	Kind   string `json:"kind"`             // "write" or "load"
	Seed   string `json:"seed,omitempty"`   // write: hex of the 32-byte seed
	File   string `json:"file"`             // base64 of the file bytes
	PeerID string `json:"peer_id,omitempty"` // the peer ID go derives
	Error  string `json:"error,omitempty"`  // load: go's error, path as KEYFILE
}

func seed(start byte) []byte {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func main() {
	dir, err := os.MkdirTemp("", "p2pkey-oracle")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, keyPath)
	out := json.NewEncoder(os.Stdout)
	emit := func(r row) {
		if err := out.Encode(r); err != nil {
			panic(err)
		}
	}
	peerOf := func(k crypto.PrivKey) string {
		id, err := peer.IDFromPrivateKey(k)
		if err != nil {
			panic(err)
		}
		return id.String()
	}

	// What go writes, for two seeds.
	var goFile []byte
	for i, start := range []byte{1, 0xa0} {
		sk := ed25519.NewKeyFromSeed(seed(start))
		k, err := crypto.UnmarshalEd25519PrivateKey(sk)
		if err != nil {
			panic(err)
		}
		if err := writePrivateKeyToFile(path, k); err != nil {
			panic(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		if i == 0 {
			goFile = b
		}
		emit(row{Case: fmt.Sprintf("write_seed_%02x", start), Kind: "write",
			Seed: fmt.Sprintf("%x", seed(start)), File: base64.StdEncoding.EncodeToString(b),
			PeerID: peerOf(k)})
	}

	der := func() []byte {
		d, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed(1)))
		if err != nil {
			panic(err)
		}
		return d
	}
	edDER := der()
	k1, _ := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(seed(1)))
	protobuf, err := crypto.MarshalPrivateKey(k1)
	if err != nil {
		panic(err)
	}
	ec := &ecdsa.PrivateKey{D: big.NewInt(7)}
	ec.Curve = elliptic.P256()
	ec.X, ec.Y = elliptic.P256().ScalarBaseMult(ec.D.FillBytes(make([]byte, 32)))
	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		panic(err)
	}
	ecSEC1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		panic(err)
	}
	// edDER is SEQUENCE{INTEGER 0, SEQUENCE{OID 1.3.101.112}, OCTET STRING{OCTET STRING seed}}
	withParams := append([]byte{0x30, 0x30, 0x02, 0x01, 0x00, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00}, edDER[12:]...)
	short := append([]byte{0x30, 0x2d}, edDER[2:12]...)
	short = append(short, 0x04, 0x21, 0x04, 0x1f)
	short = append(short, seed(1)[:31]...)
	unknownOID := append([]byte{0x30, 0x2f, 0x02, 0x01, 0x00, 0x30, 0x06, 0x06, 0x04, 0x2a, 0x03, 0x04, 0x05}, edDER[12:]...)
	v1 := append([]byte{}, edDER...)
	v1[4] = 0x01
	trailing := append(append([]byte{}, edDER...), 0x00, 0x00)
	// OneAsymmetricKey v2: [1] publicKey after the private key (RFC 8410)
	pub := ed25519.NewKeyFromSeed(seed(1)).Public().(ed25519.PublicKey)
	v2body := append([]byte{0x02, 0x01, 0x01}, edDER[5:]...)
	v2body = append(v2body, 0x81, 0x21, 0x00)
	v2body = append(v2body, pub...)
	v2 := append([]byte{0x30, byte(len(v2body))}, v2body...)
	truncated := edDER[:len(edDER)-3]
	longLen := append([]byte{0x30, 0x81, 0x2e}, edDER[2:]...)

	crlf := []byte{}
	for _, c := range goFile {
		if c == '\n' {
			crlf = append(crlf, '\r')
		}
		crlf = append(crlf, c)
	}
	loads := []struct {
		name string
		file []byte
	}{
		{"go_file", goFile},
		{"leading_text", append([]byte("a comment line\n"), goFile...)},
		{"trailing_text", append(append([]byte{}, goFile...), []byte("trailing\n")...)},
		{"crlf", crlf},
		{"no_final_newline", goFile[:len(goFile)-1]},
		{"with_headers", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Comment": "x"}, Bytes: edDER})},
		{"wrapped_short_lines", []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIE\nIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n-----END PRIVATE KEY-----\n")},
		{"spaces_in_base64", []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYD K2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\t\n-----END PRIVATE KEY-----\n")},
		{"two_blocks_first_wins", append(pemOf("PRIVATE KEY", edDER), pemOf("PRIVATE KEY", der())...)},
		{"other_block_first", append(pemOf("CERTIFICATE", []byte{1, 2, 3}), goFile...)},
		{"bad_base64", []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8!\n-----END PRIVATE KEY-----\n")},
		{"mismatched_end", []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n-----END RSA PRIVATE KEY-----\n")},
		{"wrong_type", pemOf("RSA PRIVATE KEY", edDER)},
		{"lowercase_type", pemOf("private key", edDER)},
		{"empty_file", []byte{}},
		{"garbage", []byte("not a key at all")},
		{"libp2p_protobuf", protobuf},
		{"raw_der", edDER},
		{"ecdsa_pkcs8", pemOf("PRIVATE KEY", ecDER)},
		{"ec_sec1_as_pkcs8", pemOf("PRIVATE KEY", ecSEC1)},
		{"ed25519_with_null_params", pemOf("PRIVATE KEY", withParams)},
		{"ed25519_31_byte_seed", pemOf("PRIVATE KEY", short)},
		{"unknown_algorithm", pemOf("PRIVATE KEY", unknownOID)},
		{"version_1", pemOf("PRIVATE KEY", v1)},
		{"trailing_der_bytes", pemOf("PRIVATE KEY", trailing)},
		{"one_asymmetric_key_v2", pemOf("PRIVATE KEY", v2)},
		{"truncated_der", pemOf("PRIVATE KEY", truncated)},
		{"non_minimal_length", pemOf("PRIVATE KEY", longLen)},
		{"empty_block", pemOf("PRIVATE KEY", nil)},
	}
	for _, l := range loads {
		if err := os.WriteFile(path, l.file, 0600); err != nil {
			panic(err)
		}
		r := row{Case: l.name, Kind: "load", File: base64.StdEncoding.EncodeToString(l.file)}
		k, err := loadPrivateKeyFromFile(path)
		if err != nil {
			msg := err.Error()
			// the path in go's message is the temp file; name it KEYFILE
			r.Error = replaceAll(msg, path, keyPath)
		} else {
			r.PeerID = peerOf(k)
		}
		emit(r)
	}
}

func replaceAll(s, old, new string) string {
	out := ""
	for {
		i := indexOf(s, old)
		if i < 0 {
			return out + s
		}
		out += s[:i] + new
		s = s[i+len(old):]
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
