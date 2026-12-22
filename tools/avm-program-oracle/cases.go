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
package main

// failureSources holds one program per line, after the testPanics tables of
// go's eval_test.go and crypto_test.go. They run at versions 4, 8 and the
// latest, where they assemble.
const failureSources = `
int 1; int 2; -
int 0x1234567812345678; byte 0x1234567812345678aa; btoi
int 0xf000000000000000; int 0x1111111111111111; +
int 0x111111111; int 0x222222222; *
int 1; int 2; int 0; divw
int 2; int 1; int 1; divw
int 10; int 0; int 0; int 0; divmodw
int 1; int 2; int 3; int 4; divmodw
int 0x11; int 0; /
int 0x111111111; int 0; %
err
int 1; int 1
byte 0x10101010
int 1; int 1; pop; pop
int 0
int 1; return
int 0; return
byte 0x01; return
int 5; int 0; return
return
intc_1
intcblock 7; intc_1
bytec_1
bytecblock 0x23 0x45; bytec_2
int 0; int 0; exp
int 0; int 5; exp
int 1; int 1000000; exp
int 96; int 15; exp
int 2; int 64; exp
int 2; int 63; exp
int 0; int 0; expw
int 0; int 5; expw
int 1; int 1000000; expw
int 64; int 22; expw
int 2; int 128; expw
int 2; int 127; expw
int 3; int 80; expw
int 8756675; int 64; shr
int 8756675; int 64; shl
int 8756675; int 63; shl
int 0xffffffffffffffff; sqrt
int 0; sqrt
int 0; bitlen
byte 0x; bitlen
byte 0x0010; bitlen
int 0xffffffffffffffff; int 0xffffffffffffffff; mulw
int 0xffffffffffffffff; int 0xffffffffffffffff; addw
int 1; int 64; getbit
int 0; int 3; int 2; setbit
int 0; int 64; int 1; setbit
int 7; int 1; int 0; setbit
byte 0xfff0; int 16; getbit
byte 0xfff0; int 1; int 2; setbit
byte 0xfffff4; int 24; int 0; setbit
byte 0xfffff4; int 9; int 0; setbit
byte 0x12345678; int 4; getbyte
byte "john"; int 2; int 256; setbyte
byte "john"; int 4; int 1; setbyte
byte "john"; int 1; int 0x41; setbyte
byte 0xf000000000000000; substring 3 10
byte 0xf000000000000000; substring 9 10
byte 0xf000000000000000; int 3; int 2; substring3
byte 0xf000000000000000; int 3; int 10; substring3
byte 0xf000000000000000; int 9; int 10; substring3
byte 0xf000000000000000; int 0x8000000000000000; int 0x8000000000000001; substring3
byte 0xf000000000000000; int 0; int 0x80000000; substring3
byte 0xf000000000000000; int 0; int 0x7fffffff; substring3
byte 0xf000000000000000; extract 1 8
byte 0xf000000000000000; extract 9 0
byte 0xf000000000000000; extract 8 0
byte 0xf000000000000000; extract 2 0
byte 0xf000000000000000; extract 9 1
byte 0xf000000000000000; int 1; int 8; extract3
byte 0xf000000000000000; int 9; int 0; extract3
byte 0xf000000000000000; int 0xffffffffffffffff; int 1; extract3
byte 0xf000000000000000; int 1; int 0xffffffffffffffff; extract3
byte 0xf000000000000000; int 7; extract_uint16
byte 0xf000000000000000; int 9; extract_uint16
byte 0xf000000000000000; int 6; extract_uint32
byte 0xf000000000000000; int 1; extract_uint64
byte 0xf000000000000000; int 0xffffffffffffffff; extract_uint64
byte 0xf0f1f2f3f4f5f6f7; int 0; extract_uint64
byte 0x11111111; byte 0x2222; replace2 3
byte 0x11111111; byte 0x22; replace2 5
byte 0x11111111; byte 0x; replace2 4
byte 0x11111111; int 3; byte 0x2222; replace3
byte 0x11111111; int 4; byte 0x22; replace3
byte 0x11111111; int 5; byte 0x; replace3
byte 0x11111111; int 0xffffffffffffffff; byte 0x22; replace3
int 4097; bzero
int 4096; bzero; len
int 0xffffffffffffffff; bzero
int 4096; bzero; byte 0x11; concat
int 0; assert; int 1
assert; int 1
byte "john"; assert; int 1
int 1; swap; int 1
swap
int 1; byte 0x1233; int 1; select
int 1; int 2; select
int 3; int 2; int 1; dig 11
int 3; dig 0; -
int 3; int 2; int 7; bury 0
int 3; int 2; int 7; bury 3
int 3; int 2; int 7; bury 2; -
int 4; int 3; int 2; int 1; cover 11
int 4; int 3; int 2; int 1; cover 4
int 4; int 3; int 2; int 1; cover 3; pop; pop; pop
int 4; int 3; int 2; int 1; uncover 11
int 4; int 3; int 2; int 1; uncover 4
int 4; int 3; int 2; int 1; uncover 3; pop; pop; pop
int 1; popn 2
int 3; int 2; popn 1
int 3; popn 0
dupn 2
dupn 0
int 1; dupn 0
int 1; dupn 200
int 1; dupn 255; dupn 255; dupn 255; dupn 255; popn 20
dup
dup2
int 1; dup2
pop
int 1; loop:; int 1; dup2; b loop
int 1; loop:; dup; bnz loop
int 1; loop:; dup; bz loop
int 1; b done; err; done:
int 1; bz done; err; done:
byte 0x01; bnz done; int 1; done:; int 1
int 1; retsub
retsub
int 1; callsub recur; int 1; recur:; dup; pop; callsub recur
callsub f; return; f:; int 1; retsub
int 5; callsub f; return; f:; proto 1 1; frame_dig -1; retsub
int 5; callsub f; return; f:; proto 1 1; frame_dig -1; int 9; retsub
int 5; callsub f; return; f:; proto 1 1; retsub
int 5; callsub f; int 1; return; f:; proto 1 0; retsub
int 5; callsub f; return; f:; proto 1 1; pop; retsub
int 5; callsub f; return; f:; proto 1 2; frame_dig -1; retsub
int 5; callsub f; return; f:; proto 1 1; pop; pop; retsub
int 5; callsub f; return; f:; proto 2 1; retsub
callsub f; return; f:; proto 1 1; int 1; retsub
proto 1 1; int 1
int 1; proto 1 1
int 5; callsub f; return; f:; int 1; proto 1 1; retsub
int 5; callsub f; return; f:; proto 1 1; proto 1 1; frame_dig -1; retsub
int 5; callsub f; return; f:; proto 0 0; proto 0 1; int 3; retsub
int 5; callsub f; return; f:; frame_dig 0; retsub
int 5; callsub f; return; f:; proto 1 1; frame_dig -2; retsub
int 5; callsub f; return; f:; proto 1 1; frame_dig 0; retsub
int 5; callsub f; return; f:; proto 1 1; int 6; frame_dig 1; retsub
int 5; callsub f; return; f:; proto 1 1; int 6; frame_dig 0; retsub
int 5; callsub f; return; f:; proto 0 1; frame_dig -1; retsub
int 5; callsub f; return; f:; proto 1 1; int 6; frame_bury -1; frame_dig -1; retsub
int 5; callsub f; return; f:; proto 1 1; int 6; frame_bury -2; int 1; retsub
int 5; callsub f; return; f:; proto 1 1; int 6; frame_bury 0; int 1; retsub
int 5; callsub f; return; f:; proto 1 1; int 6; frame_bury 1; int 1; retsub
int 5; callsub f; return; f:; proto 1 1; int 7; int 6; frame_bury 0; retsub
int 5; callsub f; return; f:; proto 1 1; pop; frame_bury 0; int 1; retsub
int 5; callsub f; return; f:; proto 0 0; pop; retsub
frame_dig 0
frame_dig -1
int 1; frame_bury 0
int 1; frame_bury -1
switch
switch a b; a:; b:; int 1
int 0; switch a b; err; a:; int 1; return; b:; int 2; int 2
int 1; switch a b; err; a:; int 1; return; b:; int 2; int 2
int 2; switch a b; int 7; return; a:; int 1; return; b:; int 2; int 2
int 0xffffffffffffffff; switch a; int 7; return; a:; int 1
int 0; switch; int 1
byte 0x01; switch a; a:; int 1
int 0; switch a; err; a:
match
match a; a:; int 1
int 1; match; int 1
int 1; int 2; int 2; match a b; err; a:; int 1; return; b:; int 1; int 2
int 1; int 2; int 1; match a b; err; a:; int 1; return; b:; int 1; int 2
int 1; byte 0x02; byte 0x02; match a b; err; a:; int 1; return; b:; int 1; int 2
int 1; byte 0x02; int 3; match a b; int 8; return; a:; int 1; return; b:; int 1; int 2
int 9; int 1; match a b; a:; b:; int 1
byte 0x01; byte 0x02; b-
byte 0x0200; byte 0x; b/
byte 0x01; byte 0x00; b/
byte 0x01; byte 0x00; b%
byte 0x01; byte 0x0000000000; b%
byte 0x0300; byte 0x02; b/
byte 0x0301; byte 0x02; b%
byte 0x11; int 17; b!=
int 65; bzero; byte 0x01; b+
byte 0x01; int 65; bzero; b*
int 65; bzero; byte 0x01; b==
int 64; bzero; byte 0x01; b==
int 64; bzero; b~; byte 0x01; b+; len
int 65; bzero; byte 0x01; b&; len
int 200; bzero; b~; byte 0x01; b+; len
int 200; bzero; b~; dup; b*; len
int 2100; bzero; b~; dup; b*; len
int 4096; bzero; b~; byte 0x01; b+; len
int 64; bzero; b~; bsqrt
int 65; bzero; b~; bsqrt
int 200; bzero; b~; bsqrt; len
int 4096; bzero; b~; bsqrt; len
byte 0x; bsqrt
byte 0x02; byte 0x0a; byte 0x07; bmodexp
byte 0x02; byte 0x0a; byte 0x00; bmodexp
byte 0x02; byte 0x; byte 0x07; bmodexp
int 300; bzero; b~; dup; byte 0x07; bmodexp
int 1; byte 0x01; ==
byte 0x01; int 1; !=
byte 0x01; byte 0x01; ==
byte 0x; int 0; ==
int 1; !
byte 0x; !
int 1; ~
int 1; itob; len
byte 0x; btoi
byte 0x; len
int 1; len
int 5; int 1; &&
int 5; int 0; ||
byte 0x01; int 0; ||
int 1; byte 0x01; <
int 1; int 2; <=
int 1; int 2; >=
int 1; int 2; >
int 5; int 1; |
int 5; int 1; ^
int 5; int 1; &
store 255; load 255
int 7; store 255; load 255
int 7; int 8; stores; int 7; loads
int 256; itob; btoi; loads
int 256; itob; btoi; int 1; stores
int 0xffffffffffffffff; itob; btoi; loads
load 9
pushint 7; pushbytes 0x01; pop
pushints 1 2 3; +; -
pushints; int 1
pushbytess 0x01 0x02; ==
pushbytess; int 1
int 1; global OpcodeBudget; +
byte "aGVsbG8="; base64_decode StdEncoding
byte "aGVsbG8"; base64_decode StdEncoding
byte "aGVsbG8"; base64_decode URLEncoding
byte "aGVsbG8="; base64_decode URLEncoding
byte "-_-_"; base64_decode URLEncoding
byte "-_-_"; base64_decode StdEncoding
byte "+/+/"; base64_decode URLEncoding
byte "+/+/"; base64_decode StdEncoding
byte "aGVs\nbG8="; base64_decode StdEncoding
byte "aGVs\r\nbG8"; base64_decode URLEncoding
byte "aGVsbG9="; base64_decode StdEncoding
byte "aGVsbG9"; base64_decode URLEncoding
byte "a"; base64_decode StdEncoding
byte "a"; base64_decode URLEncoding
byte "===="; base64_decode StdEncoding
byte "=="; base64_decode URLEncoding
byte "aG=sbG8="; base64_decode StdEncoding
byte "aG==bG8="; base64_decode StdEncoding
byte "aG="; base64_decode StdEncoding
byte "aG=\n="; base64_decode StdEncoding
byte "aG==\n"; base64_decode StdEncoding
byte "aG== "; base64_decode StdEncoding
byte "a b"; base64_decode URLEncoding
byte ""; base64_decode URLEncoding
byte ""; base64_decode StdEncoding
byte "\n"; base64_decode StdEncoding
byte "{\"a\": 1}"; byte "a"; json_ref JSONUint64
byte "{\"a\": 1}"; byte "b"; json_ref JSONUint64
byte "{\"a\": \"x\"}"; byte "a"; json_ref JSONString
byte "{\"a\": {\"b\":1}}"; byte "a"; json_ref JSONObject
byte ""; sha256
byte "abc"; keccak256
byte "abc"; sha512_256
byte "abc"; sha3_256
byte "abc"; sha512
byte "abc"; sumhash512; len
byte ""; mimc BN254Mp110
int 31; bzero; mimc BN254Mp110
int 32; bzero; mimc BN254Mp110
int 32; bzero; mimc BLS12_381Mp111
int 64; bzero; mimc BLS12_381Mp111
int 32; bzero; b~; mimc BN254Mp110
int 32; bzero; b~; mimc BLS12_381Mp111
int 1024; bzero; mimc BN254Mp110
byte 0x23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535; mimc BN254Mp110
byte 0x23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535; mimc BLS12_381Mp111
byte 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001; mimc BN254Mp110
byte 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000; mimc BN254Mp110
byte 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001; mimc BLS12_381Mp111
byte 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000; mimc BLS12_381Mp111
byte ""; poseidon2 BN254t2
int 31; bzero; poseidon2 BN254t2
int 32; bzero; poseidon2 BN254t2
int 64; bzero; poseidon2 BLS12_381t2
int 32; bzero; b~; poseidon2 BN254t2
int 32; bzero; b~; poseidon2 BLS12_381t2
`

// rawPrograms are bodies (no version byte) the assembler would not write:
// truncated immediates, bad varuints, constant blocks cut short, branches out
// of the program or into an instruction, unknown fields and opcodes.
const rawPrograms = `
8101420003818100 810142000480810061 810142000420810001 81014200052681000161 810142000483810001 81014200058281000161 81014206818100 8101420880810061 8101420820810001
20 2001 2002 200201 20ffffffffffffffffffff01 20ffffffffffffffffff02 2001ffffffffffffffffffff01 2001ff 20ffff7f 200022
26 2601 260102 26010261 26ff7f 2601ff 2601ffffffffffffffffffff01 260181800161 2601ffffffff0f61 26002828
80 8003 800261 80ff 80ffffffffffffffffffff01 81 81ff 81ffffffffffffffffffff01 81ffffffffffffffffff02 81ffffffffffffffffff01
82 8201 82010261 820102 8202016101 82ff 82ffffff7f 8200 830101 83 8301 8302ff01 83ffffffffffffffffffff01 8300
2001012242 200101224200 20010122420000 200101224240 20010122420001 2001012242ffff 2001012242fffd 20010122427fff 20010122428000 200101224201 20010122420280
20010122400002 20010122400001 2001012241 200101224100 2001012288 20010122880000 200101228800 2001012288fffc
2001012240ffffffffffffffffffff01 200101224280 200101224202 20010122427f 200101224201 20010122428001 2001012242808080808080808080 2001012242ffffffffffffffffff01
260108f000000000000000 5703 2601022233 28570302 260102223328570302 31 33 3300 36 3600 37 3700 370000 38 39 c0 c1 c100 c2 32 2d 21 27 2c 2101 2701 317f 32ff 3300ff 36ff00 361a 2001012238ff 200101223901 200101223900
34 35 4b 45 46 47 4e 4f 200101224b 200101224501 2001012246 2001012247 200101224e 200101224f
51 5100 57 5700 5c 5e 5e00 5f 2601016128 26010161285101 2601016128570100 26010161285e02 26010161285e07 260101612828 2601016128285f03 2601016128285fff
8a 8a01 8b 8c 8d 8d01 8d0100 8d010000 8e 8e01 8e0100 20010122 8d8d 200101228d01 200101228d0100 200101228d010000 200101228d010001 200101228dff 200101228e010000 200101228d020000ffff 200101228d01fffb 200101228d017f 200101228d0101
d0 d0ff d1 d1ff 20010122d1ff d4 d400 d401 d40a d4ff e0 e1 e2 e3 e4 e5 e6 e7 e8 e0ff 26010161 28 28e4ff 28e6ff 28e7ff 28e5ff 2601016128e4ff 2601016128e6ff 2601016128e7ff 2601016128e5ff 260101612828e0ff 260101612828e1ff 260101612828e2ff 260101612828e3ff
05 06 07 05ff 06ff 07ff 85 85ff 2601016128282885ff 2601016128282805ff 2601016128282828280503 2601016128060a 26010161280601 26010161280600 26010128 000000
2601016128282828e8ff 2601016128282828e800 2601016128282828e801 2601016128282885 260101612828288500 260101612828288501 2601016128282804 2601016128282884 2601016128282828280500 2601016128282828280501 26010161282828d000 26010161282828d0ff
26010161200101222828280700 260101612001012822282807ff 26010161200101282228280701 26010161200101282228280700
2001022222222222 2001012243 2001002243 2601016128 43 2001012248 20010122222243 0e0e 140102 9f a8 ff f0 fe b0 b1 d3 90 77
`

// edgeSignatures are message, public key and signature of go's
// `tamingEdDSAsTestVectors` (crypto/gobatchverifier_test.go): keys and Rs of
// small or mixed order and in non-canonical encodings.
var edgeSignatures = [][3]string{
	{"8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a0000000000000000000000000000000000000000000000000000000000000000"},
	{"9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04"},
	{"aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab", "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e"},
	{"9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79", "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d", "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009"},
	{"e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c", "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d", "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed5125ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09"},
	{"e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c", "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d", "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405"},
	{"85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40", "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623", "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514"},
	{"85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40", "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623", "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa19427e71f98a4734e74f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c2"},
	{"9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41", "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f"},
	{"9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41", "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908"},
	{"e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04"},
	{"39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04"},
}

// smallOrderPoints are the encodings, canonical or not, of the points of small
// order, of go's `ed25519consensusCases`.
var smallOrderPoints = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	"0100000000000000000000000000000000000000000000000000000000000080",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
}
