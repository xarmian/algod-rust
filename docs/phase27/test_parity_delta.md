# Test-parity delta: go-algorand `v5.1.1-stable` → `v5.1.2-stable`

_Generated 2026-12-20 by `scripts/phase17_parity_delta.py report`._

| metric | count |
|---|---:|
| Go tests in `v5.1.1-stable` | 3397 |
| Go tests in `v5.1.2-stable` | 3463 |
| added | 66 |
| removed | 0 |
| moved (file rename, same name) | 14 |
| body changed (existing rows to re-verify) | 93 |

## Added in `v5.1.2-stable` (66)

Each needs a new row in the listed `parity_<area>.md` with an honest status. A `missing-test`/`not-implemented`/`partial` classification is a sub-issue of the upgrade epic, not a resting state.

| go-algorand test | package | area file |
|---|---|---|
| [TestCryptoVerifierBundleDoesNotStarveVotes](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/cryptoVerifier_test.go#L703) | `agreement` | `parity_agreement.md` |
| [TestCryptoVerifierQuitWhileFeedingBundle](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/cryptoVerifier_test.go#L773) | `agreement` | `parity_agreement.md` |
| [TestDemuxQuitWaitsForTokenizers](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/demux_test.go#L826) | `agreement` | `parity_agreement.md` |
| [TestPseudonodeVotesDroppedAfterFailedCheckpoint](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/pseudonode_test.go#L476) | `agreement` | `parity_agreement.md` |
| [TestRestoredPayloadsAreRequestedOrHeld](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/restoreValidation_test.go#L190) | `agreement` | `parity_agreement.md` |
| [TestAgreementPersistenceFailureUnselectedNode](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/service_test.go#L2607) | `agreement` | `parity_agreement.md` |
| [TestAgreementServiceRestoreSeedsPersistedState](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/service_test.go#L2761) | `agreement` | `parity_agreement.md` |
| [TestRestartKeepsCrashState](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/service_test.go#L2815) | `agreement` | `parity_agreement.md` |
| [TestServiceShutdownWithUndeliveredVoteResults](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/shutdown_test.go#L93) | `agreement` | `parity_agreement.md` |
| [TestVerifiersQuitWithUndeliveredVoteResults](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/shutdown_test.go#L183) | `agreement` | `parity_agreement.md` |
| [TestAsyncVoteVerifierAbandon](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/shutdown_test.go#L291) | `agreement` | `parity_agreement.md` |
| [TestCryptoVerifierQuitCancelsPayloadValidation](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/shutdown_test.go#L350) | `agreement` | `parity_agreement.md` |
| [TestCryptoVerifierQuitStopsBundleEnqueue](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/shutdown_test.go#L396) | `agreement` | `parity_agreement.md` |
| [TestSaltedSignEd25519SignsFromSeed](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L562) | `cmd/algokey` | `parity_tools_cmd.md` |
| [TestSaltedSignMLDSAIsHedged](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L977) | `cmd/algokey` | `parity_tools_cmd.md` |
| [TestSigSchemeVerifierMLDSA](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/mldsa_test.go#L57) | `crypto` | `parity_crypto.md` |
| [TestMLDSAKnownAnswer](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/mldsa_test.go#L125) | `crypto` | `parity_crypto.md` |
| [TestSigCacheEvictsOldest](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/sigcache_test.go#L30) | `crypto/stateproof` | `parity_crypto.md` |
| [TestVerifySignatureRemembersOnlySuccess](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/sigcache_test.go#L53) | `crypto/stateproof` | `parity_crypto.md` |
| [TestVerifyDoesNotRememberUnknownKeys](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/sigcache_test.go#L93) | `crypto/stateproof` | `parity_crypto.md` |
| [TestVerifyUsesSignaturesVerifiedByProver](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/sigcache_test.go#L122) | `crypto/stateproof` | `parity_crypto.md` |
| [TestVerifyParticipantsBeforeSignatures](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/verifier_test.go#L135) | `crypto/stateproof` | `parity_crypto.md` |
| [TestParticipation_RegisterActiveDoesNotWaitForWriteQueue](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/account/participationRegistry_test.go#L393) | `data/account` | `parity_data_misc.md` |
| [TestDeleteStateProofKeysDoesNotHoldCacheLockWhenWriteQueueIsFull](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/account/participationRegistry_test.go#L1116) | `data/account` | `parity_data_misc.md` |
| [TestParticipationWriteQueueFull](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/account/participationRegistry_test.go#L1185) | `data/account` | `parity_data_misc.md` |
| [TestParticipationFlushWaitsForProducer](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/account/participationRegistry_test.go#L1337) | `data/account` | `parity_data_misc.md` |
| [TestRecomputeReplayNeedsVerify](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/pools/transactionPool_test.go#L1930) | `data/pools` | `parity_data_misc.md` |
| [TestRecomputeBlockEvaluatorOvertaken](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/pools/transactionPool_test.go#L2011) | `data/pools` | `parity_data_misc.md` |
| [TestAppCallPoolReserve](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/pools/transactionPool_test.go#L2126) | `data/pools` | `parity_data_misc.md` |
| [TestRecomputeDeferredVerifiedAfterHeaderChange](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/pools/transactionPool_test.go#L2173) | `data/pools` | `parity_data_misc.md` |
| [TestTxHandlerAppLimiterP2PBacklogThreshold](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txHandler_test.go#L3489) | `data` | `parity_data_misc.md` |
| [TestTxgroupToSenderKeys](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txP2PBridgeLimiter_test.go#L66) | `data` | `parity_data_misc.md` |
| [TestTxHandlerP2PRelayAllowedCounts](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txP2PBridgeLimiter_test.go#L105) | `data` | `parity_data_misc.md` |
| [TestP2PBridgeLimiterSenderFirst](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txP2PBridgeLimiter_test.go#L145) | `data` | `parity_data_misc.md` |
| [TestCompactDeltasAllocation](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/ledger/acctdeltas_test.go#L4703) | `ledger` | `parity_ledger_core.md` |
| [TestPrioResponseReplay](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/netprio_replay_test.go#L195) | `network` | `parity_network.md` |
| [TestPrioResponseHandlerFirstResponseOnly](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/netprio_test.go#L111) | `network` | `parity_network.md` |
| [TestCapabilities_PeersForCapabilityFiltersAddrs](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/capabilities_test.go#L378) | `network/p2p` | `parity_network.md` |
| [TestFilterAddrs](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L134) | `network/p2p/dht` | `parity_network.md` |
| [TestDHTProviderAddrsFiltered](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L179) | `network/p2p/dht` | `parity_network.md` |
| [TestFilterProviderAddrs](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L245) | `network/p2p/dht` | `parity_network.md` |
| [TestDHTProviderNamespaces](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L267) | `network/p2p/dht` | `parity_network.md` |
| [TestStream_OneSetupPerPeer](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_onesetup_test.go#L39) | `network/p2p` | `parity_network.md` |
| [TestStream_KeepsOwnStreamOnDialedConn](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_onesetup_test.go#L125) | `network/p2p` | `parity_network.md` |
| [TestStream_UnprotectHoldsStreamsLock](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_stale_test.go#L839) | `network/p2p` | `parity_network.md` |
| [TestStream_DialAttemptProtection](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_stale_test.go#L876) | `network/p2p` | `parity_network.md` |
| [TestStream_DisconnectedUnprotectsWithoutOutgoingConn](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_stale_test.go#L915) | `network/p2p` | `parity_network.md` |
| [TestStream_HandleConnectedOpensOnItsConn](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_test.go#L349) | `network/p2p` | `parity_network.md` |
| [TestNewStreamOnConn](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_test.go#L387) | `network/p2p` | `parity_network.md` |
| [TestP2PRemovePeerKeepsOpenPeer](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2pNetwork_test.go#L502) | `network` | `parity_network.md` |
| [TestP2PIsUnlistedPeer](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2pNetwork_test.go#L2175) | `network` | `parity_network.md` |
| [TestRequestTrackerOpenConnections](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/requestTracker_test.go#L323) | `network` | `parity_network.md` |
| [TestPruneAcceptedConnections](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/requestTracker_test.go#L431) | `network` | `parity_network.md` |
| [TestRespondSendQueueFull](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L4814) | `network` | `parity_network.md` |
| [TestRespondAfterClose](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L4850) | `network` | `parity_network.md` |
| [TestHTTPRequestBodyReadTimeout](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L5381) | `network` | `parity_network.md` |
| [TestIncomingConnectionLimitsCountPending](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L5412) | `network` | `parity_network.md` |
| [TestWsPeerMessageOfInterestFilter](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsPeer_test.go#L373) | `network` | `parity_network.md` |
| [TestCatchupReqsServesHostsInTurn](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/rpcs/blockService_test.go#L426) | `rpcs` | `parity_daemon_node.md` |
| [TestHTTPBlockMemoryPerHost](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/rpcs/blockService_test.go#L457) | `rpcs` | `parity_daemon_node.md` |
| [TestCatchpointWriter](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/rpcs/ledgerService_test.go#L277) | `rpcs` | `parity_daemon_node.md` |
| [TestLedgerServiceWriteDeadline](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/rpcs/ledgerService_test.go#L321) | `rpcs` | `parity_daemon_node.md` |
| [TestLogFilterScannerError](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/tools/debug/logfilter/main_test.go#L67) | `tools/debug/logfilter` | `parity_tools_cmd.md` |
| [TestIsEmptyWalkErrors](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/util/io_empty_test.go#L27) | `util` | `parity_util.md` |
| [TestOpenReservationWithoutSharedCapacity](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/util/rateLimit_test.go#L322) | `util` | `parity_util.md` |
| [TestOpenReservationMovesFreeCapacity](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/util/rateLimit_test.go#L371) | `util` | `parity_util.md` |

## Removed in `v5.1.2-stable` (0)

Delete each row (the go test no longer exists at the pin). If the matched Rust test proved behavior go-algorand deliberately dropped, that is an upstream behavior change — make sure a Stage 2/3 issue covers it.

_none_

## Moved (14)

`repin` rewrites these links automatically; listed for the record.

| test | OLD file | NEW file |
|---|---|---|
| `TestMarshalUnmarshalMultisigSig` | `crypto/msgp_gen_test.go` | `data/transactions/msgp_gen_test.go` |
| `TestMarshalUnmarshalMultisigSubsig` | `crypto/msgp_gen_test.go` | `data/transactions/msgp_gen_test.go` |
| `TestRandomizedEncodingMultisigSig` | `crypto/msgp_gen_test.go` | `data/transactions/msgp_gen_test.go` |
| `TestRandomizedEncodingMultisigSubsig` | `crypto/msgp_gen_test.go` | `data/transactions/msgp_gen_test.go` |
| `TestEmptyMultisig` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestIncorrectAddrresInMultisig` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestMoreThanMaxSigsInMultisig` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestMultisig` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestMultisigAddAndMerge` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestMultisigAddr` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestMultisigLessThanTrashold` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestOneSignatureIsEmpty` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestOneSignatureIsInvalid` | `crypto/multisig_test.go` | `data/transactions/multisig_test.go` |
| `TestMLDSAFIPS140v1` | `data/transactions/logic/crypto_test.go` | `crypto/mldsa_test.go` |

## Body changed — re-verify the mapped Rust test(s) (93)

For each: read `git -C ../go-algorand diff OLD NEW -- <file>` around the function. If go-algorand added/changed an assertion, the mapped Rust test must gain the same assertion (or the row honestly drops to `partial` and becomes a sub-issue). Update the row's notes with what was re-checked.

| go-algorand test | current status | row |
|---|---|---|
| [TestCryptoVerifierFutureBundleVerification](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/cryptoVerifier_test.go#L545) | matched-many:1 | `docs/phase17/parity_agreement.md:44` |
| [TestDemuxTokenizerRejectsStepAboveDown](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/demux_test.go#L739) | matched-1:many | `docs/phase17/parity_agreement.md:365` |
| [TestPseudonodeLoadingOfParticipationKeys](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/pseudonode_test.go#L400) | matched-1:1 | `docs/phase17/parity_agreement.md:264` |
| [TestAgreementCertificateDoesNotStallSingleRelay](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/service_test.go#L2480) | matched-1:1 | `docs/phase17/parity_agreement.md:292` |
| [TestAgreementServiceStartDeadline](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/agreement/service_test.go#L2707) | matched-1:1 | `docs/phase17/parity_agreement.md:293` |
| [TestFormatSigScheme](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L281) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:177` |
| [TestParseSigSchemeAcceptsLongName](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L238) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:176` |
| [TestSaltedCheckAddress](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L960) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:201` |
| [TestSaltedGenerateUsesMnemonicSizedEntropy](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L111) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:173` |
| [TestSaltedPrivateKeyFileStoresKeysNotEntropy](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L294) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:178` |
| [TestSaltedSignProducesVerifiableSaltedKeySig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L501) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:188` |
| [TestSigSchemeRegistriesConsistent](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/algokey/salted_test.go#L209) | matched-1:1 | `docs/phase17/parity_tools_cmd.md:174` |
| [TestInspect](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/cmd/goal/inspect_test.go#L31) | matched-1:many | `docs/phase17/parity_tools_cmd.md:34` |
| [TestMarshalUnmarshalSignature](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/merklesignature/msgp_gen_test.go#L196) | matched-1:many | `docs/phase17/parity_crypto.md:178` |
| [TestRandomizedEncodingSignature](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/merklesignature/msgp_gen_test.go#L216) | matched-1:1 | `docs/phase17/parity_crypto.md:179` |
| [TestMLDSAFIPS140v1](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/mldsa_test.go#L169) | _no row_ | _no row_ |
| [TestRandomizedEncodingMasterDerivationKey](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/msgp_gen_test.go#L697) | out-of-scope | `docs/phase17/parity_crypto.md:41` |
| [TestMarshalUnmarshalsigslotCommit](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/msgp_gen_test.go#L314) | matched-1:1 | `docs/phase17/parity_crypto.md:241` |
| [TestRandomizedEncodingsigslotCommit](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/msgp_gen_test.go#L334) | matched-1:1 | `docs/phase17/parity_crypto.md:242` |
| [TestVerifyBadSignature](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/crypto/stateproof/verifier_test.go#L105) | matched-1:1 | `docs/phase17/parity_crypto.md:258` |
| [TestPendingTransactionsByAddress](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/daemon/algod/api/server/v2/test/handlers_test.go#L1119) | matched-1:1 | `docs/phase17/parity_daemon_node.md:49` |
| [TestPostSimulateTransactionPlaceholderSaltedKeySignatureValidation](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/daemon/algod/api/server/v2/test/handlers_test.go#L1661) | matched-1:many | `docs/phase17/parity_daemon_node.md:198` |
| [TestPostTransactionAsyncOffCurveAuthorizers](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/daemon/algod/api/server/v2/test/handlers_test.go#L1503) | matched-1:1 | `docs/phase17/parity_daemon_node.md:197` |
| [TestPostTransactionOffCurveAuthorizers](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/daemon/algod/api/server/v2/test/handlers_test.go#L1295) | matched-1:1 | `docs/phase17/parity_daemon_node.md:196` |
| [TestMultisigSignProgramHandler](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/daemon/kmd/api/v1/handlers_test.go#L673) | matched-1:many | `docs/phase17/parity_daemon_node.md:232` |
| [TestMultisigSignTransactionHandler](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/daemon/kmd/api/v1/handlers_test.go#L627) | matched-1:many | `docs/phase17/parity_daemon_node.md:231` |
| [TestParticipation_Register](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/account/participationRegistry_test.go#L353) | matched-1:1 | `docs/phase17/parity_data_misc.md:16` |
| [TestCanonicalAddressSalt](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/basics/salted_address_test.go#L295) | matched-1:1 | `docs/phase17/parity_data_misc.md:305` |
| [TestSaltedAddressPreimage](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/basics/salted_address_test.go#L59) | matched-1:1 | `docs/phase17/parity_data_misc.md:303` |
| [TestRememberTxnDeadError](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/pools/transactionPool_test.go#L1865) | matched-1:1 | `docs/phase17/parity_data_misc.md:243` |
| [TestTransactionPool_CurrentFeePerByte](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/pools/transactionPool_test.go#L877) | matched-1:1 | `docs/phase17/parity_data_misc.md:235` |
| [TestMLDSAVerifyVectors](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/logic/crypto_test.go#L1458) | matched-1:1 | `docs/phase17/parity_txn_logic.md:480` |
| [TestAppErrorDetails](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/logic/evalStateful_test.go#L929) | out-of-scope | `docs/phase17/parity_txn_logic.md:235` |
| [TestLogicSigBlankAndHasProgram](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/logicsig_test.go#L31) | matched-1:many | `docs/phase17/parity_txn_core.md:28` |
| [TestMarshalUnmarshalMultisigSig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/msgp_gen_test.go#L854) | _no row_ | _no row_ |
| [TestMarshalUnmarshalMultisigSubsig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/msgp_gen_test.go#L912) | _no row_ | _no row_ |
| [TestRandomizedEncodingMultisigSig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/msgp_gen_test.go#L874) | _no row_ | _no row_ |
| [TestRandomizedEncodingMultisigSubsig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/msgp_gen_test.go#L933) | _no row_ | _no row_ |
| [TestEmptyMultisig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L242) | _no row_ | _no row_ |
| [TestIncorrectAddrresInMultisig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L266) | _no row_ | _no row_ |
| [TestMoreThanMaxSigsInMultisig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L293) | _no row_ | _no row_ |
| [TestMultisig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L88) | _no row_ | _no row_ |
| [TestMultisigAddAndMerge](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L163) | _no row_ | _no row_ |
| [TestMultisigAddr](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L50) | _no row_ | _no row_ |
| [TestMultisigLessThanTrashold](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L408) | _no row_ | _no row_ |
| [TestOneSignatureIsEmpty](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L329) | _no row_ | _no row_ |
| [TestOneSignatureIsInvalid](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/multisig_test.go#L368) | _no row_ | _no row_ |
| [TestSignedTxnFeeFactorSaltedKeySignatureContribution](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/signedtxn_test.go#L121) | matched-1:1 | `docs/phase17/parity_txn_core.md:178` |
| [TestSignedTxnHasSignature](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/signedtxn_test.go#L94) | matched-1:many | `docs/phase17/parity_txn_core.md:81` |
| [TestSaltedKeySigDecodeBoundsFeedSignedTxnMaxSize](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/sksig_test.go#L229) | matched-1:many | `docs/phase17/parity_txn_core.md:184` |
| [TestProcessBatchSkippedGroupDoesNotMisattributeSigs](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txnBatch_test.go#L1065) | out-of-scope | `docs/phase17/parity_txn_core.md:118` |
| [TestBigLogicSigProgramSize](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L2161) | matched-1:1 | `docs/phase17/parity_txn_core.md:136` |
| [TestLogicSigMsigBothFlags](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L2594) | matched-1:1 | `docs/phase17/parity_txn_core.md:137` |
| [TestTxnGroupCacheUpdateLogicWithMultiSig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L1876) | matched-1:1 | `docs/phase17/parity_txn_core.md:134` |
| [TestTxnGroupMixedSignatures](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L1467) | matched-1:many | `docs/phase17/parity_txn_core.md:127` |
| [TestTxnGroupSaltedKeySigMixedSignatures](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L1605) | matched-1:1 | `docs/phase17/parity_txn_core.md:223` |
| [TestTxnValidationEmptySig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L987) | matched-1:1 | `docs/phase17/parity_txn_core.md:121` |
| [TestTxnValidationSaltedKeySigDelegatedLogicSigRejectsInvalidProof](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L852) | matched-1:1 | `docs/phase17/parity_txn_core.md:221` |
| [TestTxnValidationSaltedKeySigSchemeBoundary](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/txn_test.go#L511) | matched-1:1 | `docs/phase17/parity_txn_core.md:212` |
| [TestAddingToCacheBlankMsigNilVsEmpty](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/transactions/verify/verifiedTxnCache_test.go#L579) | matched-1:1 | `docs/phase17/parity_txn_core.md:231` |
| [TestCheckCanonicalEncoding](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txHandler_test.go#L690) | matched-1:many | `docs/phase17/parity_data_misc.md:315` |
| [TestTxHandlerAppLimiter_NotPenalizeOutgoing](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txHandler_test.go#L3391) | out-of-scope | `docs/phase17/parity_data_misc.md:274` |
| [TestTxHandlerIncomingTxHandleDrops](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/data/txHandler_test.go#L1328) | matched-1:many | `docs/phase17/parity_data_misc.md:260` |
| [TestLookupApplicationResourcesEmptyPageDoesNotError](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/ledger/acctdeltas_test.go#L4652) | matched-1:1 | `docs/phase17/parity_ledger_core.md:385` |
| [TestCapabilities_NoPeers](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/capabilities_test.go#L327) | matched-1:1 | `docs/phase17/parity_network.md:71` |
| [TestDHTBasic](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L39) | matched-1:1 | `docs/phase17/parity_network.md:72` |
| [TestDHTBasicAlgodev](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L118) | out-of-scope | `docs/phase17/parity_network.md:75` |
| [TestDHTModeDefaults](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L82) | matched-1:many | `docs/phase17/parity_network.md:74` |
| [TestMakeDHTWithModes](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/dht/dht_test.go#L56) | matched-1:many | `docs/phase17/parity_network.md:73` |
| [TestP2PPubSubOptions](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/p2p_test.go#L276) | out-of-scope | `docs/phase17/parity_network.md:86` |
| [TestStream_ConcurrentBadAttemptsUnprotectOnce](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_stale_test.go#L768) | matched-1:1 | `docs/phase17/parity_network.md:122` |
| [TestStream_CloseTimeout](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_test.go#L279) | out-of-scope | `docs/phase17/parity_network.md:298` |
| [TestStream_CloseWaitsForHandlers](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2p/streams_test.go#L196) | out-of-scope | `docs/phase17/parity_network.md:297` |
| [TestP2PPeerRoutingAddr](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2pNetwork_test.go#L2118) | matched-1:many | `docs/phase17/parity_network.md:302` |
| [TestP2PRemovePeerHoldsLockAcrossUnprotect](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/p2pNetwork_test.go#L425) | out-of-scope | `docs/phase17/parity_network.md:131` |
| [TestGetForwardedConnectionAddress](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/requestTracker_test.go#L223) | matched-1:many | `docs/phase17/parity_network.md:170` |
| [TestSendMessageCallbackDrain](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L4776) | matched-1:many | `docs/phase17/parity_network.md:253` |
| [TestWebsocketNetworkHTTPClient](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L4953) | out-of-scope | `docs/phase17/parity_network.md:256` |
| [TestWebsocketPeerSweep](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsNetwork_test.go#L5316) | matched-1:many | `docs/phase17/parity_network.md:305` |
| [TestWsPeerIPAddr](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/network/wsPeer_test.go#L320) | matched-1:many | `docs/phase17/parity_network.md:267` |
| [TestMaxSizesCorrect](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/node/node_test.go#L841) | matched-1:1 | `docs/phase17/parity_daemon_node.md:115` |
| [TestSigSchemes](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/protocol/sig_scheme_test.go#L27) | matched-1:1 | `docs/phase17/parity_config_proto_sp.md:262` |
| [TestWsBlockLimiting](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/rpcs/blockService_test.go#L364) | matched-1:1 | `docs/phase17/parity_daemon_node.md:127` |
| [TestLedgerServiceP2P](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/rpcs/ledgerService_test.go#L239) | matched-1:1 | `docs/phase17/parity_daemon_node.md:132` |
| [TestPendingSigDB](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/stateproof/db_test.go#L95) | matched-1:many | `docs/phase17/parity_config_proto_sp.md:76` |
| [TestBasicMultisig](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/test/e2e-go/features/multisig/multisig_test.go#L35) | matched-1:many | `docs/phase17/parity_e2e.md:58` |
| [TestDuplicateKeys](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/test/e2e-go/features/multisig/multisig_test.go#L169) | matched-1:1 | `docs/phase17/parity_e2e.md:61` |
| [TestMultisigSign](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/test/e2e-go/kmd/e2e_kmd_wallet_multisig_test.go#L165) | matched-1:1 | `docs/phase17/parity_e2e.md:144` |
| [TestMultisigSignProgram](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/test/e2e-go/kmd/e2e_kmd_wallet_multisig_test.go#L384) | matched-1:1 | `docs/phase17/parity_e2e.md:147` |
| [TestMultisigSignWithSigner](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/test/e2e-go/kmd/e2e_kmd_wallet_multisig_test.go#L241) | matched-1:1 | `docs/phase17/parity_e2e.md:145` |
| [TestMultisigSignWithWrongSigner](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/test/e2e-go/kmd/e2e_kmd_wallet_multisig_test.go#L324) | matched-1:many | `docs/phase17/parity_e2e.md:146` |
| [TestLogFilterExamples](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/tools/debug/logfilter/main_test.go#L32) | out-of-scope | `docs/phase17/parity_tools_cmd.md:90` |
| [TestREDCongestionManagerStopStart](https://github.com/algorand/go-algorand/blob/v5.1.2-stable/util/rateLimit_test.go#L288) | matched-1:1 | `docs/phase17/parity_util.md:102` |

