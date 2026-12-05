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

pub mod auto;
pub mod checkpoint;
pub(crate) mod element_sort;
pub mod fsutil;
pub mod importer;
pub mod msgp_compat;
pub mod parser;
pub mod state_keys;
pub mod stream;
pub mod types;
pub mod verify;
pub mod writer;

pub use auto::{
    calculate_catchpoint_rounds, calculate_first_stage_rounds, catchpoint_filename,
    first_stage_data_path, first_stage_info_path, prune_catchpoint_files, prune_first_stages,
    read_first_stage, write_first_stage, AutoCatchpointConfig,
};
pub use fsutil::{is_empty, move_file};
pub use importer::{
    import_catchpoint_file, import_catchpoint_file_with_cancel,
    import_catchpoint_file_with_cutover_hook, import_catchpoint_file_with_progress,
    CatchpointImporter, CutoverBackup, CutoverHook, ImportProgressUpdate, ImportResult,
    ImportStats,
};
pub use parser::{CatchpointEntry, CatchpointReader, CatchpointReaderFile};
pub use stream::{get_catchpoint_stream, make_catchpoint_file_path, CatchpointStream};
pub use types::{
    AccountTotals, AlgoCount, BalanceRecordV6, CatchpointBaseAccountData,
    CatchpointBaseOnlineAccountData, CatchpointError, CatchpointFileHeader, CatchpointLabel,
    CatchpointOnlineRoundParamsData, CatchpointResourcesData, CatchpointSnapshotChunkV6,
    KVRecordV6, OnlineAccountRecordV6, OnlineRoundParamsRecordV6, CATCHPOINT_FILE_VERSION_V5,
    CATCHPOINT_FILE_VERSION_V6, CATCHPOINT_FILE_VERSION_V7, CATCHPOINT_FILE_VERSION_V8,
};
pub use verify::{
    build_sp_verification_blob, download_lookback_blocks, download_lookback_blocks_with_lookback,
    hash_sp_verification_blob, parse_catchpoint_label, reconstruct_lease_table,
    validate_post_import, verify_catchpoint, CatchpointVerifyResult, ValidationWarning,
    DEFAULT_CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS, MAX_TXN_LIFE,
};
pub use writer::{
    export_catchpoint_file, export_catchpoint_first_stage, finish_catchpoint_file,
    select_catchpoint_file_version, CatchpointFirstStage, ExportOptions, ExportResult,
    BALANCES_PER_CATCHPOINT_FILE_CHUNK, DEFAULT_MAX_BAL_LOOKBACK,
    RESOURCES_PER_CATCHPOINT_FILE_CHUNK,
};
