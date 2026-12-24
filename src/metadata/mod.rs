//! Metadata exchange with peers (BEP 9) and torrent info parsing.
//!
//! A magnet link only carries the info hash, so the torrent's info
//! dictionary has to be fetched from peers using the `ut_metadata`
//! extension before any pieces can be downloaded.

mod exchange;
mod info;
mod merkle;
mod types;

pub use exchange::{fetch, fetch_v2, MAX_METADATA_SIZE, METADATA_PIECE_SIZE};
pub use info::{
    parse_info, parse_info_v2, parse_info_v2_with_layers, parse_info_with_leaves, private_flag,
    root_hash, MAX_PIECE_COUNT, MAX_PIECE_LENGTH,
};
pub use merkle::{
    merkle_proof_v2, merkle_root, merkle_root_v2, sha256, v2_piece_hash, verify_merkle_path,
    verify_merkle_proof_v2, V2_BLOCK_SIZE,
};
pub use types::{FileEntry, FileSelection, MetadataError, TorrentInfo, V2FileEntry, V2Info};

#[cfg(test)]
mod tests;
