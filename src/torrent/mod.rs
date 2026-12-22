//! `.torrent` metainfo files (BEP 3), including tracker tiers and web seeds.
//!
//! Unlike a magnet link, a torrent file carries the top-level metadata that
//! web seeds (BEP 19), multitracker lists (BEP 12) and Merkle piece layers
//! (BEP 30) live in.

mod hints;
mod matching;
mod parse;
mod signature;
mod types;

pub use matching::{
    match_file, match_local_data, FileMatch, LocalDataMatch, LocalFile, LocalTorrent, NeededFile,
};
pub use parse::parse;
pub use types::{TorrentError, TorrentFile, TorrentSignature};

#[cfg(test)]
mod tests;
