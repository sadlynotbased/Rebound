//! Rebound: a BitTorrent client built on the Rust standard library alone.
//!
//! The crate is split into small, single-purpose modules:
//!
//! - [`bencode`]: BEP 3 bencode encoder/decoder.
//! - [`bitfield`]: piece bitfields.
//! - [`cli`]: command-line parsing.
//! - [`download`]: orchestration (trackers, metadata, pieces).
//! - [`feed`]: torrent update feeds (BEP 39).
//! - [`local_tracker`]: local tracker discovery with mDNS/DNS-SD (BEP 22).
//! - [`magnet`]: magnet URI parsing.
//! - [`metadata`]: metadata exchange (BEP 9) and torrent info parsing.
//! - [`peer`]: peer wire protocol (handshake, messages, extensions).
//! - [`sha1`]: SHA-1, used for piece and metadata verification.
//! - [`storage`]: writing downloaded pieces to disk.
//! - [`tracker`]: HTTP and UDP tracker announces.
//! - [`ui`]: terminal output for a download run (banner, spinners, bar).
//! - [`util`]: percent encoding and randomness helpers.
//! - [`zeroconf`]: local peer discovery with mDNS/DNS-SD (BEP 26).

pub mod bencode;
pub mod bitfield;
pub mod choke;
pub mod cli;
pub mod dht;
pub mod download;
pub mod feed;
pub mod local_tracker;
pub mod lsd;
pub mod magnet;
pub mod meta;
pub mod metadata;
pub mod peer;
pub mod resources;
pub mod sha1;
pub mod storage;
pub mod torrent;
pub mod tracker;
pub mod ui;
pub mod util;
pub mod zeroconf;
