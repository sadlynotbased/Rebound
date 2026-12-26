//! End-to-end download orchestration: announce, fetch metadata, get pieces.

use crate::bencode;
use crate::bitfield::Bitfield;
use crate::choke::ChokeManager;
use crate::dht;
use crate::local_tracker;
use crate::lsd;
use crate::magnet::Magnet;
use crate::metadata::{self, TorrentInfo, V2Info};
use crate::peer::{self, extension, handshake, mse, pex, utp, wire, PeerStream};
use crate::resources;
use crate::sha1;
use crate::storage::Storage;
use crate::torrent::TorrentFile;
use crate::tracker::{self, AnnounceRequest, Event};
use crate::ui;
use crate::util;
use crate::zeroconf;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

mod claim;
mod connection;
mod diagnostics;
mod engine;
mod holepunch;
mod lan;
mod listener;
mod options;
mod pool;
mod protocol;
mod session;
mod shared;
mod source;
mod speed;
mod superseed;
mod upload;
mod v2;
mod verify;
mod wanted;
mod webseed;
mod workers;

use claim::*;
use connection::*;
use diagnostics::*;
use engine::*;
use holepunch::*;
use lan::*;
use listener::*;
use pool::*;
use protocol::*;
use session::*;
use shared::*;
use source::*;
use speed::*;
use superseed::*;
use upload::*;
use v2::*;
use verify::*;
use wanted::*;
use webseed::*;
use workers::*;

pub use options::{DownloadError, Options};
pub use source::{run, run_torrent};

#[cfg(test)]
mod tests;

/// Whether `REB_DEBUG` is set: endgame and stall diagnostics stay silent
/// unless the user asks for them.
pub(super) fn debug_enabled() -> bool {
    std::env::var_os("REB_DEBUG").is_some()
}
