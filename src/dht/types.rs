//! Core DHT types, constants and error definitions.

use crate::bencode::Value;
use crate::sha1;

use super::helpers::mutable_signing_buffer;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// Nodes kept per lookup / returned per response.
pub(super) const K: usize = 8;
/// Candidates fetched per refill of the lookup window.
pub(super) const ALPHA: usize = 5;
/// Outstanding queries a lookup keeps in flight.
///
/// This is the fan-out of the pipelined lookup: as soon as a response (or an
/// expiry) frees a slot, the closest unqueried candidate fills it. A window
/// driven by responses paces the send rate at the network's own speed and
/// walks the DHT faster than fixed paced rounds, while staying far from a
/// burst that would trip remote rate limiters.
pub(super) const LOOKUP_CONCURRENCY: usize = 8;
/// Stop the lookup once we have this many peer addresses.
pub(super) const ENOUGH_PEERS: usize = 100;
/// Lookup rounds before giving up.
pub(super) const MAX_ROUNDS: usize = 8;
/// Default per-round timeout.
pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long announced peers are remembered by the responder.
pub(super) const STORED_PEER_TTL: Duration = Duration::from_secs(15 * 60);
/// Upper bound on the in-memory routing table.
pub(super) const MAX_NODES: usize = 500;
/// Size in bytes of a BEP 33 scrape bloom filter (m = 256 * 8 bits).
pub(super) const SCRAPE_BYTES: usize = 256;
/// Number of bits in a scrape bloom filter.
pub(super) const SCRAPE_BITS: u32 = (SCRAPE_BYTES * 8) as u32;
/// Hash functions per item in a scrape bloom filter (k).
pub(super) const SCRAPE_HASHES: f64 = 2.0;
/// Entry count after which the responder stops handing out announce tokens.
pub(super) const SCRAPE_LIMIT: usize = 6000;
/// How long the responder remembers stored BEP 44 items.
pub(super) const STORED_ITEM_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// Largest bencoded `v` the responder accepts, as BEP 44 advises.
pub(super) const MAX_ITEM_BYTES: usize = 1000;
/// Length of an Ed25519 public key in a mutable item.
pub(super) const MUTABLE_KEY_BYTES: usize = 32;
/// Length of an Ed25519 signature in a mutable item.
pub(super) const MUTABLE_SIGNATURE_BYTES: usize = 64;
/// Longest salt a mutable item may carry.
pub(super) const MAX_SALT_BYTES: usize = 64;
/// Most peer entries returned in one `get_peers` response.
///
/// A compact entry is 8 bencoded bytes for IPv4 (21 for IPv6), so this keeps
/// the datagram small enough to stay unfragmented and fit the 4096-byte
/// receive buffer most nodes use. The rest of a swarm's peers are discovered
/// from other nodes.
pub(super) const MAX_VALUES: usize = 100;
/// Most info hashes returned by one BEP 51 sample response.
///
/// Fifty hashes are 1000 bytes, leaving room in a UDP datagram for the node id,
/// `nodes` and `nodes6`.
pub(super) const MAX_SAMPLES: usize = 50;
/// Refresh interval advertised by the BEP 51 responder, in seconds.
///
/// BEP 51 permits 0 to 21600 seconds; five minutes keeps indexers from polling
/// a node constantly while staying far below the maximum.
pub(super) const SAMPLE_INTERVAL: u32 = 300;

pub(super) const DEFAULT_BOOTSTRAP: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];

/// Tuning for a DHT lookup.
#[derive(Debug, Clone)]
pub struct Config {
    /// `host:port` bootstrap nodes.
    pub bootstrap: Vec<String>,
    /// Per-round timeout for querying nodes.
    pub timeout: Duration,
    /// Port to announce for incoming connections; `0` disables announcing.
    pub announce_port: u16,
    /// Ask for BEP 33 scrape estimates too. Off by default: nodes may omit
    /// the peer list from scrape responses to keep packets small.
    pub scrape: bool,
    /// Our public address, when a tracker reported it (BEP 24).
    ///
    /// Set this from [`crate::tracker::AnnounceResponse::external_ip`] so the
    /// node id can be derived for that address and satisfy BEP 42. `None`
    /// keeps a random id, which still works but cannot be verified by peers.
    pub external_ip: Option<IpAddr>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bootstrap: DEFAULT_BOOTSTRAP
                .iter()
                .map(|node| node.to_string())
                .collect(),
            timeout: DEFAULT_TIMEOUT,
            announce_port: 0,
            scrape: false,
            external_ip: None,
        }
    }
}

/// Swarm size estimates derived from BEP 33 scrape bloom filters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScrapeEstimate {
    /// Estimated number of seeders (from `BFsd`).
    pub seeders: u32,
    /// Estimated number of non-seeding peers (from `BFpe`).
    pub peers: u32,
}

/// A BEP 51 sample of the info hashes held by one node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SampleResult {
    /// Seconds before the node recomputes its sample set.
    pub interval: u32,
    /// Number of info hashes in the node's storage.
    pub total: u32,
    /// Sampled info hashes, each 20 bytes.
    pub samples: Vec<[u8; 20]>,
}

/// A signed BEP 44 mutable item, the kind BEP 46 publishes torrent updates with.
///
/// The item lives in the DHT under [`MutableItem::target`], the SHA-1 of the
/// public key and the optional salt. `value` is the payload carried as a
/// bencode byte string in the `v` field, and `signature` is the Ed25519
/// signature of [`MutableItem::signing_buffer`] by the matching private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutableItem {
    /// The 32-byte Ed25519 public key.
    pub key: [u8; 32],
    /// Optional salt separating several items published under one key.
    pub salt: Option<Vec<u8>>,
    /// Monotonically increasing sequence number.
    pub seq: i64,
    /// The payload stored as `v`.
    pub value: Vec<u8>,
    /// The 64-byte Ed25519 signature over the signing buffer.
    pub signature: [u8; 64],
}

impl MutableItem {
    /// The DHT target this item is stored under: `SHA-1(key || salt)`.
    pub fn target(&self) -> [u8; 20] {
        mutable_target(&self.key, self.salt.as_deref())
    }

    /// The exact buffer BEP 44 signs: optional salt, sequence number and value.
    ///
    /// A caller holding the private key signs this with Ed25519 and puts the
    /// result in [`MutableItem::signature`].
    pub fn signing_buffer(&self) -> Vec<u8> {
        mutable_signing_buffer(
            self.salt.as_deref().unwrap_or(&[]),
            self.seq,
            &Value::bytes(self.value.clone()),
        )
    }
}

/// The BEP 44 target of a mutable item: `SHA-1(public key || salt)`.
///
/// An absent salt and an empty salt are equivalent, as the spec says.
pub fn mutable_target(key: &[u8; 32], salt: Option<&[u8]>) -> [u8; 20] {
    let mut hasher = sha1::Sha1::new();
    hasher.update(key);
    if let Some(salt) = salt {
        hasher.update(salt);
    }
    hasher.finalize()
}

/// The result of a DHT lookup.
#[derive(Debug, Clone, Default)]
pub struct Lookup {
    pub peers: Vec<SocketAddr>,
    pub announced: bool,
    /// Best swarm estimates gathered from scrape responses, if any node
    /// answered with bloom filters.
    pub scrape: Option<ScrapeEstimate>,
}

#[derive(Debug)]
pub enum DhtError {
    Io(io::Error),
    NoBootstrap,
    /// A feed item is malformed: bad payload, negative sequence or huge salt.
    InvalidFeed,
    /// A topic message is malformed: negative sequence, huge salt or bad value.
    InvalidTopic,
}

impl fmt::Display for DhtError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DhtError::Io(error) => write!(formatter, "dht i/o error: {error}"),
            DhtError::NoBootstrap => write!(formatter, "dht bootstrap nodes did not resolve"),
            DhtError::InvalidFeed => {
                write!(formatter, "dht feed item is not a valid BEP 49 pointer")
            }
            DhtError::InvalidTopic => {
                write!(formatter, "dht topic item is not a valid BEP 50 message")
            }
        }
    }
}

impl std::error::Error for DhtError {}

impl From<io::Error> for DhtError {
    fn from(error: io::Error) -> Self {
        DhtError::Io(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Node {
    pub(super) id: [u8; 20],
    pub(super) address: SocketAddr,
}

/// A BEP 33 bloom filter over IP addresses.
pub(super) type Bloom = [u8; SCRAPE_BYTES];

/// One peer or seed announced to the responder.
#[derive(Debug, Clone)]
pub(super) struct StoredPeer {
    pub(super) address: SocketAddr,
    pub(super) seed: bool,
    pub(super) seen: Instant,
}

/// One BEP 44 item held by the responder.
#[derive(Debug, Clone)]
pub(super) struct StoredItem {
    pub(super) value: Value,
    /// Mutable metadata, present for BEP 44 mutable items.
    pub(super) mutable: Option<MutableMeta>,
    pub(super) seen: Instant,
}

/// The metadata of a mutable BEP 44 item.
///
/// The salt is not kept here because responses never carry it: a requester
/// knows the salt from the target it looked up.
#[derive(Debug, Clone)]
pub(super) struct MutableMeta {
    pub(super) key: Vec<u8>,
    pub(super) seq: i64,
    pub(super) signature: Vec<u8>,
}

/// The mutable fields of a `put` request, with fixed-size key and signature.
pub(super) struct MutablePut {
    pub(super) key: [u8; 32],
    pub(super) salt: Vec<u8>,
    pub(super) seq: i64,
    pub(super) signature: [u8; 64],
}

/// A `v` value received in a BEP 44 `get` response.
#[derive(Debug, Clone)]
pub(super) struct FoundItem {
    pub(super) value: Value,
    pub(super) mutable: Option<MutableMeta>,
}
