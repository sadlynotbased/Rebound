//! Torrent file types and errors.

use crate::bencode;
use std::collections::BTreeMap;
use std::fmt;

/// The parts of a `.torrent` file Rebound uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFile {
    /// Raw info dictionary bytes - the info hash covers exactly these.
    pub info: Vec<u8>,
    /// The 20-byte identifier used by trackers, DHT and the handshake.
    ///
    /// For BEP 3 and hybrid torrents this is the SHA-1 info hash. For a pure
    /// BEP 52 torrent it is the truncated SHA-256 info hash.
    pub info_hash: [u8; 20],
    /// Full SHA-256 info hash for BEP 52 torrents (v2 or hybrid).
    pub info_hash_v2: Option<[u8; 32]>,
    /// `meta version` from the info dictionary, when present.
    pub meta_version: Option<i64>,
    pub name: String,
    /// Primary announce URL followed by every URL from `announce-list`.
    pub announce: Vec<String>,
    /// `url-list` entries (BEP 19 GetRight-style web seeds).
    pub web_seeds: Vec<String>,
    /// `httpseeds` entries (BEP 17 Hoffman-style web seeds).
    pub http_seeds: Vec<String>,
    /// BEP 38 `similar` info hashes: torrents that might share files with this
    /// one. Values from the top-level and info dictionaries are merged and
    /// de-duplicated. Only 20-byte (v1) hashes are kept.
    pub similar: Vec<[u8; 20]>,
    /// BEP 38 `collections` identifiers: torrents in the same collection might
    /// share files. Values from the top-level and info dictionaries are merged
    /// and de-duplicated.
    pub collections: Vec<String>,
    /// Top-level `piece layers` (BEP 30): Merkle root hash to the SHA-1 leaf
    /// hashes of its pieces. Entries with malformed keys or values are
    /// ignored.
    pub piece_layers: BTreeMap<[u8; 20], Vec<[u8; 20]>>,
    /// Top-level `piece layers` for BEP 52: 32-byte pieces root to the
    /// concatenated SHA-256 hashes of one layer below it.
    pub piece_layers_v2: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    /// BEP 35 signature over the info dictionary, when one is embedded.
    ///
    /// Unsigned torrents leave this as `None`; a present but unverifiable
    /// signature is still reported so callers can warn about it.
    pub signature: Option<TorrentSignature>,
}

/// An embedded BEP 35 signature and the certificate that made it.
///
/// The certificate is kept as the raw bytes from the torrent so callers can
/// inspect or display it; only the Ed25519 public key inside it is used for
/// verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentSignature {
    /// DER-encoded certificate bytes, exactly as stored in the torrent.
    pub certificate: Option<Vec<u8>>,
    /// The signature bytes, exactly as stored in the torrent.
    pub signature: Vec<u8>,
    /// Whether the signature is a valid Ed25519 signature of the raw info
    /// dictionary by the key in `certificate`.
    pub verified: bool,
}

#[derive(Debug)]
pub enum TorrentError {
    Bencode(bencode::Error),
    MissingInfo,
    MissingName,
}

impl fmt::Display for TorrentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TorrentError::Bencode(error) => write!(formatter, "invalid torrent file: {error}"),
            TorrentError::MissingInfo => write!(formatter, "torrent file has no info dictionary"),
            TorrentError::MissingName => write!(formatter, "torrent info has no name"),
        }
    }
}

impl std::error::Error for TorrentError {}

impl From<bencode::Error> for TorrentError {
    fn from(error: bencode::Error) -> Self {
        TorrentError::Bencode(error)
    }
}
impl TorrentFile {
    /// The 20-byte value to put in the handshake, tracker and DHT fields.
    ///
    /// This is already the v1 SHA-1 hash for v1/hybrid torrents and the
    /// truncated v2 SHA-256 hash for pure v2 torrents.
    pub fn handshake_hash(&self) -> [u8; 20] {
        self.info_hash
    }

    /// Whether the torrent has a BEP 52 info hash.
    pub fn supports_v2(&self) -> bool {
        self.info_hash_v2.is_some()
    }

    /// Whether this is a pure BEP 52 torrent with no BEP 3 representation.
    ///
    /// Hybrid torrents also carry a v2 hash, but their 20-byte identifier is
    /// the SHA-1 hash, so they keep using the v1 path.
    pub fn is_v2_only(&self) -> bool {
        self.info_hash_v2
            .map(|hash| truncate_v2(&hash) == self.info_hash)
            .unwrap_or(false)
    }

    /// Whether the torrent carries a BEP 35 signature.
    pub fn is_signed(&self) -> bool {
        self.signature.is_some()
    }

    /// Whether the embedded signature verified against its certificate.
    pub fn signature_verified(&self) -> bool {
        self.signature
            .as_ref()
            .map(|signature| signature.verified)
            .unwrap_or(false)
    }
}

/// Truncate a SHA-256 info hash to the 20-byte handshake field.
pub(super) fn truncate_v2(hash: &[u8; 32]) -> [u8; 20] {
    let mut truncated = [0u8; 20];
    truncated.copy_from_slice(&hash[..20]);
    truncated
}
