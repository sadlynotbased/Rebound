//! Metadata types and errors.

use crate::bencode;
use crate::peer::extension;
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::PathBuf;

#[derive(Debug)]
pub enum MetadataError {
    Io(io::Error),
    Bencode(bencode::Error),
    Extension(extension::ExtensionError),
    Closed,
    NoUtMetadata,
    NoMetadataSize,
    BadMetadataSize(usize),
    MalformedPiece(u32),
    InconsistentMetadata,
    Rejected(u32),
    HashMismatch,
    Missing(&'static str),
    Inconsistent(&'static str),
    UnsupportedVersion(i64),
    UnsafePath(String),
}

impl fmt::Display for MetadataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetadataError::Io(error) => write!(formatter, "peer i/o error: {error}"),
            MetadataError::Bencode(error) => write!(formatter, "invalid metadata: {error}"),
            MetadataError::Extension(error) => write!(formatter, "extension error: {error}"),
            MetadataError::Closed => write!(formatter, "peer closed the connection"),
            MetadataError::NoUtMetadata => write!(formatter, "peer does not support ut_metadata"),
            MetadataError::NoMetadataSize => {
                write!(formatter, "peer did not report a metadata size")
            }
            MetadataError::BadMetadataSize(size) => {
                write!(formatter, "unreasonable metadata size ({size} bytes)")
            }
            MetadataError::MalformedPiece(piece) => {
                write!(formatter, "malformed metadata piece {piece}")
            }
            MetadataError::InconsistentMetadata => {
                write!(formatter, "peer sent inconsistent metadata")
            }
            MetadataError::Rejected(piece) => {
                write!(formatter, "peer rejected metadata piece {piece}")
            }
            MetadataError::HashMismatch => {
                write!(formatter, "metadata does not match the info hash")
            }
            MetadataError::Missing(field) => write!(formatter, "torrent info is missing '{field}'"),
            MetadataError::Inconsistent(what) => {
                write!(formatter, "torrent info is inconsistent: {what}")
            }
            MetadataError::UnsupportedVersion(version) => {
                write!(formatter, "unsupported torrent meta version {version}")
            }
            MetadataError::UnsafePath(path) => {
                write!(formatter, "torrent contains an unsafe path: {path}")
            }
        }
    }
}

impl std::error::Error for MetadataError {}

impl From<io::Error> for MetadataError {
    fn from(error: io::Error) -> Self {
        MetadataError::Io(error)
    }
}

impl From<bencode::Error> for MetadataError {
    fn from(error: bencode::Error) -> Self {
        MetadataError::Bencode(error)
    }
}

impl From<extension::ExtensionError> for MetadataError {
    fn from(error: extension::ExtensionError) -> Self {
        MetadataError::Extension(error)
    }
}

/// One file inside a torrent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: PathBuf,
    pub length: u64,
    /// Padding files (BEP 47) are part of the byte stream but are not stored.
    pub padding: bool,
}

/// The subset of the info dictionary needed to download a torrent.
///
/// For a regular (BEP 3) torrent `pieces` holds one SHA-1 per piece. A Merkle
/// torrent (BEP 30) carries a `root hash` instead of `pieces`: when the
/// top-level `piece layers` dictionary supplies the leaf hashes they are stored
/// in `pieces`, otherwise `pieces` holds just the root hash. Use
/// [`TorrentInfo::piece_count`] rather than `pieces.len()` for the number of
/// pieces.
#[derive(Debug, Clone)]
pub struct TorrentInfo {
    pub name: String,
    pub piece_length: u64,
    pub pieces: Vec<[u8; 20]>,
    pub files: Vec<FileEntry>,
    pub is_multi: bool,
    pub total_length: u64,
    /// BEP 27: the torrent may only be announced to its own tracker, so DHT,
    /// PEX and local discovery must stay off.
    pub private: bool,
}

impl TorrentInfo {
    /// Byte length of a piece; the last piece is usually shorter.
    pub fn piece_len(&self, index: u32) -> u64 {
        let start = index as u64 * self.piece_length;
        self.total_length
            .saturating_sub(start)
            .min(self.piece_length)
    }

    /// Number of pieces in the torrent's byte stream.
    ///
    /// Derived from the total length so it is also correct for Merkle torrents
    /// where only the root hash is known.
    pub fn piece_count(&self) -> usize {
        if self.piece_length == 0 {
            return 0;
        }
        usize::try_from(self.total_length.div_ceil(self.piece_length)).unwrap_or(usize::MAX)
    }

    /// Whether `pieces` holds one hash per piece.
    ///
    /// Always true for BEP 3 torrents, and for Merkle torrents once the piece
    /// layers supplied the leaf hashes.
    pub fn has_piece_hashes(&self) -> bool {
        self.pieces.len() == self.piece_count()
    }

    /// The Merkle root when `pieces` holds a single hash.
    ///
    /// That is the root-only representation of a Merkle info dictionary, or a
    /// one-piece torrent where root and leaf are the same hash.
    pub fn merkle_root(&self) -> Option<[u8; 20]> {
        match self.pieces.as_slice() {
            [root] => Some(*root),
            _ => None,
        }
    }

    /// One flag per piece: whether it holds a byte of a selected file.
    ///
    /// A piece that spans a selected and an unselected file is flagged: blocks
    /// are requested per piece, never per file. Padding files never select a
    /// piece by themselves.
    pub fn selected_pieces(&self, selection: &FileSelection) -> Vec<bool> {
        let mut selected = vec![false; self.piece_count()];
        if self.piece_length == 0 {
            return selected;
        }
        let mut start = 0u64;
        for (index, file) in self.files.iter().enumerate() {
            let end = start.saturating_add(file.length);
            if file.length > 0 && !file.padding && selection.is_selected(index) {
                let first = start / self.piece_length;
                let last = (end - 1) / self.piece_length;
                for piece in first..=last {
                    if let Some(slot) = selected.get_mut(piece as usize) {
                        *slot = true;
                    }
                }
            }
            start = end;
        }
        selected
    }
}

/// A BEP 53 file selection: a subset of a torrent's files.
///
/// The mask has one entry per entry in [`TorrentInfo::files`], padding files
/// included, so an index always refers to the same file as the torrent's
/// `files` list. Padding files are never selected: their bytes are discarded
/// anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSelection {
    selected: Vec<bool>,
}

impl FileSelection {
    /// Build a selection from BEP 53 `so` indices.
    ///
    /// Out-of-range indices and padding files are ignored. Returns `None`
    /// when no real file is left selected, so callers keep the default of
    /// downloading every file.
    pub fn from_indices(info: &TorrentInfo, indices: &[usize]) -> Option<Self> {
        let mut selected = vec![false; info.files.len()];
        let mut any = false;
        for &index in indices {
            let Some(file) = info.files.get(index) else {
                continue;
            };
            if file.padding {
                continue;
            }
            selected[index] = true;
            any = true;
        }
        any.then_some(Self { selected })
    }

    /// Whether file `index` is selected.
    pub fn is_selected(&self, index: usize) -> bool {
        self.selected.get(index).copied().unwrap_or(false)
    }

    /// Whether every non-padding file is selected, so the selection does not
    /// narrow the download at all.
    pub fn selects_all(&self, info: &TorrentInfo) -> bool {
        info.files
            .iter()
            .enumerate()
            .all(|(index, file)| file.padding || self.is_selected(index))
    }
}

/// One file described by a BEP 52 `file tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2FileEntry {
    pub path: PathBuf,
    pub length: u64,
    /// Merkle root over 16 KiB SHA-256 leaf hashes, absent for empty files.
    pub pieces_root: Option<[u8; 32]>,
}

/// The BEP 52 part of an info dictionary.
///
/// This is kept separate from [`TorrentInfo`] because the v2 hashes are
/// SHA-256 values of a different width than the BEP 3 SHA-1 hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Info {
    /// `meta version`; 2 for the current revision.
    pub meta_version: Option<i64>,
    pub files: Vec<V2FileEntry>,
    /// Piece hashes from the top-level `piece layers` dictionary, restricted
    /// to roots used by this torrent.
    pub piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
}
