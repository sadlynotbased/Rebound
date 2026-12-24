//! Matching a torrent against files already in the client library (BEP 38).

use super::types::TorrentFile;
use crate::bencode::{self, Value};
use std::collections::BTreeMap;

impl TorrentFile {
    /// Files named by the info dictionary, for BEP 38 local-data matching.
    ///
    /// Paths are relative to the torrent root: `name` for single-file
    /// torrents and the joined `path` components for multi-file torrents.
    /// Padding files are skipped and malformed entries ignored. Pure BEP 52
    /// torrents have no BEP 3 file list, so they yield an empty vector.
    pub fn file_entries(&self) -> Vec<NeededFile> {
        let Ok(value) = bencode::decode(&self.info) else {
            return Vec::new();
        };
        let piece_length = value
            .get("piece length")
            .and_then(Value::as_int)
            .filter(|length| *length > 0)
            .map(|length| length as u64);
        // Collect every entry first (padding included) so each file keeps its
        // offset in the torrent's byte stream.
        let mut entries: Vec<(String, u64, bool)> = Vec::new();
        if let Some(length) = value.get("length").and_then(Value::as_int) {
            if length >= 0 {
                if let Some(name) = value.get("name").and_then(Value::as_bytes) {
                    let path = String::from_utf8_lossy(name).into_owned();
                    if !path.is_empty() {
                        entries.push((path, length as u64, false));
                    }
                }
            }
        } else if let Some(files) = value.get("files").and_then(Value::as_list) {
            for entry in files {
                let Some(length) = entry
                    .get("length")
                    .and_then(Value::as_int)
                    .filter(|length| *length >= 0)
                else {
                    continue;
                };
                let Some(components) = entry.get("path").and_then(Value::as_list) else {
                    continue;
                };
                let path = components
                    .iter()
                    .filter_map(Value::as_bytes)
                    .map(|component| String::from_utf8_lossy(component).into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if path.is_empty() {
                    continue;
                }
                // BEP 47 padding files are part of the byte stream but are
                // not stored, so there is no local data to re-use for them.
                let padding = entry
                    .get("attr")
                    .and_then(Value::as_str)
                    .map(|attr| attr.contains('p'))
                    .unwrap_or(false);
                entries.push((path, length as u64, padding));
            }
        }
        let total = entries
            .iter()
            .fold(0u64, |sum, (_, length, _)| sum.saturating_add(*length));
        let hashes = piece_hashes(&value, piece_length, total);
        let mut files = Vec::new();
        let mut start = 0u64;
        for (path, length, padding) in entries {
            let end = start.saturating_add(length);
            if !padding {
                let pieces = match (piece_length, hashes.as_deref()) {
                    (Some(piece_length), Some(hashes)) if length > 0 => {
                        let first = (start / piece_length) as usize;
                        let last = ((end - 1) / piece_length) as usize;
                        hashes
                            .get(first..=last)
                            .map(<[[u8; 20]]>::to_vec)
                            .unwrap_or_default()
                    }
                    _ => Vec::new(),
                };
                files.push(NeededFile {
                    path,
                    length,
                    pieces,
                });
            }
            start = end;
        }
        files
    }

    /// Match this torrent against torrents already in the client's library.
    pub fn match_local(&self, local: &[LocalTorrent]) -> LocalDataMatch {
        match_local_data(self, &self.file_entries(), local)
    }
}

/// A file the torrent being added needs, as seen by BEP 38 matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeededFile {
    /// Relative path within the torrent.
    pub path: String,
    /// Size in bytes.
    pub length: u64,
    /// SHA-1 piece hashes covering the file, when known.
    pub pieces: Vec<[u8; 20]>,
}

/// A file that is already available locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalFile {
    /// Relative path within its torrent.
    pub path: String,
    /// Size in bytes.
    pub length: u64,
    /// SHA-1 piece hashes covering the file, when known.
    pub pieces: Vec<[u8; 20]>,
}

/// A torrent already in the client's library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTorrent {
    /// The 20-byte info hash used by trackers, DHT and the handshake.
    pub info_hash: [u8; 20],
    /// BEP 38 `similar` hints carried by this torrent, for hint symmetry.
    pub similar: Vec<[u8; 20]>,
    /// BEP 38 `collections` identifiers carried by this torrent.
    pub collections: Vec<String>,
    /// Files that are fully present locally.
    pub files: Vec<LocalFile>,
}

/// One needed file that local data can help with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMatch {
    /// Path in the torrent being added.
    pub path: String,
    /// Path of the local file that was matched.
    pub local_path: String,
    /// Bytes that can be re-used.
    pub matched_bytes: u64,
    /// Whether the whole file can be re-used (and hard-linked).
    pub whole: bool,
    /// Number of piece hashes shared with the local file.
    pub shared_pieces: usize,
}

/// Result of matching a torrent against local data.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalDataMatch {
    /// One entry per needed file that found local data, in torrent order.
    pub files: Vec<FileMatch>,
    /// Whether every needed file is fully available locally.
    pub can_skip: bool,
}

/// Match a torrent against torrents already in the client's library.
///
/// A local torrent is a candidate when its info hash matches, when either
/// side's `similar` hints name the other (BEP 38 hint symmetry), or when they
/// share a collection. Each needed file is then matched against the
/// candidates' files by name and size; shared piece hashes allow partial
/// re-use when a file was modified.
pub fn match_local_data(
    torrent: &TorrentFile,
    needed: &[NeededFile],
    local: &[LocalTorrent],
) -> LocalDataMatch {
    let candidates: Vec<&LocalFile> = local
        .iter()
        .filter(|candidate| hints_match(torrent, candidate))
        .flat_map(|candidate| candidate.files.iter())
        .collect();
    let mut files = Vec::new();
    for needed_file in needed {
        let best = candidates
            .iter()
            .filter_map(|local_file| match_file(needed_file, local_file))
            .max_by_key(|matched| (matched.whole, matched.matched_bytes, matched.shared_pieces));
        if let Some(best) = best {
            files.push(best);
        }
    }
    let can_skip =
        !needed.is_empty() && files.len() == needed.len() && files.iter().all(|file| file.whole);
    LocalDataMatch { files, can_skip }
}

/// Whether a local torrent is a BEP 38 candidate for `torrent`.
fn hints_match(torrent: &TorrentFile, local: &LocalTorrent) -> bool {
    local.info_hash == torrent.info_hash
        || torrent.similar.contains(&local.info_hash)
        || local.similar.contains(&torrent.info_hash)
        || torrent
            .collections
            .iter()
            .any(|collection| local.collections.contains(collection))
}

/// The SHA-1 piece hashes of an info dictionary, when they are complete.
///
/// A `pieces` field that does not cover the whole byte stream exactly is
/// ignored: comparing a truncated list against a file would claim matches
/// that were never verified.
fn piece_hashes(value: &Value, piece_length: Option<u64>, total: u64) -> Option<Vec<[u8; 20]>> {
    let piece_length = piece_length?;
    let bytes = value.get("pieces").and_then(Value::as_bytes)?;
    if !bytes.len().is_multiple_of(20) {
        return None;
    }
    if bytes.len() as u64 / 20 != total.div_ceil(piece_length) {
        return None;
    }
    Some(
        bytes
            .as_chunks::<20>()
            .0
            .iter()
            .map(|chunk| {
                let mut hash = [0u8; 20];
                hash.copy_from_slice(chunk);
                hash
            })
            .collect(),
    )
}

/// Match one needed file against one local file.
///
/// Returns `None` when the names differ or when both sides know their piece
/// hashes and none of them overlap. Files with the same name are otherwise
/// suspected to be related, so a size mismatch still reports the overlap as
/// partially re-usable.
///
/// A file only counts as `whole` (and can therefore make the download
/// skippable) when its content is verified: both sides know piece hashes and
/// every needed piece is present locally. Name and size alone are not proof.
pub fn match_file(needed: &NeededFile, local: &LocalFile) -> Option<FileMatch> {
    if !same_file_name(&needed.path, &local.path) {
        return None;
    }
    let shared_pieces = shared_pieces(&needed.pieces, &local.pieces);
    let pieces_known = !needed.pieces.is_empty() && !local.pieces.is_empty();
    let same_length = needed.length == local.length;
    let whole = same_length
        && (needed.length == 0 || (pieces_known && shared_pieces == needed.pieces.len()));
    let matched_bytes = if whole {
        needed.length
    } else if pieces_known && shared_pieces == 0 {
        0
    } else {
        needed.length.min(local.length)
    };
    if !whole && matched_bytes == 0 {
        return None;
    }
    Some(FileMatch {
        path: needed.path.clone(),
        local_path: local.path.clone(),
        matched_bytes,
        whole,
        shared_pieces,
    })
}

/// Whether two file paths name the same file.
///
/// Exact relative paths match first; otherwise the final component is
/// compared, because torrents often use a different root directory for the
/// same content.
fn same_file_name(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let left = file_name(left);
    !left.is_empty() && left == file_name(right)
}

/// The final component of a `/`-separated torrent path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Count piece hashes that appear on both sides, ignoring order.
///
/// Order-insensitive counting lets modified files still reuse pieces when data
/// was prepended, inserted or trimmed (BEP 38's file name comparisons).
fn shared_pieces(needed: &[[u8; 20]], local: &[[u8; 20]]) -> usize {
    if needed.is_empty() || local.is_empty() {
        return 0;
    }
    let mut remaining: BTreeMap<[u8; 20], usize> = BTreeMap::new();
    for hash in local {
        *remaining.entry(*hash).or_default() += 1;
    }
    let mut shared = 0;
    for hash in needed {
        if let Some(count) = remaining.get_mut(hash) {
            if *count > 0 {
                *count -= 1;
                shared += 1;
            }
        }
    }
    shared
}
