//! Info dictionary parsing for BEP 3, BEP 30 and BEP 52 torrents.

use super::merkle::{merkle_root, merkle_root_v2};
use super::types::{FileEntry, MetadataError, TorrentInfo, V2FileEntry, V2Info};
use crate::bencode::{self, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Largest piece length accepted from untrusted metadata (16 MiB).
///
/// A piece buffer is allocated per piece in flight, so a bogus multi-gigabyte
/// `piece length` would otherwise be an immediate out-of-memory.
pub const MAX_PIECE_LENGTH: u64 = 16 * 1024 * 1024;

/// Largest piece count accepted from untrusted metadata.
///
/// Every piece gets a bitfield bit, an availability counter and possibly a
/// Merkle mapping entry, so an absurd count from a tiny info dictionary must
/// be rejected before those are allocated.
pub const MAX_PIECE_COUNT: u64 = 1 << 20;

/// Parse a bencoded info dictionary.
pub fn parse_info(info: &[u8]) -> Result<TorrentInfo, MetadataError> {
    parse_info_with_leaves(info, None)
}

/// Parse an info dictionary, optionally with Merkle leaf hashes from the
/// top-level `piece layers` dictionary (BEP 30).
///
/// For a Merkle torrent the leaves must match the root hash in the info
/// dictionary; a mismatch is rejected. Piece layers are ignored for regular
/// torrents, which already carry their own `pieces`.
pub fn parse_info_with_leaves(
    info: &[u8],
    leaves: Option<&[[u8; 20]]>,
) -> Result<TorrentInfo, MetadataError> {
    let value = bencode::decode(info)?;
    check_meta_version(&value)?;
    let declared_root = root_hash_value(&value)?;
    // A hybrid torrent with both keys keeps the regular `pieces` hashes: they
    // are the BEP 3 representation every peer understands.
    let v1 = value.get("pieces").is_some();
    let v2 = is_v2(&value);

    let name = value
        .get("name")
        .and_then(Value::as_bytes)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .ok_or(MetadataError::Missing("name"))?;

    let piece_length = value
        .get("piece length")
        .and_then(Value::as_int)
        .filter(|length| *length > 0)
        .ok_or(MetadataError::Missing("piece length"))? as u64;
    check_piece_length(piece_length)?;
    if v2 {
        check_v2_piece_length(piece_length)?;
    }

    let (is_multi, files) = if let Some(length) = value.get("length").and_then(Value::as_int) {
        if length < 0 {
            return Err(MetadataError::Inconsistent("negative file length"));
        }
        (
            false,
            vec![FileEntry {
                path: PathBuf::from(&name),
                length: length as u64,
                padding: false,
            }],
        )
    } else if let Some(entries) = value.get("files").and_then(Value::as_list) {
        let mut files = Vec::with_capacity(entries.len());
        for entry in entries {
            let length = entry
                .get("length")
                .and_then(Value::as_int)
                .filter(|length| *length >= 0)
                .ok_or(MetadataError::Missing("files.length"))? as u64;
            let components = entry
                .get("path")
                .and_then(Value::as_list)
                .ok_or(MetadataError::Missing("files.path"))?;
            let mut path = PathBuf::new();
            for component in components {
                let raw = component
                    .as_bytes()
                    .ok_or(MetadataError::Missing("files.path component"))?;
                let text = std::str::from_utf8(raw).map_err(|_| {
                    MetadataError::UnsafePath(String::from_utf8_lossy(raw).into_owned())
                })?;
                if !is_safe_component(text) {
                    return Err(MetadataError::UnsafePath(text.to_string()));
                }
                path.push(text);
            }
            if path.as_os_str().is_empty() {
                return Err(MetadataError::Inconsistent("empty file path"));
            }
            let padding = entry
                .get("attr")
                .and_then(Value::as_str)
                .map(|attr| attr.contains('p'))
                .unwrap_or(false);
            files.push(FileEntry {
                path,
                length,
                padding,
            });
        }
        (true, files)
    } else if v2 {
        let v2_files = file_tree_files(&value)?;
        if v2_files.is_empty() {
            return Err(MetadataError::Inconsistent("file tree has no files"));
        }
        let is_multi = v2_files.len() > 1
            || v2_files
                .iter()
                .any(|file| file.path.components().count() > 1);
        // v2 aligns every non-empty file to a piece boundary, so insert
        // padding entries to make the byte stream match the piece space.
        (is_multi, aligned_files(&v2_files, piece_length))
    } else {
        return Err(MetadataError::Missing("length or files"));
    };

    let total_length = files
        .iter()
        .try_fold(0u64, |sum, file| sum.checked_add(file.length))
        .ok_or(MetadataError::Inconsistent("total length overflows"))?;
    let piece_count = total_length.div_ceil(piece_length);
    if piece_count > MAX_PIECE_COUNT {
        return Err(MetadataError::Inconsistent("piece count is too large"));
    }
    let pieces = if v1 {
        let pieces_bytes = value
            .get("pieces")
            .and_then(Value::as_bytes)
            .ok_or(MetadataError::Missing("pieces"))?;
        let pieces = split_hashes(pieces_bytes, "pieces")?;
        if pieces.len() as u64 != piece_count {
            return Err(MetadataError::Inconsistent(
                "piece count does not match total length",
            ));
        }
        pieces
    } else if let Some(root) = declared_root {
        match leaves {
            Some(leaves) => {
                if leaves.len() as u64 != piece_count {
                    return Err(MetadataError::Inconsistent(
                        "piece layers count does not match total length",
                    ));
                }
                if merkle_root(leaves) != root {
                    return Err(MetadataError::Inconsistent(
                        "piece layers do not match the root hash",
                    ));
                }
                leaves.to_vec()
            }
            // Magnet metadata: the info dictionary has no leaf hashes. Keep
            // the root as the single entry so callers still see it.
            None => vec![root],
        }
    } else if v2 {
        // v2 piece hashes live in the top-level `piece layers` dictionary,
        // outside the info dictionary, so nothing is stored here.
        Vec::new()
    } else {
        return Err(MetadataError::Missing("pieces"));
    };

    Ok(TorrentInfo {
        name,
        piece_length,
        pieces,
        files,
        is_multi,
        total_length,
        private: is_private(&value),
    })
}

/// Whether an info dictionary marks the torrent as private (BEP 27).
///
/// The flag lives inside the info dictionary, so it is covered by the info
/// hash and available on both the `.torrent` and the magnet metadata paths.
/// BEP 27 defines the key as `private=1`; any other value is public.
pub fn private_flag(info: &[u8]) -> Result<bool, MetadataError> {
    Ok(is_private(&bencode::decode(info)?))
}

/// Read the `private` key of a decoded info dictionary.
fn is_private(value: &Value) -> bool {
    value.get("private").and_then(Value::as_int) == Some(1)
}

/// Read the `root hash` of a Merkle info dictionary (BEP 30), if present.
pub fn root_hash(info: &[u8]) -> Result<Option<[u8; 20]>, MetadataError> {
    root_hash_value(&bencode::decode(info)?)
}

fn root_hash_value(value: &Value) -> Result<Option<[u8; 20]>, MetadataError> {
    match value.get("root hash").and_then(Value::as_bytes) {
        Some(bytes) => bytes
            .try_into()
            .map(Some)
            .map_err(|_| MetadataError::Inconsistent("root hash is not 20 bytes")),
        None => Ok(None),
    }
}

/// Parse the BEP 52 part of an info dictionary, if it has one.
///
/// Returns `Ok(None)` for a pure BEP 3 info dictionary and `Some` for v2 and
/// hybrid torrents. The v1 view of a hybrid torrent is still available from
/// [`parse_info`].
pub fn parse_info_v2(info: &[u8]) -> Result<Option<V2Info>, MetadataError> {
    parse_info_v2_with_layers(info, None)
}

/// Parse the BEP 52 part of an info dictionary with `piece layers` hashes.
///
/// `layers` is the 32-byte-root map from the top-level `piece layers`
/// dictionary (see [`crate::torrent::TorrentFile::piece_layers_v2`]).
pub fn parse_info_v2_with_layers(
    info: &[u8],
    layers: Option<&BTreeMap<[u8; 32], Vec<[u8; 32]>>>,
) -> Result<Option<V2Info>, MetadataError> {
    let value = bencode::decode(info)?;
    if !is_v2(&value) {
        return Ok(None);
    }
    check_meta_version(&value)?;
    let piece_length = value
        .get("piece length")
        .and_then(Value::as_int)
        .map(|length| length as u64);
    if let Some(piece_length) = piece_length {
        check_piece_length(piece_length)?;
        check_v2_piece_length(piece_length)?;
    }
    let files = file_tree_files(&value)?;
    let mut piece_layers = BTreeMap::new();
    if let Some(layers) = layers {
        for file in &files {
            let Some(root) = file.pieces_root else {
                continue;
            };
            let Some(hashes) = layers.get(&root) else {
                continue;
            };
            // A layer is only trusted when it has one hash per file piece and
            // actually folds to the file's pieces root. A wrong or truncated
            // layer is dropped, so pieces fall back to the hash-exchange or
            // final root check instead of being accepted against bad hashes.
            // The length cap bounds the tree allocation in `merkle_root_v2`.
            if hashes.len() as u64 > MAX_PIECE_COUNT {
                continue;
            }
            if let Some(piece_length) = piece_length {
                if hashes.len() as u64 != file.length.div_ceil(piece_length) {
                    continue;
                }
            }
            if merkle_root_v2(hashes) != root {
                continue;
            }
            piece_layers.insert(root, hashes.clone());
        }
    }
    Ok(Some(V2Info {
        meta_version: value.get("meta version").and_then(Value::as_int),
        files,
        piece_layers,
    }))
}

/// Whether an info dictionary declares the v2 format.
fn is_v2(value: &Value) -> bool {
    value.get("meta version").and_then(Value::as_int) == Some(2) || value.get("file tree").is_some()
}

/// Reject piece lengths outside the range this client can handle safely.
fn check_piece_length(piece_length: u64) -> Result<(), MetadataError> {
    if piece_length == 0 || piece_length > MAX_PIECE_LENGTH {
        return Err(MetadataError::Inconsistent(
            "piece length is out of the supported range",
        ));
    }
    Ok(())
}

/// BEP 52 requires the piece length to be a power of two of at least 16 KiB.
///
/// The Merkle tree is built over 16 KiB leaves, so any other piece length
/// would not line up with a whole number of leaves per piece.
fn check_v2_piece_length(piece_length: u64) -> Result<(), MetadataError> {
    if piece_length < crate::metadata::V2_BLOCK_SIZE as u64 || !piece_length.is_power_of_two() {
        return Err(MetadataError::Inconsistent(
            "v2 piece length must be a power of two and at least 16 KiB",
        ));
    }
    Ok(())
}

/// Reject info dictionaries for a future meta version we cannot parse.
fn check_meta_version(value: &Value) -> Result<(), MetadataError> {
    match value.get("meta version").and_then(Value::as_int) {
        Some(2) | None => Ok(()),
        Some(version) => Err(MetadataError::UnsupportedVersion(version)),
    }
}

/// Flatten the nested `file tree` into files with paths.
fn file_tree_files(value: &Value) -> Result<Vec<V2FileEntry>, MetadataError> {
    let tree = value
        .get("file tree")
        .and_then(Value::as_dict)
        .ok_or(MetadataError::Missing("file tree"))?;
    let mut files = Vec::new();
    let mut path = PathBuf::new();
    walk_file_tree(tree, &mut path, &mut files)?;
    Ok(files)
}

/// Walk one `file tree` dictionary.
///
/// A zero-length key describes the properties of the path built so far: when
/// it has a `length` the path is a file and the dictionary must have no other
/// entries. Other keys are path components to descend into.
fn walk_file_tree(
    directory: &BTreeMap<Vec<u8>, Value>,
    path: &mut PathBuf,
    files: &mut Vec<V2FileEntry>,
) -> Result<(), MetadataError> {
    if let Some(properties) = directory.get(&Vec::new()) {
        let properties = properties
            .as_dict()
            .ok_or(MetadataError::Missing("file tree properties"))?;
        if let Some(length) = properties.get(b"length".as_slice()).and_then(Value::as_int) {
            if path.as_os_str().is_empty() {
                return Err(MetadataError::Inconsistent("file tree root is a file"));
            }
            if length < 0 {
                return Err(MetadataError::Inconsistent("negative file length"));
            }
            if directory.len() != 1 {
                return Err(MetadataError::Inconsistent(
                    "file entry has sibling entries",
                ));
            }
            let pieces_root =
                match properties.get(b"pieces root".as_slice()) {
                    Some(value) => {
                        let bytes = value
                            .as_bytes()
                            .ok_or(MetadataError::Missing("pieces root"))?;
                        Some(<[u8; 32]>::try_from(bytes).map_err(|_| {
                            MetadataError::Inconsistent("pieces root is not 32 bytes")
                        })?)
                    }
                    None => None,
                };
            let length = length as u64;
            if length > 0 && pieces_root.is_none() {
                return Err(MetadataError::Missing("pieces root"));
            }
            files.push(V2FileEntry {
                path: path.clone(),
                length,
                pieces_root,
            });
            return Ok(());
        }
    }

    for (name, child) in directory {
        if name.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(name)
            .map_err(|_| MetadataError::UnsafePath(String::from_utf8_lossy(name).into_owned()))?;
        if !is_safe_component(text) {
            return Err(MetadataError::UnsafePath(text.to_string()));
        }
        let child = child
            .as_dict()
            .ok_or(MetadataError::Missing("file tree entry"))?;
        path.push(text);
        walk_file_tree(child, path, files)?;
        path.pop();
    }
    Ok(())
}

/// Insert BEP 47-style padding so every non-empty v2 file starts on a piece
/// boundary, as BEP 52 requires.
fn aligned_files(files: &[V2FileEntry], piece_length: u64) -> Vec<FileEntry> {
    let mut entries = Vec::new();
    let mut offset = 0u64;
    for file in files {
        if file.length == 0 {
            entries.push(FileEntry {
                path: file.path.clone(),
                length: 0,
                padding: false,
            });
            continue;
        }
        let remainder = offset % piece_length;
        if remainder != 0 {
            let padding = piece_length - remainder;
            entries.push(FileEntry {
                path: PathBuf::from(format!(".pad/{padding}")),
                length: padding,
                padding: true,
            });
            // Saturate: the caller rejects an overflowing total length, but
            // this intermediate sum must not panic first.
            offset = offset.saturating_add(padding);
        }
        entries.push(FileEntry {
            path: file.path.clone(),
            length: file.length,
            padding: false,
        });
        offset = offset.saturating_add(file.length);
    }
    entries
}

/// Split concatenated 20-byte SHA-1 hashes.
fn split_hashes(bytes: &[u8], field: &'static str) -> Result<Vec<[u8; 20]>, MetadataError> {
    if !bytes.len().is_multiple_of(20) {
        return Err(MetadataError::Inconsistent(match field {
            "pieces" => "pieces length is not a multiple of 20",
            _ => "hash list length is not a multiple of 20",
        }));
    }
    Ok(bytes
        .as_chunks::<20>()
        .0
        .iter()
        .map(|chunk| {
            let mut hash = [0u8; 20];
            hash.copy_from_slice(chunk);
            hash
        })
        .collect())
}

fn is_safe_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.contains('/')
        && !component.contains('\\')
        && !component.contains('\0')
        && !has_platform_prefix(component)
}

/// Whether a component is parsed as a drive/UNC prefix or a root directory.
///
/// On Windows `C:evil` is `Prefix("C:")` followed by a normal component, so
/// pushing it onto a path would discard the output root. On Unix the same
/// text is an ordinary file name and stays allowed.
fn has_platform_prefix(component: &str) -> bool {
    matches!(
        Path::new(component).components().next(),
        Some(std::path::Component::Prefix(_) | std::path::Component::RootDir)
    )
}
