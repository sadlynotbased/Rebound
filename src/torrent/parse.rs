//! Parsing `.torrent` metainfo files.

use super::hints::{merge_collections, merge_similar};
use super::signature::parse_signature;
use super::types::{truncate_v2, TorrentError, TorrentFile};
use crate::bencode::{self, Value};
use crate::metadata::sha256;
use crate::sha1;
use std::collections::{BTreeMap, BTreeSet};

/// Parse a `.torrent` file.
pub fn parse(data: &[u8]) -> Result<TorrentFile, TorrentError> {
    let value = bencode::decode(data)?;

    let info = bencode::field_bytes(data, "info")?
        .ok_or(TorrentError::MissingInfo)?
        .to_vec();
    let info_value = value.get("info").ok_or(TorrentError::MissingInfo)?;
    let meta_version = info_value.get("meta version").and_then(Value::as_int);
    let is_v2 = meta_version == Some(2) || info_value.get("file tree").is_some();
    let has_v1 = info_value.get("pieces").is_some()
        || info_value.get("files").is_some()
        || info_value.get("length").is_some();
    let info_hash_v2 = is_v2.then(|| sha256(&info));
    // A pure v2 torrent has no BEP 3 hash, so use the truncated SHA-256 that
    // trackers, DHT and the handshake expect. Hybrid torrents keep the SHA-1
    // hash so they can join the v1 swarm.
    let info_hash = match (&info_hash_v2, has_v1) {
        (Some(v2), false) => truncate_v2(v2),
        _ => sha1::sha1(&info),
    };

    let name = info_value
        .get("name")
        .and_then(Value::as_bytes)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .ok_or(TorrentError::MissingName)?;

    let mut announce = Vec::new();
    if let Some(url) = value.get("announce").and_then(Value::as_bytes) {
        announce.push(String::from_utf8_lossy(url).into_owned());
    }
    if let Some(tiers) = value.get("announce-list").and_then(Value::as_list) {
        for tier in tiers {
            let Some(tier) = tier.as_list() else {
                continue;
            };
            for tracker in tier {
                if let Some(url) = tracker.as_bytes() {
                    announce.push(String::from_utf8_lossy(url).into_owned());
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    announce.retain(|url| !url.is_empty() && seen.insert(url.clone()));

    let mut web_seeds = url_values(value.get("url-list"));
    web_seeds.dedup();
    let http_seeds = url_values(value.get("httpseeds"));
    let similar = merge_similar(value.get("similar"), info_value.get("similar"));
    let collections = merge_collections(value.get("collections"), info_value.get("collections"));
    let (piece_layers, piece_layers_v2) = piece_layers(value.get("piece layers"));
    let signature = parse_signature(&value, &info);

    Ok(TorrentFile {
        info,
        info_hash,
        info_hash_v2,
        meta_version,
        name,
        announce,
        web_seeds,
        http_seeds,
        similar,
        collections,
        piece_layers,
        piece_layers_v2,
        signature,
    })
}
/// Parse the top-level `piece layers` dictionary.
///
/// BEP 30 entries are keyed by 20-byte Merkle roots and hold concatenated
/// 20-byte SHA-1 hashes. BEP 52 entries are keyed by 32-byte pieces roots and
/// hold concatenated 32-byte SHA-256 hashes. Both are collected in one pass so
/// hybrid torrents keep both views. Unknown shapes are skipped so one bad
/// entry cannot reject an otherwise usable torrent.
type PieceLayers = (
    BTreeMap<[u8; 20], Vec<[u8; 20]>>,
    BTreeMap<[u8; 32], Vec<[u8; 32]>>,
);

fn piece_layers(value: Option<&Value>) -> PieceLayers {
    let mut v1 = BTreeMap::new();
    let mut v2 = BTreeMap::new();
    let Some(entries) = value.and_then(Value::as_dict) else {
        return (v1, v2);
    };
    for (key, value) in entries {
        let Some(bytes) = value.as_bytes() else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        match key.len() {
            20 if bytes.len() % 20 == 0 => {
                let Ok(root) = <[u8; 20]>::try_from(key.as_slice()) else {
                    continue;
                };
                v1.insert(root, chunk_hashes::<20>(bytes));
            }
            32 if bytes.len() % 32 == 0 => {
                let Ok(root) = <[u8; 32]>::try_from(key.as_slice()) else {
                    continue;
                };
                v2.insert(root, chunk_hashes::<32>(bytes));
            }
            _ => {}
        }
    }
    (v1, v2)
}

/// Split concatenated fixed-width hashes.
fn chunk_hashes<const N: usize>(bytes: &[u8]) -> Vec<[u8; N]> {
    bytes
        .as_chunks::<N>()
        .0
        .iter()
        .map(|chunk| {
            let mut hash = [0u8; N];
            hash.copy_from_slice(chunk);
            hash
        })
        .collect()
}

fn url_values(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Bytes(bytes)) => {
            let url = String::from_utf8_lossy(bytes).into_owned();
            if url.is_empty() {
                Vec::new()
            } else {
                vec![url]
            }
        }
        Some(Value::List(items)) => items
            .iter()
            .filter_map(Value::as_bytes)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .filter(|url| !url.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}
