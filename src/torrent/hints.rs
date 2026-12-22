//! BEP 38 `similar` and `collections` hints.

use crate::bencode::Value;
use std::collections::BTreeSet;

/// Merge BEP 38 `similar` info hashes from the outer and info dictionaries.
pub(super) fn merge_similar(outer: Option<&Value>, inner: Option<&Value>) -> Vec<[u8; 20]> {
    let mut hashes = Vec::new();
    let mut seen = BTreeSet::new();
    for value in [outer, inner].into_iter().flatten() {
        for hash in info_hash_values(value) {
            if seen.insert(hash) {
                hashes.push(hash);
            }
        }
    }
    hashes
}

/// Read `similar` values, accepting a single hash or a list of hashes.
fn info_hash_values(value: &Value) -> Vec<[u8; 20]> {
    let items = match value {
        Value::Bytes(_) => std::slice::from_ref(value),
        Value::List(items) => items,
        _ => return Vec::new(),
    };
    items
        .iter()
        .filter_map(Value::as_bytes)
        .filter_map(|bytes| <[u8; 20]>::try_from(bytes).ok())
        .collect()
}

/// Merge BEP 38 `collections` identifiers from the outer and info dictionaries.
pub(super) fn merge_collections(outer: Option<&Value>, inner: Option<&Value>) -> Vec<String> {
    let mut collections = Vec::new();
    let mut seen = BTreeSet::new();
    for value in [outer, inner].into_iter().flatten() {
        for collection in collection_values(value) {
            if seen.insert(collection.clone()) {
                collections.push(collection);
            }
        }
    }
    collections
}

/// Read `collections` values, accepting a single identifier or a list.
fn collection_values(value: &Value) -> Vec<String> {
    let items = match value {
        Value::Bytes(_) => std::slice::from_ref(value),
        Value::List(items) => items,
        _ => return Vec::new(),
    };
    items
        .iter()
        .filter_map(Value::as_bytes)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .filter(|collection| !collection.is_empty())
        .collect()
}
