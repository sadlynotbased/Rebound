//! BEP 49 feeds: torrents that list torrents.

use crate::bencode::{self, Value};

use super::helpers::to_hash;
use super::items::put_mutable;
use super::lookup::lookup_item;
use super::types::*;

/// One revision of a BEP 49 feed as found in the DHT.
///
/// The feed head is a BEP 46 mutable item whose value points at the current
/// feed torrent. `seq` orders revisions: a subscriber only accepts an entry
/// newer than the one it already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedEntry {
    /// Sequence number of the mutable item that published this revision.
    pub seq: i64,
    /// Info hash of the feed head torrent.
    pub info_hash: [u8; 20],
}

/// The DHT target of a BEP 49 feed: BEP 46's target for the publisher key and
/// the feed's salt.
///
/// A subscriber only needs the public key and salt to poll a feed. The salt
/// separates several feeds published under one key; an absent salt and an
/// empty one are the same, as BEP 44 specifies.
pub fn feed_target(key: &[u8; 32], salt: Option<&[u8]>) -> [u8; 20] {
    mutable_target(key, salt)
}

/// The BEP 46 payload of a feed revision: the dictionary `{"ih": <info hash>}`.
pub fn feed_value(info_hash: &[u8; 20]) -> Vec<u8> {
    bencode::encode_to_vec(&Value::dict([("ih", Value::bytes(info_hash.to_vec()))]))
}

/// Read the info hash out of a BEP 46 payload, or `None` when the value is not
/// a dictionary with a 20-byte `ih` byte string.
pub fn parse_feed_value(value: &[u8]) -> Option<[u8; 20]> {
    let decoded = bencode::decode(value).ok()?;
    decoded
        .get("ih")
        .and_then(Value::as_bytes)
        .and_then(to_hash)
}

/// The sequence number for the next revision of a feed.
///
/// Revisions start at 1 and only ever increase, as BEP 44 requires of mutable
/// items: a responder refuses a `put` that is not strictly newer than the item
/// it already stores.
pub fn next_feed_seq(current: Option<i64>) -> i64 {
    current.map_or(1, |seq| seq.max(0).saturating_add(1))
}

/// Publish a feed head as a BEP 46 mutable item and return its target.
///
/// `item.value` must be a [`feed_value`] and `item.seq` must be the next
/// sequence number (see [`next_feed_seq`]); the signature has to be made by the
/// matching private key over [`MutableItem::signing_buffer`]. Updating a feed is
/// the same call with a higher sequence number.
pub fn put_feed(item: &MutableItem, config: &Config) -> Result<[u8; 20], DhtError> {
    let oversized_salt = item
        .salt
        .as_deref()
        .map(|salt| salt.len() > MAX_SALT_BYTES)
        .unwrap_or(false);
    if item.seq < 0 || oversized_salt || parse_feed_value(&item.value).is_none() {
        return Err(DhtError::InvalidFeed);
    }
    put_mutable(item, config)
}

/// Fetch the current head of a feed, verifying it against `salt`.
///
/// Returns the newest revision a node handed out whose key and salt hash to
/// `target` and whose signature verifies. `salt` must be the one the feed was
/// published with.
pub fn get_feed(
    target: &[u8; 20],
    salt: Option<&[u8]>,
    config: &Config,
) -> Result<Option<FeedEntry>, DhtError> {
    let salt = salt.unwrap_or(&[]);
    lookup_item(target, config, None, None, |session| {
        session.feed_entry(target, salt, None)
    })
}

/// Fetch a feed revision newer than `since`, returning `None` otherwise.
///
/// The `seq` argument is sent with every `get` so a responder that already
/// holds an older item stays silent, as BEP 44 allows. The revision is also
/// checked locally, so a node that ignores `seq` cannot roll the feed back.
pub fn get_feed_since(
    target: &[u8; 20],
    salt: Option<&[u8]>,
    since: i64,
    config: &Config,
) -> Result<Option<FeedEntry>, DhtError> {
    let salt = salt.unwrap_or(&[]);
    lookup_item(target, config, Some(since), None, |session| {
        session.feed_entry(target, salt, Some(since))
    })
}
