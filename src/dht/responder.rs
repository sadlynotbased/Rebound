//! Responder-side storage, token handling and value extraction for a DHT session.

use crate::bencode::{self, Value};
use crate::sha1;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::feeds::{parse_feed_value, FeedEntry};
use super::helpers::*;
use super::lookup::send_topic_query;
use super::session::Session;
use super::topics::TopicEntry;
use super::types::*;

impl Session {
    pub(super) fn token_for(&self, ip: IpAddr) -> Vec<u8> {
        let mut hasher = sha1::Sha1::new();
        hasher.update(&self.secret);
        match ip {
            IpAddr::V4(address) => hasher.update(&address.octets()),
            IpAddr::V6(address) => hasher.update(&address.octets()),
        }
        hasher.finalize()[..8].to_vec()
    }

    pub(super) fn prune_stored(&mut self) {
        let now = Instant::now();
        self.stored.retain(|_, peers| {
            peers.retain(|peer| now.duration_since(peer.seen) < STORED_PEER_TTL);
            !peers.is_empty()
        });
    }

    pub(super) fn prune_items(&mut self) {
        let now = Instant::now();
        self.items
            .retain(|_, item| now.duration_since(item.seen) < STORED_ITEM_TTL);
    }

    /// Validate and store a mutable `put`.
    ///
    /// Returns `None` when an error was sent instead, `Some(true)` when a new
    /// revision was stored, and `Some(false)` when the same revision was only
    /// refreshed. The signature is checked before anything is stored, and an
    /// existing item is only replaced by a strictly newer sequence number (or
    /// the same number with the same value, which just refreshes its timeout).
    /// A `topic` restricts the item to the mutable item of that BEP 50 topic.
    pub(super) fn store_mutable(
        &mut self,
        from: SocketAddr,
        transaction: &[u8],
        args: &Value,
        value: &Value,
        topic: Option<&[u8; 20]>,
    ) -> Option<bool> {
        let Some(item) = parse_mutable_put(args) else {
            self.send_error_tagged(from, transaction, 203, "invalid mutable item", topic);
            return None;
        };
        if item.salt.len() > MAX_SALT_BYTES {
            self.send_error_tagged(from, transaction, 207, "salt too big", topic);
            return None;
        }
        if bencode::encode_to_vec(value).len() > MAX_ITEM_BYTES {
            self.send_error_tagged(from, transaction, 205, "message too big", topic);
            return None;
        }
        let target = mutable_target(&item.key, Some(&item.salt));
        if let Some(topic) = topic {
            if target != *topic {
                self.send_error_tagged(
                    from,
                    transaction,
                    203,
                    "item does not match topic",
                    Some(topic),
                );
                return None;
            }
        }
        let buffer = mutable_signing_buffer(&item.salt, item.seq, value);
        if !verify_ed25519(&item.key, &buffer, &item.signature) {
            self.send_error_tagged(from, transaction, 206, "invalid signature", topic);
            return None;
        }

        let existing_seq = self
            .items
            .get(&target)
            .and_then(|stored| stored.mutable.as_ref().map(|meta| meta.seq));
        let same_value = self
            .items
            .get(&target)
            .map(|stored| stored.value == *value)
            .unwrap_or(false);
        let now = Instant::now();
        if let Some(seq) = existing_seq {
            // CAS only applies when a value is already stored.
            if let Some(cas) = args.get("cas").and_then(Value::as_int) {
                if cas != seq {
                    self.send_error_tagged(from, transaction, 301, "CAS mismatch", topic);
                    return None;
                }
            }
            if item.seq < seq || (item.seq == seq && !same_value) {
                self.send_error_tagged(
                    from,
                    transaction,
                    302,
                    "sequence number less than current",
                    topic,
                );
                return None;
            }
            if item.seq == seq {
                // Same sequence and value: refresh the timeout, as BEP 44 says.
                if let Some(stored) = self.items.get_mut(&target) {
                    stored.seen = now;
                }
                return Some(false);
            }
        }
        self.items.insert(
            target,
            StoredItem {
                value: value.clone(),
                mutable: Some(MutableMeta {
                    key: item.key.to_vec(),
                    seq: item.seq,
                    signature: item.signature.to_vec(),
                }),
                seen: now,
            },
        );
        Some(true)
    }

    /// Forward a valid BEP 50 update to the topic's routing table.
    ///
    /// The spec gives each topic its own overlay with K = 1. This client keeps
    /// one shared routing table, so the closest nodes to the topic stand in for
    /// that overlay. Only nodes that already handed us a write token can
    /// receive the forwarded `put`, and the sender is skipped.
    pub(super) fn forward_topic_put(&mut self, topic: &[u8; 20], args: &Value, from: SocketAddr) {
        let mut addresses: Vec<SocketAddr> = self
            .closest(topic, K, false)
            .into_iter()
            .map(|node| node.address)
            .collect();
        addresses.extend(
            self.closest(topic, K, true)
                .into_iter()
                .map(|node| node.address),
        );
        for address in addresses {
            if address == from {
                continue;
            }
            let Some(token) = self.tokens.get(&address).cloned() else {
                continue;
            };
            let transaction = self.next_transaction();
            let id = self.id_for(address).to_vec();
            let Some(socket) = self.socket_for(address) else {
                continue;
            };
            let mut forwarded = vec![("id", Value::bytes(id)), ("token", Value::bytes(token))];
            for field in ["k", "seq", "sig", "v", "salt"] {
                if let Some(value) = args.get(field) {
                    forwarded.push((field, value.clone()));
                }
            }
            let _ = send_topic_query(socket, address, transaction, "put", forwarded, Some(topic));
        }
    }

    /// The first received immutable value whose bencoded form hashes to
    /// `target`, as BEP 44 requires requesters to verify.
    pub(super) fn immutable_value(&self, target: &[u8; 20]) -> Option<Vec<u8>> {
        self.found_items.iter().find_map(|item| {
            if item.mutable.is_some() {
                return None;
            }
            if sha1::sha1(&bencode::encode_to_vec(&item.value)) != *target {
                return None;
            }
            item.value.as_bytes().map(<[u8]>::to_vec)
        })
    }

    /// The newest received mutable entry whose key, salt and signature verify
    /// against `target`, as a `(sequence number, value)` pair.
    pub(super) fn mutable_entry(&self, target: &[u8; 20], salt: &[u8]) -> Option<(i64, Vec<u8>)> {
        let mut best: Option<(i64, Vec<u8>)> = None;
        for item in &self.found_items {
            let Some(meta) = &item.mutable else {
                continue;
            };
            if meta.key.len() != MUTABLE_KEY_BYTES
                || meta.signature.len() != MUTABLE_SIGNATURE_BYTES
                || meta.seq < 0
                || salt.len() > MAX_SALT_BYTES
            {
                continue;
            }
            let Ok(key) = <[u8; 32]>::try_from(meta.key.as_slice()) else {
                continue;
            };
            if mutable_target(&key, Some(salt)) != *target {
                continue;
            }
            let buffer = mutable_signing_buffer(salt, meta.seq, &item.value);
            if !verify_ed25519(&meta.key, &buffer, &meta.signature) {
                continue;
            }
            let Some(value) = item.value.as_bytes() else {
                continue;
            };
            if best
                .as_ref()
                .map(|(seq, _)| meta.seq > *seq)
                .unwrap_or(true)
            {
                best = Some((meta.seq, value.to_vec()));
            }
        }
        best
    }

    /// The newest received mutable value whose key, salt and signature verify
    /// against `target`, as BEP 44 requires requesters to check.
    pub(super) fn mutable_value(&self, target: &[u8; 20], salt: &[u8]) -> Option<Vec<u8>> {
        self.mutable_entry(target, salt).map(|(_, value)| value)
    }

    /// The newest received feed revision, ignoring anything not newer than
    /// `since` so a responder that ignores the `seq` argument cannot roll a
    /// feed back.
    pub(super) fn feed_entry(
        &self,
        target: &[u8; 20],
        salt: &[u8],
        since: Option<i64>,
    ) -> Option<FeedEntry> {
        let (seq, value) = self.mutable_entry(target, salt)?;
        if since.map(|since| seq <= since).unwrap_or(false) {
            return None;
        }
        Some(FeedEntry {
            seq,
            info_hash: parse_feed_value(&value)?,
        })
    }

    /// The newest received message on a topic, ignoring anything not newer
    /// than `since` so a responder that ignores `seq` cannot roll it back.
    pub(super) fn topic_entry(
        &self,
        topic: &[u8; 20],
        salt: &[u8],
        since: Option<i64>,
    ) -> Option<TopicEntry> {
        let (seq, value) = self.mutable_entry(topic, salt)?;
        if since.map(|since| seq <= since).unwrap_or(false) {
            return None;
        }
        Some(TopicEntry { seq, value })
    }

    /// The swarm size estimated from every scrape filter seen so far.
    pub(super) fn scrape_estimate(&self) -> Option<ScrapeEstimate> {
        if self.scrape_seeds.is_none() && self.scrape_peers.is_none() {
            return None;
        }
        Some(ScrapeEstimate {
            seeders: self.scrape_seeds.as_ref().map(estimate_count).unwrap_or(0),
            peers: self.scrape_peers.as_ref().map(estimate_count).unwrap_or(0),
        })
    }

    /// Every info hash held by the responder: announced swarms and stored
    /// BEP 44 items, without duplicates and after pruning expired entries.
    pub(super) fn known_infohashes(&mut self) -> Vec<[u8; 20]> {
        self.prune_stored();
        self.prune_items();
        let mut hashes: Vec<[u8; 20]> = self
            .stored
            .keys()
            .chain(self.items.keys())
            .copied()
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        hashes
    }

    /// The last BEP 51 sample, or an empty result when no node answered.
    pub(super) fn sample_result(&self) -> SampleResult {
        self.sample.clone().unwrap_or_default()
    }
}
