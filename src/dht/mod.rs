//! Mainline DHT (BEP 5) client.
//!
//! The DHT lets a magnet link find peers without a tracker. This module
//! implements an iterative `get_peers` lookup, `announce_peer`, and a responder
//! for incoming KRPC queries (ping, find_node, get_peers, announce_peer).
//! The lookup pipelines: it keeps a window of concurrent queries in flight,
//! refills it with the closest unqueried nodes as responses arrive, and
//! expires queries that stay unanswered so a dead node cannot stall the walk.
//!
//! IPv4 uses the classic BEP 5 wire format; IPv6 nodes are exchanged through
//! the `nodes6` key of BEP 32 when an IPv6 socket is available.
//!
//! BEP 42 ties a node id to the node's address with CRC32C. Nodes whose id does
//! not match their address are not kept in the routing table, and responses
//! carry the requester's compact address in the top-level `ip` field.
//!
//! A tracker announce reports the public address it saw the client connect
//! from (BEP 24, [`crate::tracker::AnnounceResponse::external_ip`]). Callers
//! should copy that address into [`Config::external_ip`] before starting a
//! lookup: the session then derives its node id with [`node_id_for`], which
//! satisfies BEP 42 for the address. Leaving it `None` keeps a random id,
//! which still works but cannot be verified by peers.
//!
//! BEP 43 read-only nodes are recognised but not advertised: a response with
//! `ro` set to 1 is still used, yet its sender is kept out of the routing table
//! and its announce token is discarded. This responder answers queries and
//! stores announced peers, so it behaves as a full (writable) node and never
//! marks its own messages read-only.
//!
//! BEP 44 adds `get` and `put` queries for arbitrary data. Immutable items are
//! stored under the SHA-1 of their bencoded value. Mutable items are stored
//! under the SHA-1 of their Ed25519 public key and optional salt, after their
//! signature and sequence number are verified. BEP 46 builds on them to
//! publish torrent updates, so helpers put and get mutable items by target.
//!
//! BEP 49 describes feeds as torrents listing torrents. The current head of a
//! feed is announced as a BEP 46 mutable item under the publisher's key and a
//! feed salt, so the feed helpers put and get that pointer by target.
//!
//! BEP 50 turns a mutable item into a topic: every message carries the item's
//! target in a top-level `c` key, mutable `get`/`put` queries are only allowed
//! for that item, and a valid update is forwarded to the topic's routing table.
//! The topic helpers publish and fetch the latest value while using the
//! sequence number as the message order.
//!
//! BEP 45 covers nodes that are reachable at several addresses. Each socket
//! gets its own node id, responses go back out of the socket that received the
//! query, and the routing table keeps at most one entry per remote node id so a
//! multi-address node is never counted twice.
//!
//! BEP 51 adds `sample_infohashes`: the responder hands out a random subset of
//! the info hashes it holds (announced swarms and stored items) together with
//! the total count and a refresh interval, and the requester API asks one node
//! for such a sample.

mod feeds;
mod handler;
mod helpers;
mod items;
mod lookup;
mod responder;
mod session;
mod topics;
mod types;

#[cfg(test)]
mod tests;

pub use feeds::{
    feed_target, feed_value, get_feed, get_feed_since, next_feed_seq, parse_feed_value, put_feed,
    FeedEntry,
};
pub use helpers::node_id_for;
pub use items::{get_immutable, get_mutable, put_mutable, store_immutable};
pub use lookup::{find_peers, find_peers_streaming, sample_infohashes};
pub use topics::{
    fetch_topic, fetch_topic_since, next_topic_seq, publish, subscribe, topic_target, TopicEntry,
    TopicSubscription,
};
pub use types::{
    mutable_target, Config, DhtError, Lookup, MutableItem, SampleResult, ScrapeEstimate,
};
