//! BEP 50 topics: mutable items used as a pub/sub overlay.

use super::items::put_mutable_item;
use super::lookup::lookup_item;
use super::types::*;

/// One published value on a BEP 50 topic.
///
/// A topic is a BEP 44 mutable item, so `seq` orders messages the same way it
/// orders mutable-item updates and `value` is the item's raw payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicEntry {
    /// Sequence number of the mutable item that carried this message.
    pub seq: i64,
    /// The message payload stored as `v`.
    pub value: Vec<u8>,
}

/// A subscription to a BEP 50 topic that remembers the newest message seen.
///
/// Every topic is its own overlay network, so this state is kept per topic.
/// Polling sends the remembered sequence number, which lets a responder omit
/// values the subscriber already has, and advances it when a message arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicSubscription {
    /// Target hash of the mutable item associated with the topic.
    pub topic: [u8; 20],
    /// Salt of that mutable item; empty when the topic has no salt.
    pub salt: Vec<u8>,
    /// Newest sequence number seen so far, if any.
    pub seq: Option<i64>,
}

impl TopicSubscription {
    /// Subscribe to `topic`, whose mutable item uses `salt`.
    pub fn new(topic: [u8; 20], salt: Option<&[u8]>) -> Self {
        Self {
            topic,
            salt: salt.unwrap_or(&[]).to_vec(),
            seq: None,
        }
    }

    /// Fetch the latest message newer than the last one seen.
    pub fn poll(&mut self, config: &Config) -> Result<Option<TopicEntry>, DhtError> {
        let entry = match self.seq {
            Some(seq) => fetch_topic_since(&self.topic, Some(&self.salt), seq, config)?,
            None => fetch_topic(&self.topic, Some(&self.salt), config)?,
        };
        if let Some(entry) = &entry {
            self.seq = Some(entry.seq);
        }
        Ok(entry)
    }
}

/// The DHT target of a BEP 50 topic: BEP 44's target for the publisher key and
/// optional salt.
///
/// The topic identifier carried in every pub/sub message's `c` field is exactly
/// this hash. An absent salt and an empty one are the same, as in BEP 44.
pub fn topic_target(key: &[u8; 32], salt: Option<&[u8]>) -> [u8; 20] {
    mutable_target(key, salt)
}

/// The sequence number for the next message on a topic.
///
/// Messages start at 1 and only increase, like mutable-item revisions: a
/// responder refuses a `put` that is not newer than the value it already has.
pub fn next_topic_seq(current: Option<i64>) -> i64 {
    current.map_or(1, |seq| seq.max(0).saturating_add(1))
}

/// Publish `item` as the next message on its topic and return the topic target.
///
/// The topic is [`MutableItem::target`], so `item.salt` selects the topic and
/// `item.seq` must be the next sequence number (see [`next_topic_seq`]). Every
/// `get` and `put` sent carries the target in its top-level `c` field, as BEP 50
/// requires. A negative sequence number or an oversized salt is rejected with
/// [`DhtError::InvalidTopic`].
pub fn publish(item: &MutableItem, config: &Config) -> Result<[u8; 20], DhtError> {
    let oversized_salt = item
        .salt
        .as_deref()
        .map(|salt| salt.len() > MAX_SALT_BYTES)
        .unwrap_or(false);
    if item.seq < 0 || oversized_salt {
        return Err(DhtError::InvalidTopic);
    }
    let topic = item.target();
    put_mutable_item(item, config, Some(topic))
}

/// Fetch the latest message on `topic`, verifying it against `salt`.
///
/// The returned entry's key and salt hash to `topic` and its signature is
/// checked before the value is accepted, exactly as for a mutable item.
pub fn fetch_topic(
    topic: &[u8; 20],
    salt: Option<&[u8]>,
    config: &Config,
) -> Result<Option<TopicEntry>, DhtError> {
    let salt = salt.unwrap_or(&[]);
    lookup_item(topic, config, None, Some(topic), |session| {
        session.topic_entry(topic, salt, None)
    })
}

/// Fetch the latest message on `topic` only if it is newer than `since`.
///
/// `since` travels in the `seq` field of every `get`, so a responder holding an
/// older message stays silent, and it is checked again locally so a node that
/// ignores `seq` cannot roll a subscription back.
pub fn fetch_topic_since(
    topic: &[u8; 20],
    salt: Option<&[u8]>,
    since: i64,
    config: &Config,
) -> Result<Option<TopicEntry>, DhtError> {
    let salt = salt.unwrap_or(&[]);
    lookup_item(topic, config, Some(since), Some(topic), |session| {
        session.topic_entry(topic, salt, Some(since))
    })
}

/// Subscribe to `topic` by fetching its latest message.
///
/// This is the one-shot form for callers that keep the sequence themselves;
/// [`TopicSubscription`] remembers it across polls.
pub fn subscribe(
    topic: &[u8; 20],
    salt: Option<&[u8]>,
    config: &Config,
) -> Result<Option<TopicEntry>, DhtError> {
    fetch_topic(topic, salt, config)
}
