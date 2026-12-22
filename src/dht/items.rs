//! BEP 44 immutable and mutable item storage and retrieval.

use crate::bencode::{self, Value};
use crate::sha1;
use std::collections::HashMap;
use std::net::SocketAddr;

use super::lookup::{drain, lookup_item, lookup_token_holders, send_query, send_topic_query};
use super::types::*;

/// Store an immutable BEP 44 item and return its SHA-1 target.
///
/// `value` is the raw payload; it travels as a bencode byte string, so the
/// target is `SHA-1("<length>:<value>")` as the spec requires. The routine
/// first runs a `get` lookup to collect write tokens, then sends `put` with the
/// value to the closest nodes that handed out a token.
pub fn store_immutable(config: &Config, value: &[u8]) -> Result<[u8; 20], DhtError> {
    let item = Value::bytes(value.to_vec());
    let target = sha1::sha1(&bencode::encode_to_vec(&item));
    let (mut session, holders) = lookup_token_holders(&target, config, None)?;

    let mut pending: HashMap<u32, SocketAddr> = HashMap::new();
    for address in holders.into_iter().take(K) {
        let token = session.tokens[&address].clone();
        let transaction = session.next_transaction();
        let id = session.id_for(address).to_vec();
        let Some(socket) = session.socket_for(address) else {
            continue;
        };
        send_query(
            socket,
            address,
            transaction,
            "put",
            vec![
                ("id", Value::bytes(id)),
                ("token", Value::bytes(token)),
                ("v", item.clone()),
            ],
        )?;
        pending.insert(transaction, address);
    }
    drain(&mut session, &mut pending, config.timeout)?;
    Ok(target)
}

/// Store a signed mutable item and return its target.
///
/// The signature is sent as-is and the responder verifies it. Like
/// [`store_immutable`], a `get` lookup first collects write tokens and the
/// `put` goes to the closest token holders.
pub fn put_mutable(item: &MutableItem, config: &Config) -> Result<[u8; 20], DhtError> {
    put_mutable_item(item, config, None)
}

/// Store a mutable item, tagging every query with `topic` when it is set.
///
/// BEP 50 uses the same mutable wire format as BEP 44 but adds the topic target
/// to the top level of each message.
pub(super) fn put_mutable_item(
    item: &MutableItem,
    config: &Config,
    topic: Option<[u8; 20]>,
) -> Result<[u8; 20], DhtError> {
    let target = item.target();
    let value = Value::bytes(item.value.clone());
    let (mut session, holders) = lookup_token_holders(&target, config, topic.as_ref())?;

    let mut pending: HashMap<u32, SocketAddr> = HashMap::new();
    for address in holders.into_iter().take(K) {
        let token = session.tokens[&address].clone();
        let transaction = session.next_transaction();
        let id = session.id_for(address).to_vec();
        let Some(socket) = session.socket_for(address) else {
            continue;
        };
        let mut args = vec![
            ("id", Value::bytes(id)),
            ("token", Value::bytes(token)),
            ("k", Value::bytes(item.key.to_vec())),
            ("seq", Value::int(item.seq)),
            ("sig", Value::bytes(item.signature.to_vec())),
            ("v", value.clone()),
        ];
        // An empty salt is the same as none and is never sent.
        if let Some(salt) = item.salt.as_deref().filter(|salt| !salt.is_empty()) {
            args.push(("salt", Value::bytes(salt.to_vec())));
        }
        send_topic_query(socket, address, transaction, "put", args, topic.as_ref())?;
        pending.insert(transaction, address);
    }
    drain(&mut session, &mut pending, config.timeout)?;
    Ok(target)
}

/// Fetch an immutable BEP 44 item by its SHA-1 target.
///
/// Every value received is hashed again and only one whose bencoded form
/// matches `target` is accepted. Only bencode byte-string values can be
/// returned as a `Vec<u8>`; other bencoded types are skipped.
pub fn get_immutable(target: &[u8; 20], config: &Config) -> Result<Option<Vec<u8>>, DhtError> {
    lookup_item(target, config, None, None, |session| {
        session.immutable_value(target)
    })
}

/// Fetch a mutable item by its target, verifying it against `salt`.
///
/// As BEP 44 requires of requesters, a returned key must hash together with
/// `salt` to `target` and its signature must verify before the value is
/// accepted. Only bencode byte-string values can be returned as a `Vec<u8>`.
pub fn get_mutable(
    target: &[u8; 20],
    salt: Option<&[u8]>,
    config: &Config,
) -> Result<Option<Vec<u8>>, DhtError> {
    let salt = salt.unwrap_or(&[]);
    lookup_item(target, config, None, None, |session| {
        session.mutable_value(target, salt)
    })
}
