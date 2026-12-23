//! Shared helpers for the DHT unit tests.

#![allow(unused_imports)]

use crate::bencode::{self, Value};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use super::super::feeds::*;
use super::super::helpers::*;
use super::super::items::*;
use super::super::lookup::*;
use super::super::session::*;
use super::super::topics::*;
use super::super::types::*;

pub(super) fn from_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).unwrap() as u8;
            let low = (pair[1] as char).to_digit(16).unwrap() as u8;
            (high << 4) | low
        })
        .collect()
}

/// A BEP 42 compliant node id for `address`, using r = 2.
pub(super) fn compliant_node_id(address: SocketAddr) -> [u8; 20] {
    let crc = id_crc(address.ip(), 2);
    let mut id = [0x21u8; 20];
    id[0] = (crc >> 24) as u8;
    id[1] = (crc >> 16) as u8;
    id[2] = ((crc >> 8) as u8 & 0xf8) | 0x02;
    id[19] = 0x0a; // low three bits are r = 2
    id
}

/// A KRPC response with an optional token and optional top-level `ro`.
pub(super) fn dht_response(
    transaction: u32,
    id: [u8; 20],
    token: Option<&str>,
    ro: Option<i64>,
) -> Value {
    let mut body: Vec<(&str, Value)> = vec![("id", Value::bytes(id.to_vec()))];
    if let Some(token) = token {
        body.push(("token", Value::text(token)));
    }
    let mut message: Vec<(&str, Value)> = vec![
        ("t", Value::bytes(transaction.to_be_bytes().to_vec())),
        ("y", Value::text("r")),
        ("r", Value::dict(body)),
    ];
    if let Some(ro) = ro {
        message.push(("ro", Value::int(ro)));
    }
    Value::dict(message)
}

/// Feed one response to the session as if it came from `from`.
pub(super) fn handle_response(session: &mut Session, from: SocketAddr, response: Value) {
    let transaction = response
        .get("t")
        .and_then(Value::as_bytes)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_be_bytes)
        .unwrap();
    let mut pending = HashMap::new();
    pending.insert(transaction, from);
    session.handle(&bencode::encode_to_vec(&response), from, &mut pending);
}

/// A KRPC query with a name and an already built argument dictionary.
pub(super) fn query(name: &str, transaction: &str, args: Vec<(&str, Value)>) -> Value {
    Value::dict([
        ("t", Value::text(transaction)),
        ("y", Value::text("q")),
        ("q", Value::text(name)),
        ("a", Value::dict(args)),
    ])
}

/// Send a query to `session` as if it came from `client`, then read the
/// single reply.
pub(super) fn exchange(session: &mut Session, client: &UdpSocket, message: &Value) -> Value {
    let client_address = client.local_addr().unwrap();
    session.handle(
        &bencode::encode_to_vec(message),
        client_address,
        &mut HashMap::new(),
    );
    let mut buffer = [0u8; 4096];
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    bencode::decode(&buffer[..size]).unwrap()
}

/// A deterministic Ed25519 keypair for signing test items.
pub(super) fn test_keypair(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

/// Build a mutable item signed by `key_pair`.
pub(super) fn signed_item(
    key_pair: &Ed25519KeyPair,
    salt: Option<&[u8]>,
    seq: i64,
    value: &[u8],
) -> MutableItem {
    let key: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();
    let mut item = MutableItem {
        key,
        salt: salt.map(<[u8]>::to_vec),
        seq,
        value: value.to_vec(),
        signature: [0; 64],
    };
    let signature = key_pair.sign(&item.signing_buffer());
    item.signature.copy_from_slice(signature.as_ref());
    item
}

/// Build a signed BEP 49 feed revision pointing at `info_hash`.
pub(super) fn signed_feed(
    key_pair: &Ed25519KeyPair,
    salt: Option<&[u8]>,
    seq: i64,
    info_hash: &[u8; 20],
) -> MutableItem {
    signed_item(key_pair, salt, seq, &feed_value(info_hash))
}

/// Send `item` to `session` as a mutable `put` and return the reply.
pub(super) fn put_mutable_to(
    session: &mut Session,
    client: &UdpSocket,
    item: &MutableItem,
) -> Value {
    let token = session.token_for(client.local_addr().unwrap().ip());
    let mut args = vec![
        ("id", Value::bytes(vec![1u8; 20])),
        ("token", Value::bytes(token)),
        ("k", Value::bytes(item.key.to_vec())),
        ("seq", Value::int(item.seq)),
        ("sig", Value::bytes(item.signature.to_vec())),
        ("v", Value::bytes(item.value.clone())),
    ];
    if let Some(salt) = &item.salt {
        args.push(("salt", Value::bytes(salt.clone())));
    }
    exchange(session, client, &query("put", "mp", args))
}

/// A config that bootstraps from one local fake node.
pub(super) fn local_config(address: SocketAddr) -> Config {
    Config {
        bootstrap: vec![address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    }
}

/// A KRPC query with an optional BEP 50 topic field.
pub(super) fn topic_query(
    name: &str,
    transaction: &str,
    args: Vec<(&str, Value)>,
    topic: Option<&[u8]>,
) -> Value {
    let mut entries: Vec<(Vec<u8>, Value)> = vec![
        (b"t".to_vec(), Value::text(transaction)),
        (b"y".to_vec(), Value::text("q")),
        (b"q".to_vec(), Value::text(name)),
        (b"a".to_vec(), Value::dict(args)),
    ];
    if let Some(topic) = topic {
        entries.push((b"c".to_vec(), Value::bytes(topic.to_vec())));
    }
    Value::dict(entries)
}

/// Send `item` to `session` as a topic `put` and return the reply.
pub(super) fn put_topic_to(
    session: &mut Session,
    client: &UdpSocket,
    topic: &[u8; 20],
    item: &MutableItem,
) -> Value {
    let token = session.token_for(client.local_addr().unwrap().ip());
    let mut args = vec![
        ("id", Value::bytes(vec![1u8; 20])),
        ("token", Value::bytes(token)),
        ("k", Value::bytes(item.key.to_vec())),
        ("seq", Value::int(item.seq)),
        ("sig", Value::bytes(item.signature.to_vec())),
        ("v", Value::bytes(item.value.clone())),
    ];
    if let Some(salt) = &item.salt {
        args.push(("salt", Value::bytes(salt.clone())));
    }
    exchange(
        session,
        client,
        &topic_query("put", "tp", args, Some(topic)),
    )
}
