//! Session message handling, tokens and read-only node tests.

use super::*;

use crate::bencode::{self, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use super::super::feeds::*;
use super::super::helpers::*;
use super::super::items::*;
use super::super::lookup::*;
use super::super::session::*;
use super::super::topics::*;
use super::super::types::*;
use super::support::*;

#[test]
fn responses_include_requester_ip() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let client_address = client.local_addr().unwrap();

    let query = Value::dict([
        ("t", Value::text("ip")),
        ("y", Value::text("q")),
        ("q", Value::text("ping")),
        ("a", Value::dict([("id", Value::bytes(vec![1u8; 20]))])),
    ]);
    session.handle(
        &bencode::encode_to_vec(&query),
        client_address,
        &mut HashMap::new(),
    );

    let mut buffer = [0u8; 4096];
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = bencode::decode(&buffer[..size]).unwrap();
    let ip = response.get("ip").and_then(Value::as_bytes).unwrap();
    // Compact IPv4 address followed by the big-endian port.
    assert_eq!(ip.len(), 6);
    assert_eq!(ip, compact_address(client_address).as_slice());
}

#[test]
fn tokens_are_stable_per_ip() {
    let session = Session::open().unwrap();
    let first = session.token_for("192.0.2.1".parse().unwrap());
    let second = session.token_for("192.0.2.1".parse().unwrap());
    let other = session.token_for("192.0.2.2".parse().unwrap());
    assert_eq!(first, second);
    assert_ne!(first, other);
    assert_eq!(first.len(), 8);
}

#[test]
fn answers_get_peers_queries() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let client_address = client.local_addr().unwrap();

    let query = Value::dict([
        ("t", Value::text("aa")),
        ("y", Value::text("q")),
        ("q", Value::text("get_peers")),
        (
            "a",
            Value::dict([
                ("id", Value::bytes(vec![1u8; 20])),
                ("info_hash", Value::bytes(vec![2u8; 20])),
            ]),
        ),
    ]);
    session.handle(
        &bencode::encode_to_vec(&query),
        client_address,
        &mut HashMap::new(),
    );

    let mut buffer = [0u8; 4096];
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = bencode::decode(&buffer[..size]).unwrap();
    assert_eq!(response.get("t").unwrap().as_str(), Some("aa"));
    let body = response.get("r").unwrap();
    assert_eq!(body.get("id").unwrap().as_bytes(), Some(&session.id[..]));
    assert!(body.get("token").is_some());
    assert!(body.get("nodes").is_some());
}

#[test]
fn rejects_announce_with_bad_token() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let client_address = client.local_addr().unwrap();

    let query = Value::dict([
        ("t", Value::text("bb")),
        ("y", Value::text("q")),
        ("q", Value::text("announce_peer")),
        (
            "a",
            Value::dict([
                ("id", Value::bytes(vec![1u8; 20])),
                ("info_hash", Value::bytes(vec![2u8; 20])),
                ("port", Value::int(6881)),
                ("token", Value::text("wrong")),
            ]),
        ),
    ]);
    session.handle(
        &bencode::encode_to_vec(&query),
        client_address,
        &mut HashMap::new(),
    );

    let mut buffer = [0u8; 4096];
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = bencode::decode(&buffer[..size]).unwrap();
    assert_eq!(response.get("y").unwrap().as_str(), Some("e"));
    assert!(session.stored.is_empty());
}

#[test]
fn parses_read_only_flag() {
    assert!(is_read_only(&Value::dict([("ro", Value::int(1))])));
    // Absent flag means a normal node.
    assert!(!is_read_only(&Value::dict([(
        "id",
        Value::bytes(vec![1u8; 20])
    )])));
    // Only the integer 1 marks a node read-only.
    for invalid in [Value::int(0), Value::int(2), Value::text("1")] {
        assert!(!is_read_only(&Value::dict([("ro", invalid)])));
    }
}

#[test]
fn read_only_nodes_are_kept_out_of_the_routing_table() {
    let mut session = Session::open().unwrap();
    let from: SocketAddr = "198.51.100.7:6881".parse().unwrap();
    let id = compliant_node_id(from);

    // A normal node is added.
    handle_response(&mut session, from, dht_response(1, id, None, None));
    assert_eq!(session.nodes.len(), 1);

    // The same node reporting `ro` is removed again.
    handle_response(&mut session, from, dht_response(2, id, None, Some(1)));
    assert!(session.nodes.is_empty());

    // `ro` = 0 does not mark a node read-only.
    handle_response(&mut session, from, dht_response(3, id, None, Some(0)));
    assert_eq!(session.nodes.len(), 1);
}

#[test]
fn get_peers_response_stays_within_a_datagram() {
    let mut session = Session::open().unwrap();
    let info_hash = [7u8; 20];
    let now = Instant::now();
    let entries = session.stored.entry(info_hash).or_default();
    for index in 0..300u16 {
        let address = SocketAddr::from(([10, 0, (index >> 8) as u8, index as u8], 6881));
        entries.push(StoredPeer {
            address,
            seed: false,
            seen: now,
        });
    }

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let request = query(
        "get_peers",
        "gp",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("info_hash", Value::bytes(info_hash.to_vec())),
        ],
    );
    let reply = exchange(&mut session, &client, &request);
    let values = reply
        .get("r")
        .and_then(|body| body.get("values"))
        .and_then(Value::as_list)
        .expect("peers are returned");
    assert_eq!(values.len(), MAX_VALUES);
    assert!(bencode::encode_to_vec(&reply).len() < 4096);
}

#[test]
fn ignores_a_response_from_an_address_it_did_not_query() {
    let mut session = Session::open().unwrap();
    let queried: SocketAddr = "198.51.100.1:6881".parse().unwrap();
    let spoofed: SocketAddr = "198.51.100.2:6881".parse().unwrap();
    let id = compliant_node_id(spoofed);
    let response = dht_response(7, id, Some("tok"), None);
    let mut pending = HashMap::new();
    pending.insert(7u32, queried);

    session.handle(&bencode::encode_to_vec(&response), spoofed, &mut pending);

    // The unqueried source is not trusted, and its transaction id does not
    // consume the pending query: the real answer can still arrive.
    assert!(!session.nodes.iter().any(|node| node.address == spoofed));
    assert!(!session.tokens.contains_key(&spoofed));
    assert_eq!(pending.get(&7), Some(&queried));
}

#[test]
fn discards_tokens_from_read_only_nodes() {
    let mut session = Session::open().unwrap();
    let from: SocketAddr = "198.51.100.7:6881".parse().unwrap();
    let id = compliant_node_id(from);

    handle_response(&mut session, from, dht_response(1, id, Some("tok"), None));
    assert!(session.tokens.contains_key(&from));

    // A later read-only response drops the token so announce_peer cannot
    // use it.
    handle_response(
        &mut session,
        from,
        dht_response(2, id, Some("tok"), Some(1)),
    );
    assert!(!session.tokens.contains_key(&from));
}
