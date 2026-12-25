//! Iterative lookup tests.

use super::*;

use std::thread;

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
fn finds_peers_and_announces() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_address = server.local_addr().unwrap();
    let peer: SocketAddr = "127.0.0.1:51413".parse().unwrap();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];

        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(query.get("q").and_then(Value::as_str), Some("get_peers"));
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        let mut peer_bytes = match peer {
            SocketAddr::V4(address) => address.ip().octets().to_vec(),
            SocketAddr::V6(_) => unreachable!(),
        };
        peer_bytes.extend_from_slice(&peer.port().to_be_bytes());
        let mut scrape = [0u8; SCRAPE_BYTES];
        bloom_insert(&mut scrape, peer.ip());
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("token", Value::text("tok")),
                    ("values", Value::list(vec![Value::bytes(peer_bytes)])),
                    ("BFpe", Value::bytes(scrape.to_vec())),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();

        let (size, _) = server.recv_from(&mut buffer).unwrap();
        bencode::decode(&buffer[..size]).unwrap()
    });

    let info_hash = [9u8; 20];
    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 6000,
        scrape: true,
        external_ip: None,
    };
    let lookup = find_peers(&info_hash, &config).unwrap();
    assert_eq!(lookup.peers, vec![peer]);
    assert_eq!(lookup.scrape.map(|estimate| estimate.peers), Some(1));
    assert!(lookup.announced);

    let announce = server_thread.join().unwrap();
    assert_eq!(
        announce.get("q").and_then(Value::as_str),
        Some("announce_peer")
    );
    let args = announce.get("a").unwrap();
    assert_eq!(
        args.get("info_hash").unwrap().as_bytes(),
        Some(&info_hash[..])
    );
    assert_eq!(args.get("port").unwrap().as_int(), Some(6000));
    assert_eq!(args.get("token").unwrap().as_str(), Some("tok"));
}

#[test]
fn finds_peers_over_ipv6_when_available() {
    // Skip on hosts without usable IPv6 so the suite stays portable.
    if UdpSocket::bind("[::]:0").is_err() {
        return;
    }
    let Ok(server) = UdpSocket::bind("[::1]:0") else {
        return;
    };
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let peer: SocketAddr = "[::1]:51413".parse().unwrap();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(query.get("q").and_then(Value::as_str), Some("get_peers"));
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        let mut peer_bytes = match peer {
            SocketAddr::V4(address) => address.ip().octets().to_vec(),
            SocketAddr::V6(address) => address.ip().octets().to_vec(),
        };
        peer_bytes.extend_from_slice(&peer.port().to_be_bytes());
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("values", Value::list(vec![Value::bytes(peer_bytes)])),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    let lookup = find_peers(&[5u8; 20], &config).unwrap();
    assert_eq!(lookup.peers, vec![peer]);
    server_thread.join().unwrap();
}

#[test]
fn lookup_queries_nodes_returned_by_a_fake_node() {
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let first_address = first.local_addr().unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let second_address = second.local_addr().unwrap();
    let peer: SocketAddr = "127.0.0.1:51413".parse().unwrap();

    let first_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = first.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(query.get("q").and_then(Value::as_str), Some("get_peers"));
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        // Hand out one node; the lookup has to query it next.
        let nodes = compact_nodes(&[Node {
            id: [8u8; 20],
            address: second_address,
        }]);
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("nodes", Value::bytes(nodes)),
                ]),
            ),
        ]);
        first
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let second_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = second.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(query.get("q").and_then(Value::as_str), Some("get_peers"));
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        let mut peer_bytes = match peer {
            SocketAddr::V4(address) => address.ip().octets().to_vec(),
            SocketAddr::V6(_) => unreachable!(),
        };
        peer_bytes.extend_from_slice(&peer.port().to_be_bytes());
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![8u8; 20])),
                    ("values", Value::list(vec![Value::bytes(peer_bytes)])),
                ]),
            ),
        ]);
        second
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let config = Config {
        bootstrap: vec![first_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    let lookup = find_peers(&[5u8; 20], &config).unwrap();
    assert_eq!(lookup.peers, vec![peer]);
    first_thread.join().unwrap();
    second_thread.join().unwrap();
}

#[test]
fn streaming_lookup_reports_peers_as_they_arrive() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_address = server.local_addr().unwrap();
    let peer: SocketAddr = "127.0.0.1:51413".parse().unwrap();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(query.get("q").and_then(Value::as_str), Some("get_peers"));
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        let mut peer_bytes = match peer {
            SocketAddr::V4(address) => address.ip().octets().to_vec(),
            SocketAddr::V6(_) => unreachable!(),
        };
        peer_bytes.extend_from_slice(&peer.port().to_be_bytes());
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("token", Value::text("tok")),
                    ("values", Value::list(vec![Value::bytes(peer_bytes)])),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
        // The lookup goes on to more rounds; never answer them.
    });

    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    let mut streamed: Vec<Vec<SocketAddr>> = Vec::new();
    let lookup = find_peers_streaming(&[5u8; 20], &config, &mut |batch| {
        streamed.push(batch.to_vec())
    })
    .unwrap();
    // The peer was handed over while the lookup was still running, not only
    // once it finished.
    assert!(streamed.iter().any(|batch| batch.contains(&peer)));
    assert_eq!(lookup.peers, vec![peer]);
    server_thread.join().unwrap();
}

#[test]
fn an_unresponsive_bootstrap_does_not_stall_the_lookup() {
    // A bootstrap that never answers must not hold its pending query until
    // the lookup deadline: the query expires and the lookup ends right
    // after, instead of waiting out MAX_ROUNDS timeouts.
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_address = server.local_addr().unwrap();

    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(200),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    let started = Instant::now();
    let lookup = find_peers(&[4u8; 20], &config).unwrap();
    assert!(started.elapsed() < config.timeout * 4);
    assert!(lookup.peers.is_empty());
    assert!(!lookup.announced);
}

#[test]
fn find_peers_is_the_non_streaming_case() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_address = server.local_addr().unwrap();
    let peer: SocketAddr = "127.0.0.1:51413".parse().unwrap();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        let mut peer_bytes = match peer {
            SocketAddr::V4(address) => address.ip().octets().to_vec(),
            SocketAddr::V6(_) => unreachable!(),
        };
        peer_bytes.extend_from_slice(&peer.port().to_be_bytes());
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("values", Value::list(vec![Value::bytes(peer_bytes)])),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    // The plain lookup still works on top of the streaming implementation.
    let lookup = find_peers(&[3u8; 20], &config).unwrap();
    assert_eq!(lookup.peers, vec![peer]);
    server_thread.join().unwrap();
}

#[test]
fn does_not_announce_to_read_only_nodes() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let server_address = server.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let query = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(query.get("q").and_then(Value::as_str), Some("get_peers"));
        let transaction = query.get("t").unwrap().as_bytes().unwrap().to_vec();
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            ("ro", Value::int(1)),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("token", Value::text("tok")),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
        // No announce_peer may follow a read-only token.
        assert!(server.recv_from(&mut buffer).is_err());
    });

    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 6000,
        scrape: false,
        external_ip: None,
    };
    let lookup = find_peers(&[9u8; 20], &config).unwrap();
    assert!(!lookup.announced);
    server_thread.join().unwrap();
}
