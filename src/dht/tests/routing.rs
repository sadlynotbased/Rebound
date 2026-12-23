//! Routing table, node-id and compact node encoding tests.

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
fn parses_and_packs_compact_nodes() {
    let nodes = vec![Node {
        id: [1; 20],
        address: "10.0.0.1:6881".parse().unwrap(),
    }];
    let packed = compact_nodes(&nodes);
    assert_eq!(packed.len(), 26);
    assert_eq!(parse_nodes(&packed), nodes);
}

#[test]
fn parses_and_packs_compact_nodes6() {
    let nodes = vec![Node {
        id: [3; 20],
        address: "[2001:db8::1]:6881".parse().unwrap(),
    }];
    let packed = compact_nodes6(&nodes);
    assert_eq!(packed.len(), 38);
    assert_eq!(parse_nodes6(&packed), nodes);
}

#[test]
fn rejects_invalid_compact_nodes6() {
    let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut zero_port = vec![1u8; 20];
    zero_port.extend_from_slice(&ip.octets());
    zero_port.extend_from_slice(&0u16.to_be_bytes());

    let mut unspecified = vec![2u8; 20];
    unspecified.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
    unspecified.extend_from_slice(&6881u16.to_be_bytes());

    let mut packed = zero_port;
    packed.extend_from_slice(&unspecified);
    assert!(parse_nodes6(&packed).is_empty());
}

#[test]
fn packs_only_matching_node_families() {
    let nodes = vec![
        Node {
            id: [1; 20],
            address: "10.0.0.1:6881".parse().unwrap(),
        },
        Node {
            id: [2; 20],
            address: "[2001:db8::2]:6882".parse().unwrap(),
        },
    ];
    assert_eq!(compact_nodes(&nodes).len(), 26);
    assert_eq!(compact_nodes6(&nodes).len(), 38);
}

#[test]
fn parses_nodes_and_nodes6_from_a_response() {
    let mut session = Session::open().unwrap();
    let has_ipv6 = session.has_ipv6();
    let from: SocketAddr = "127.0.0.1:6881".parse().unwrap();
    let v4 = Node {
        id: [3u8; 20],
        address: "127.0.0.3:6881".parse().unwrap(),
    };
    let v6 = Node {
        id: [4u8; 20],
        address: "[::1]:6881".parse().unwrap(),
    };
    let transaction = 5u32;
    let response = Value::dict([
        ("t", Value::bytes(transaction.to_be_bytes().to_vec())),
        ("y", Value::text("r")),
        (
            "r",
            Value::dict([
                ("id", Value::bytes(vec![9u8; 20])),
                (
                    "nodes",
                    Value::bytes(compact_nodes(std::slice::from_ref(&v4))),
                ),
                (
                    "nodes6",
                    Value::bytes(compact_nodes6(std::slice::from_ref(&v6))),
                ),
            ]),
        ),
    ]);
    handle_response(&mut session, from, response);

    assert!(session.nodes.contains(&v4));
    if has_ipv6 {
        assert!(session.nodes.contains(&v6));
    }
}

#[test]
fn crc32c_matches_known_vectors() {
    assert_eq!(crc32c(b""), 0);
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(
        crc32c(b"The quick brown fox jumps over the lazy dog"),
        0x2262_0404
    );
}

#[test]
fn node_id_prefix_matches_bep42_vectors() {
    // (IP, rand, first 21 bits of the example node id)
    let vectors = [
        ("124.31.75.21", 1u8, [0x5f, 0xbf, 0xb8]),
        ("21.75.31.124", 86, [0x5a, 0x3c, 0xe8]),
        ("65.23.51.170", 22, [0xa5, 0xd4, 0x30]),
        ("84.124.73.14", 65, [0x1b, 0x03, 0x20]),
        ("43.213.53.83", 90, [0xe5, 0x6f, 0x68]),
    ];
    for (ip, rand, prefix) in vectors {
        let ip: IpAddr = ip.parse().unwrap();
        let crc = id_crc(ip, rand & 0x7);
        assert_eq!((crc >> 24) as u8, prefix[0], "{ip}");
        assert_eq!(((crc >> 16) & 0xff) as u8, prefix[1], "{ip}");
        assert_eq!(((crc >> 8) & 0xf8) as u8, prefix[2], "{ip}");
    }
}

#[test]
fn validates_node_ids_against_addresses() {
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let crc = id_crc(ip, 3);
    let mut id = [0x33u8; 20];
    id[0] = (crc >> 24) as u8;
    id[1] = (crc >> 16) as u8;
    id[2] = ((crc >> 8) as u8 & 0xf8) | 0x03;
    id[19] = 0xfb; // low three bits are r = 3
    assert!(valid_node_id(&id, ip));

    // The same id is not valid for a different address.
    assert!(!valid_node_id(&id, "8.8.4.4".parse().unwrap()));
    // Flipping one of the checked prefix bits invalidates it.
    let mut bad = id;
    bad[0] ^= 0x80;
    assert!(!valid_node_id(&bad, ip));
}

#[test]
fn local_addresses_are_exempt_from_node_id_checks() {
    let id = [0x55u8; 20];
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "::1",
    ] {
        assert!(valid_node_id(&id, ip.parse().unwrap()), "{ip}");
    }
    assert!(!valid_node_id(&id, "8.8.8.8".parse().unwrap()));
}

#[test]
fn routing_table_rejects_mismatched_node_ids() {
    let mut session = Session::open().unwrap();
    let address: SocketAddr = "198.51.100.7:6881".parse().unwrap();
    let crc = id_crc(address.ip(), 2);
    let mut id = [0x21u8; 20];
    id[0] = (crc >> 24) as u8;
    id[1] = (crc >> 16) as u8;
    id[2] = ((crc >> 8) as u8 & 0xf8) | 0x02;
    id[19] = 0x0a; // low three bits are r = 2

    let mut bad = id;
    bad[0] ^= 0x01;
    session.add_node(Node { id: bad, address });
    assert!(session.nodes.is_empty());
    // It is still kept as a lookup candidate: non-compliant nodes can return
    // peers even though they are never served or trusted with a token.
    assert_eq!(session.lookup_nodes.len(), 1);

    session.add_node(Node { id, address });
    assert_eq!(session.nodes.len(), 1);
    // Once verified, the lookup-only entry is folded into the table.
    assert!(session.lookup_nodes.is_empty());
}

#[test]
fn lookup_candidates_include_unverified_nodes() {
    let mut session = Session::open().unwrap();
    let target = [0u8; 20];
    let verified: SocketAddr = "198.51.100.7:6881".parse().unwrap();
    let unverified: SocketAddr = "198.51.100.8:6881".parse().unwrap();
    session.add_node(Node {
        id: compliant_node_id(verified),
        address: verified,
    });
    session.add_node(Node {
        id: [0x42u8; 20],
        address: unverified,
    });
    assert_eq!(session.nodes.len(), 1);
    assert_eq!(session.lookup_nodes.len(), 1);

    let candidates = lookup_candidates(&session, &[], &HashSet::new(), &target);
    assert!(candidates.contains(&verified));
    assert!(candidates.contains(&unverified));

    // Serving node lists stays strict.
    let served = session.closest(&target, K, false);
    assert!(served.iter().all(|node| node.address != unverified));
}

#[test]
fn same_node_id_at_two_addresses_is_kept_once() {
    let mut session = Session::open().unwrap();
    let first: SocketAddr = "127.0.0.1:6881".parse().unwrap();
    let second: SocketAddr = "127.0.0.2:6881".parse().unwrap();
    let id = [7u8; 20];

    session.add_node(Node { id, address: first });
    session.add_node(Node {
        id,
        address: second,
    });

    // BEP 45: one identity is one routing-table slot, not two.
    assert_eq!(session.nodes.len(), 1);
    assert_eq!(session.nodes[0].id, id);
    // Neither address is known to be reachable, so the latest wins.
    assert_eq!(session.nodes[0].address, second);
}

#[test]
fn reachable_address_wins_over_an_alternate_one() {
    let mut session = Session::open().unwrap();
    let reachable: SocketAddr = "127.0.0.1:6881".parse().unwrap();
    let alternate: SocketAddr = "127.0.0.2:6881".parse().unwrap();
    let id = [8u8; 20];

    session.add_responder(id, reachable);
    // A node list mentions the same id at another address: keep the
    // address that actually answered.
    session.add_node(Node {
        id,
        address: alternate,
    });

    assert_eq!(session.nodes.len(), 1);
    assert_eq!(session.nodes[0].address, reachable);
}

#[test]
fn verified_response_evicts_conflicting_id() {
    let mut session = Session::open().unwrap();
    let from: SocketAddr = "127.0.0.1:6881".parse().unwrap();

    handle_response(&mut session, from, dht_response(1, [1u8; 20], None, None));
    assert_eq!(session.nodes[0].id, [1u8; 20]);

    // BEP 45: the same address presenting another id is evicted.
    handle_response(&mut session, from, dht_response(2, [2u8; 20], None, None));
    assert_eq!(session.nodes.len(), 1);
    assert_eq!(session.nodes[0].id, [2u8; 20]);
}

#[test]
fn derives_node_id_from_known_address() {
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    assert!(valid_node_id(&generate_id(Some(ip)), ip));
    let ip6: IpAddr = "2001:db8::7".parse().unwrap();
    assert!(valid_node_id(&generate_id(Some(ip6)), ip6));
    // Without an external address the id is random but still usable.
    assert_eq!(generate_id(None).len(), 20);
}

#[test]
fn node_id_for_matches_the_external_address() {
    for text in ["203.0.113.7", "2001:db8::7"] {
        let ip: IpAddr = text.parse().unwrap();
        assert!(valid_node_id(&node_id_for(ip), ip), "{ip}");
    }
}

#[test]
fn config_external_ip_shapes_the_session_id() {
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let config = Config {
        external_ip: Some(ip),
        ..Config::default()
    };
    let session = Session::open_for(&config).unwrap();
    assert!(valid_node_id(&session.id, ip));
}

#[test]
fn without_an_external_ip_the_id_is_random() {
    assert_eq!(Config::default().external_ip, None);
    let first = Session::open().unwrap().id;
    let second = Session::open().unwrap().id;
    // A random id is not tied to an address, so two sessions differ.
    assert_ne!(first, second);
}

#[test]
fn sibling_ids_differ_in_high_order_bits() {
    let base = [0x11u8; 20];
    let sibling = sibling_id(&base);
    assert_ne!(sibling, base);
    // Incrementing in reverse bit order flips the highest zero bit first.
    assert_eq!(sibling[0], 0x91);
    assert_eq!(&sibling[1..], &base[1..]);
}

#[test]
fn each_socket_has_its_own_node_id() {
    let session = Session::open().unwrap();
    assert_ne!(session.id, session.id6);
    assert_eq!(
        session.id_for("192.0.2.1:6881".parse().unwrap()),
        &session.id
    );
    assert_eq!(
        session.id_for("[2001:db8::1]:6881".parse().unwrap()),
        &session.id6
    );
}
