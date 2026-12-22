//! Tests for parsing and merging discovered peers.

use super::{announcement_message, INFO_HASH, PEER_ID};

use crate::zeroconf::message::{Message, TYPE_PTR};
use crate::zeroconf::peer::{dedupe_peers, parse_peers, Peer};
use crate::zeroconf::service::{host_name, subtype_name};
use crate::zeroconf::transport::announcement;
use crate::zeroconf::RECORD_TTL;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn discovers_peers_from_announcements() {
    let message = announcement_message();
    let peers = parse_peers(&message, Some(&INFO_HASH), None);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_id, PEER_ID);
    assert_eq!(peers[0].info_hash, INFO_HASH);
    assert_eq!(peers[0].port, 6881);
    assert_eq!(
        peers[0].addresses,
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]
    );
    assert_eq!(
        peers[0].socket_addrs().collect::<Vec<_>>(),
        vec!["192.0.2.7:6881".parse().unwrap()]
    );
    // A different torrent filters it out, and queries are never peers.
    assert!(parse_peers(&message, Some(&[0x33; 20]), None).is_empty());
    let query = Message::query(subtype_name(&INFO_HASH), TYPE_PTR);
    assert!(parse_peers(&query, None, None).is_empty());
}

#[test]
fn falls_back_to_the_packet_source() {
    let message = announcement(
        &PEER_ID,
        &INFO_HASH,
        6881,
        &host_name(&PEER_ID),
        &[],
        RECORD_TTL,
    );
    let source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let peers = parse_peers(&message, None, Some(source));
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].addresses, vec![source]);
}

#[test]
fn dedupes_peers_and_merges_addresses() {
    let peer = |address| Peer {
        peer_id: PEER_ID,
        info_hash: INFO_HASH,
        port: 6881,
        addresses: vec![address],
    };
    let merged = dedupe_peers(vec![
        peer(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        peer(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        peer(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
    ]);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].addresses.len(), 2);
}
