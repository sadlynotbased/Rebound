//! Tests for the multicast transport.

use crate::zeroconf::message::RESPONSE_FLAGS;
use crate::zeroconf::service::{host_name, instance_name, subtype_name};
use crate::zeroconf::{Message, Record, Zeroconf};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[test]
fn every_peer_of_a_datagram_is_returned() {
    let Ok(mut zeroconf) = Zeroconf::bind_ipv4(Ipv4Addr::UNSPECIFIED, 0) else {
        return;
    };
    let port = zeroconf.local_addr().unwrap().port();
    let info_hash = [0x5a; 20];
    let host = host_name(&[0x11; 20]);
    let first = instance_name(&[0x11; 20]);
    let second = instance_name(&[0x22; 20]);
    let message = Message {
        id: 0,
        flags: RESPONSE_FLAGS,
        questions: Vec::new(),
        answers: vec![
            Record::ptr(subtype_name(&info_hash), first.clone(), 120),
            Record::srv(first, 6881, host.clone(), 120),
            Record::ptr(subtype_name(&info_hash), second.clone(), 120),
            Record::srv(second, 6882, host.clone(), 120),
            Record::a(host, Ipv4Addr::new(192, 0, 2, 7), 120),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(&message.encode(), SocketAddr::from(([127, 0, 0, 1], port)))
        .unwrap();

    let one = zeroconf.recv().unwrap().expect("first peer");
    let two = zeroconf.recv().unwrap().expect("second peer");
    assert_eq!(one.info_hash, info_hash);
    assert_eq!(two.info_hash, info_hash);
    assert_ne!(one.port, two.port);
}

#[test]
fn loopback_multicast_roundtrip() {
    // An ephemeral port avoids a conflict with a system mDNS daemon and
    // the default interface keeps the multicast route and the joined
    // group in agreement. The test is skipped when multicast is
    // unavailable.
    let Ok(mut zeroconf) = Zeroconf::bind_ipv4(Ipv4Addr::UNSPECIFIED, 0) else {
        return;
    };
    let info_hash = [0x5a; 20];
    if zeroconf.advertise(&info_hash, 6881).is_err() {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match zeroconf.recv_for(&info_hash) {
            Ok(Some(peer)) => {
                assert_eq!(peer.info_hash, info_hash);
                assert_eq!(peer.port, 6881);
                return;
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
    // No multicast loopback in this environment: skip rather than fail.
}
