//! Unit tests for local tracker discovery.

use super::message::RESPONSE_FLAGS;
use super::name::{decode_name, encode_name, MAX_JUMPS, MAX_LABELS};
use super::*;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

fn name(text: &str) -> Name {
    Name::parse(text).unwrap()
}

fn instance_name() -> Name {
    name("cache._bittorrent-tracker._tcp.local.")
}

fn tracker_response() -> Message {
    let instance = instance_name();
    let host = name("cache.local.");
    Message {
        id: 0,
        flags: RESPONSE_FLAGS,
        questions: Vec::new(),
        answers: vec![
            Record::ptr(service_name(), instance.clone(), 120),
            Record::srv(instance, 6969, host.clone(), 120),
        ],
        authorities: Vec::new(),
        additionals: vec![
            Record::a(host.clone(), Ipv4Addr::new(192, 0, 2, 10), 120),
            Record::aaaa(host, "fe80::1".parse().unwrap(), 120),
        ],
    }
}

#[test]
fn builds_service_names() {
    let service = service_name();
    assert_eq!(service.to_string(), SERVICE_TYPE);
    assert_eq!(
        service.labels(),
        &[
            "_bittorrent-tracker".to_string(),
            "_tcp".to_string(),
            "local".to_string()
        ]
    );
    assert!(service.ends_with(&name("_tcp.local.")));

    // The unicast form from BEP 22 prepends the service labels to the
    // domain returned by the reverse lookup.
    let domain = name("adsl-69-107-0-14.dsl.pltn13.pacbell.net.");
    assert_eq!(
        srv_name(&domain).to_string(),
        "_bittorrent-tracker._tcp.adsl-69-107-0-14.dsl.pltn13.pacbell.net."
    );
}

#[test]
fn encodes_and_decodes_a_query() {
    let message = Message::query(service_name(), TYPE_PTR);
    let decoded = Message::decode(&message.encode()).unwrap();
    assert_eq!(decoded.id, 0);
    assert!(!decoded.is_response());
    assert_eq!(decoded.questions.len(), 1);
    assert_eq!(decoded.questions[0].name, service_name());
    assert_eq!(decoded.questions[0].qtype, TYPE_PTR);
    assert_eq!(decoded.questions[0].qclass, CLASS_IN);
    assert!(decoded.answers.is_empty());
}

#[test]
fn parses_tracker_urls_from_mdns_response() {
    let trackers = parse_trackers(&tracker_response(), None);
    assert_eq!(trackers.len(), 2);
    let urls: Vec<String> = trackers.iter().map(Tracker::announce_url).collect();
    assert!(urls.contains(&"http://192.0.2.10:6969/announce".to_string()));
    assert!(urls.contains(&"http://[fe80::1]:6969/announce".to_string()));
    assert_eq!(
        trackers[0].socket_addr(),
        SocketAddr::new(trackers[0].address, 6969)
    );
}

#[test]
fn ignores_unrelated_services() {
    let instance = instance_name();
    let host = name("cache.local.");
    // A PTR for another service, even with a matching SRV, is ignored.
    let unrelated = Message {
        answers: vec![
            Record::ptr(name("_other._tcp.local."), instance.clone(), 120),
            Record::srv(instance.clone(), 6969, host.clone(), 120),
            Record::a(host.clone(), Ipv4Addr::new(192, 0, 2, 10), 120),
        ],
        flags: RESPONSE_FLAGS,
        ..Message::default()
    };
    assert!(parse_trackers(&unrelated, None).is_empty());

    // Our service without an SRV record yields no tracker.
    let no_srv = Message::response(vec![Record::ptr(service_name(), instance, 120)]);
    assert!(parse_trackers(&no_srv, None).is_empty());

    // A query is never parsed as a response.
    let query = Message::query(service_name(), TYPE_PTR);
    assert!(parse_trackers(&query, None).is_empty());

    // A zero port is not usable.
    let zero_port = Message::response(vec![
        Record::ptr(service_name(), instance_name(), 120),
        Record::srv(instance_name(), 0, host, 120),
    ]);
    assert!(parse_trackers(&zero_port, None).is_empty());
}

#[test]
fn falls_back_to_the_packet_source() {
    let message = Message::response(vec![
        Record::ptr(service_name(), instance_name(), 120),
        Record::srv(instance_name(), 6969, name("cache.local."), 120),
    ]);
    let source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let trackers = parse_trackers(&message, Some(source));
    assert_eq!(trackers.len(), 1);
    assert_eq!(trackers[0].address, source);
    assert_eq!(
        trackers[0].announce_url(),
        "http://198.51.100.9:6969/announce"
    );
}

#[test]
fn rejects_malformed_messages() {
    let cases: &[&[u8]] = &[
        // Empty and truncated header.
        &[],
        &[0; 11],
        // Header claims a question but there is none.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        // Truncated question name.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a'],
        // Reserved label type.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 1, 0, 1],
        // Compression pointer pointing at itself.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 12, 0, 1],
        // Compression pointer pointing forwards.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x10, 0, 12, 0, 1],
        // Record with rdata longer than the message.
        &[
            0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2,
        ],
        // Impossible section counts.
        &[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ];
    for case in cases {
        assert!(Message::decode(case).is_none(), "{case:?}");
    }

    // Truncating a valid response anywhere in the last record fails
    // cleanly instead of panicking.
    let encoded = tracker_response().encode();
    for cut in [0, 5, 11, encoded.len() - 1] {
        assert!(Message::decode(&encoded[..cut]).is_none(), "cut {cut}");
    }

    // Decoded but empty messages are ignored by the tracker parser.
    assert!(parse_trackers(&Message::response(Vec::new()), None).is_empty());
}

#[test]
fn rejects_too_many_labels_and_pointer_chains() {
    // A name of MAX_LABELS + 1 one-byte labels is too long.
    let mut bytes = Vec::new();
    for _ in 0..(MAX_LABELS + 1) {
        bytes.push(1);
        bytes.push(b'a');
    }
    bytes.push(0);
    let mut offset = 0;
    assert!(decode_name(&bytes, &mut offset).is_none());

    // A chain of backwards pointers longer than MAX_JUMPS is cut off.
    let mut bytes = vec![0u8]; // the root name at offset 0
    let mut last = 0usize;
    for _ in 0..=MAX_JUMPS {
        let here = bytes.len();
        bytes.extend_from_slice(&(0xc000u16 | last as u16).to_be_bytes());
        last = here;
    }
    let mut offset = last;
    assert!(decode_name(&bytes, &mut offset).is_none());
}

#[test]
fn compression_registers_only_fully_written_suffixes() {
    // Too long for one wire name, so encoding stops part-way through.
    let long = Name::new((0..100).map(|index| format!("label{index:03}")));
    let mut out = Vec::new();
    let mut names = HashMap::new();
    encode_name(&long, &mut out, &mut names);
    assert!(!names.is_empty());
    for (suffix, offset) in &names {
        let mut offset = usize::from(*offset);
        let decoded = decode_name(&out, &mut offset).unwrap();
        assert_eq!(decoded.labels(), suffix.as_slice());
    }
}

#[test]
fn invalid_labels_are_dropped_from_names() {
    let name = Name::new(vec![
        "a".to_string(),
        String::new(),
        "b".repeat(64),
        "c".to_string(),
    ]);
    assert_eq!(name.labels(), &["a".to_string(), "c".to_string()]);
}

#[test]
fn loopback_multicast_discovers_a_tracker() {
    // An ephemeral port avoids a conflict with a system mDNS daemon and
    // the default interface keeps the multicast route and the joined
    // group in agreement. The test is skipped when multicast is
    // unavailable.
    let Ok(local) = LocalTracker::bind_ipv4(Ipv4Addr::UNSPECIFIED, 0) else {
        return;
    };
    // Queue a response before browsing; the query is sent afterwards.
    if local.send(&tracker_response()).is_err() {
        return;
    }
    let Ok(found) = local.discover(Duration::from_millis(750)) else {
        return;
    };
    // No multicast loopback in this environment: skip rather than fail.
    if let Some(tracker) = found.first() {
        assert_eq!(tracker.port, 6969);
        assert!(tracker.announce_url().starts_with("http://"));
    }
}
