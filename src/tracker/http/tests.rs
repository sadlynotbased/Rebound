use super::fetch::*;
use super::parse::*;
use super::query::*;
use crate::bencode::{self, Value};
use crate::tracker::{obfuscation, AnnounceRequest, Event, ScrapeStats, TrackerError};
use crate::util;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
fn request() -> AnnounceRequest {
    AnnounceRequest {
        info_hash: [0x11; 20],
        peer_id: [0x22; 20],
        port: 6881,
        uploaded: 0,
        downloaded: 0,
        left: 0,
        event: Event::Started,
    }
}

#[test]
fn announce_query_includes_ipv6_when_known() {
    let ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let params = announce_params(&request(), Some(ipv6));
    assert!(params.contains(&format!("ipv6={ipv6}")));
    // The BEP 7 key accompanies it, and the IPv4 announce fields remain.
    assert!(params.iter().any(|param| param.starts_with("key=")));
    assert!(params.contains(&"compact=1".to_string()));
    assert!(params.contains(&"port=6881".to_string()));
    assert!(params.contains(&"event=started".to_string()));
}

#[test]
fn announce_query_omits_ipv6_when_unknown() {
    let params = announce_params(&request(), None);
    assert!(!params.iter().any(|param| param.starts_with("ipv6=")));
    assert!(params.iter().any(|param| param.starts_with("key=")));
}

#[test]
fn announce_key_is_stable_per_torrent() {
    let first = request();
    let mut other = request();
    other.port = 7000;
    assert_eq!(first.key(), other.key());
    other.info_hash = [0x33; 20];
    assert_ne!(first.key(), other.key());
}

#[test]
fn parses_compact_peers() {
    let mut peers = Vec::new();
    parse_compact_v4(&[127, 0, 0, 1, 0x1a, 0xe1, 0, 0, 0, 0, 0, 0], &mut peers);
    assert_eq!(peers, vec!["127.0.0.1:6881".parse().unwrap()]);
}

#[test]
fn parses_compact_peers6() {
    let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let mut bytes = address.octets().to_vec();
    bytes.extend_from_slice(&6881u16.to_be_bytes());
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        ("peers6", Value::bytes(bytes)),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(
        response.peers,
        vec![SocketAddr::new(IpAddr::V6(address), 6881)]
    );
}

#[test]
fn parses_dictionary_peers6() {
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        (
            "peers6",
            Value::List(vec![Value::dict([
                ("ip", Value::text("2001:db8::2")),
                ("port", Value::int(6882)),
            ])]),
        ),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(response.peers, vec!["[2001:db8::2]:6882".parse().unwrap()]);
}

#[test]
fn ignores_invalid_compact_peers6_entries() {
    let mut bytes = Vec::new();
    // Unspecified address.
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend_from_slice(&6881u16.to_be_bytes());
    // Zero port.
    bytes.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    // One valid entry.
    bytes.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3).octets());
    bytes.extend_from_slice(&6883u16.to_be_bytes());
    // Truncated trailing entry.
    bytes.extend_from_slice(&[0xaa; 5]);

    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        ("peers6", Value::bytes(bytes)),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(response.peers, vec!["[2001:db8::3]:6883".parse().unwrap()]);
}

#[test]
fn ignores_invalid_dictionary_peers6_entries() {
    let entry = |ip: Option<&str>, port: i64| {
        let mut fields = vec![];
        if let Some(ip) = ip {
            fields.push(("ip", Value::text(ip)));
        }
        fields.push(("port", Value::int(port)));
        Value::dict(fields)
    };
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        (
            "peers6",
            Value::List(vec![
                entry(Some("not-an-ip"), 1),
                entry(Some("2001:db8::2"), 0),
                entry(Some("2001:db8::2"), 70_000),
                // `peers6` is IPv6-only.
                entry(Some("127.0.0.1"), 6881),
                entry(None, 6881),
                entry(Some("2001:db8::4"), 6884),
            ]),
        ),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(response.peers, vec!["[2001:db8::4]:6884".parse().unwrap()]);
}

#[test]
fn obfuscated_announce_uses_sha_ih_and_obscured_port() {
    let request = request();
    let params = announce_params_with(&request, None, true);
    assert!(params.contains(&format!(
        "sha_ih={}",
        util::percent_encode(&request.sha_ih())
    )));
    assert!(!params.iter().any(|param| param.starts_with("info_hash=")));
    let port = obfuscation::obscure_port(&request.info_hash, request.port);
    assert!(params.contains(&format!("port={port}")));
    assert!(params.iter().any(|param| param.starts_with("peer_id=")));
    assert!(params.contains(&"compact=1".to_string()));
}

#[test]
fn parses_obfuscated_compact_peers() {
    let info_hash = [0x11; 20];
    let iv = b"test-vector".to_vec();
    let expected: Vec<SocketAddr> = vec![
        "127.0.0.1:6881".parse().unwrap(),
        "203.0.113.9:51413".parse().unwrap(),
    ];
    let mut plain = Vec::new();
    for peer in &expected {
        match peer {
            SocketAddr::V4(address) => {
                plain.extend_from_slice(&address.ip().octets());
                plain.extend_from_slice(&address.port().to_be_bytes());
            }
            SocketAddr::V6(_) => unreachable!(),
        }
    }
    let (i, n) = obfuscation::obscure_params(&info_hash, Some(&iv), 0, 4);
    let cipher = obfuscation::obfuscate_peers(
        &plain,
        &info_hash,
        Some(&iv),
        Some(i),
        Some(n),
        obfuscation::IPV4_PEER_SIZE,
    )
    .unwrap();
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("iv", Value::bytes(iv)),
        ("i", Value::int(i64::from(i))),
        ("n", Value::int(i64::from(n))),
        ("peers", Value::bytes(cipher)),
    ]));
    let response = parse_tracker_body_with(&body, Some(&info_hash)).unwrap();
    assert_eq!(response.peers, expected);
}

#[test]
fn parses_obfuscated_compact_peers6() {
    let info_hash = [0x22; 20];
    let iv = b"iv".to_vec();
    let expected: Vec<SocketAddr> = vec![
        "[2001:db8::1]:6881".parse().unwrap(),
        "[2001:db8::2]:6882".parse().unwrap(),
    ];
    let mut plain = Vec::new();
    for peer in &expected {
        match peer {
            SocketAddr::V6(address) => {
                plain.extend_from_slice(&address.ip().octets());
                plain.extend_from_slice(&address.port().to_be_bytes());
            }
            SocketAddr::V4(_) => unreachable!(),
        }
    }
    let (i, n) = obfuscation::obscure_params(&info_hash, Some(&iv), 0, 3);
    let cipher = obfuscation::obfuscate_peers(
        &plain,
        &info_hash,
        Some(&iv),
        Some(i),
        Some(n),
        obfuscation::IPV6_PEER_SIZE,
    )
    .unwrap();
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("iv", Value::bytes(iv)),
        ("i", Value::int(i64::from(i))),
        ("n", Value::int(i64::from(n))),
        ("peers", Value::bytes(Vec::new())),
        ("peers6", Value::bytes(cipher)),
    ]));
    let response = parse_tracker_body_with(&body, Some(&info_hash)).unwrap();
    assert_eq!(response.peers, expected);
}

#[test]
fn parses_obfuscated_non_compact_peers() {
    let info_hash = [0x33; 20];
    let list = Value::List(vec![
        Value::dict([
            ("ip", Value::text("198.51.100.7")),
            ("port", Value::int(6881)),
        ]),
        Value::dict([
            ("ip", Value::text("198.51.100.8")),
            ("port", Value::int(6882)),
        ]),
    ]);
    let plain = bencode::encode_to_vec(&list);
    let cipher = obfuscation::obfuscate_peers(&plain, &info_hash, None, None, None, 6).unwrap();
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(cipher)),
    ]));
    let response = parse_tracker_body_with(&body, Some(&info_hash)).unwrap();
    assert_eq!(
        response.peers,
        vec![
            "198.51.100.7:6881".parse().unwrap(),
            "198.51.100.8:6882".parse().unwrap(),
        ]
    );
}

#[test]
fn malformed_obfuscation_falls_back_to_plaintext() {
    // `i` without `n` is malformed, so `peers` is read as plaintext.
    let info_hash = [0x44; 20];
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("i", Value::int(1)),
        ("peers", Value::bytes(vec![127, 0, 0, 1, 0x1a, 0xe1])),
    ]));
    let response = parse_tracker_body_with(&body, Some(&info_hash)).unwrap();
    assert_eq!(response.peers, vec!["127.0.0.1:6881".parse().unwrap()]);
}

#[test]
fn misaligned_obfuscated_peers_are_not_parsed_as_plaintext() {
    let info_hash = [0x55; 20];
    // Pick a plaintext whose ciphertext starts with a valid compact peer.
    let target = [127u8, 0, 0, 1, 0x1a, 0xe1];
    let mask = obfuscation::mask(&obfuscation::key(&info_hash, None), 8 + 12);
    let peer_mask = &mask[8..];
    let mut plain = vec![0u8; 7];
    for (index, byte) in target.iter().enumerate() {
        plain[index] = byte ^ peer_mask[index];
    }
    // A leading `l` would be taken for a bencoded peer list.
    if plain[0] == b'l' {
        plain[0] ^= 1;
    }
    let cipher = obfuscation::obfuscate_peers(&plain, &info_hash, None, None, None, 6).unwrap();

    // The ciphertext is long enough to look like one plaintext peer.
    let mut fallback = Vec::new();
    parse_compact_v4(&cipher, &mut fallback);
    assert_eq!(fallback.len(), 1, "test vector must look like a peer");

    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(cipher)),
    ]));
    let response = parse_tracker_body_with(&body, Some(&info_hash)).unwrap();
    assert!(response.peers.is_empty());
}

#[test]
fn parses_failure_with_retry_in() {
    let body = bencode::encode_to_vec(&Value::dict([
        ("failure reason", Value::text("overloaded")),
        ("retry in", Value::text("5")),
    ]));
    match parse_tracker_body(&body) {
        Err(TrackerError::Failure { reason, retry_in }) => {
            assert_eq!(reason, "overloaded");
            assert_eq!(retry_in, Some(Duration::from_secs(5 * 60)));
        }
        other => panic!("expected a failure response, got {other:?}"),
    }
}

#[test]
fn parses_failure_without_retry_in() {
    let body = bencode::encode_to_vec(&Value::dict([("failure reason", Value::text("no peers"))]));
    match parse_tracker_body(&body) {
        Err(error @ TrackerError::Failure { .. }) => {
            assert!(error.retry_in().is_none());
        }
        other => panic!("expected a failure response, got {other:?}"),
    }
}

#[test]
fn parses_retry_never() {
    let body = bencode::encode_to_vec(&Value::dict([
        ("failure reason", Value::text("not a tracker")),
        ("retry in", Value::text("never")),
    ]));
    match parse_tracker_body(&body) {
        Err(error @ TrackerError::Failure { .. }) => {
            assert_eq!(error.retry_in(), Some(Duration::MAX));
        }
        other => panic!("expected a failure response, got {other:?}"),
    }
}

#[test]
fn clamps_an_oversized_interval() {
    // A value above u32::MAX must not wrap to a tiny interval (0 would make
    // the client re-announce in a tight loop).
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(0x1_0000_0000)),
        ("peers", Value::bytes(Vec::new())),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(response.interval, u32::MAX);
}

#[test]
fn parses_warning_message() {
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        (
            "warning message",
            Value::text("tracker is under maintenance"),
        ),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(response.interval, 900);
    assert_eq!(
        response.warning.as_deref(),
        Some("tracker is under maintenance")
    );
}

#[test]
fn parses_external_ipv4() {
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        ("external ip", Value::bytes(vec![203, 0, 113, 7])),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(
        response.external_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
    );
}

#[test]
fn parses_external_ipv6() {
    let packed = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)
        .octets()
        .to_vec();
    let body = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(900)),
        ("peers", Value::bytes(Vec::new())),
        ("external ip", Value::bytes(packed)),
    ]));
    let response = parse_tracker_body(&body).unwrap();
    assert_eq!(
        response.external_ip,
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))
    );
}

#[test]
fn ignores_invalid_or_absent_external_ip() {
    for external in [
        None,
        Some(Value::bytes(vec![127, 0, 0, 1, 0])),
        Some(Value::text("127.0.0.1")),
    ] {
        let mut entries = vec![
            ("interval", Value::int(900)),
            ("peers", Value::bytes(Vec::new())),
        ];
        if let Some(value) = external {
            entries.push(("external ip", value));
        }
        let body = bencode::encode_to_vec(&Value::dict(entries));
        let response = parse_tracker_body(&body).unwrap();
        assert_eq!(response.external_ip, None);
    }
}

#[test]
fn parses_http_response() {
    let raw = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
    assert_eq!(parse_http_response(raw).unwrap(), b"hello");
    let raw = b"HTTP/1.0 404 Not Found\r\n\r\n";
    assert!(parse_http_response(raw).is_err());
}

#[test]
fn decodes_chunked_bodies() {
    let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    assert_eq!(decode_chunked(chunked).unwrap(), b"hello world");
}

#[test]
fn rejects_an_overflowing_chunk_size() {
    // `size + 2` used to overflow (and panic) for a chunk size near usize::MAX.
    let chunked = b"ffffffffffffffff\r\n";
    assert!(decode_chunked(chunked).is_err());
}

fn scrape_body(entries: Vec<(Vec<u8>, Value)>) -> Vec<u8> {
    bencode::encode_to_vec(&Value::dict([("files", Value::dict(entries))]))
}

#[test]
fn parses_scrape_stats_for_multiple_hashes() {
    let first = [0x11u8; 20];
    let second = [0x22u8; 20];
    let body = scrape_body(vec![
        (
            first.to_vec(),
            Value::dict([
                ("complete", Value::int(11)),
                ("downloaded", Value::int(13772)),
                ("incomplete", Value::int(19)),
            ]),
        ),
        (
            second.to_vec(),
            Value::dict([
                ("complete", Value::int(21)),
                ("downloaded", Value::int(206)),
                ("incomplete", Value::int(20)),
            ]),
        ),
    ]);

    let stats = parse_scrape_body(&body).unwrap();
    assert_eq!(stats.len(), 2);
    assert_eq!(
        stats[&first],
        ScrapeStats {
            complete: 11,
            downloaded: 13772,
            incomplete: 19,
        }
    );
    assert_eq!(
        stats[&second],
        ScrapeStats {
            complete: 21,
            downloaded: 206,
            incomplete: 20,
        }
    );
}

#[test]
fn parses_scrape_failure_reason() {
    let body = bencode::encode_to_vec(&Value::dict([
        ("failure reason", Value::text("unsupported")),
        (
            "flags",
            Value::dict([("min_request_interval", Value::int(300))]),
        ),
    ]));
    match parse_scrape_body(&body) {
        Err(TrackerError::Failure { reason, retry_in }) => {
            assert_eq!(reason, "unsupported");
            assert_eq!(retry_in, None);
        }
        other => panic!("expected a failure response, got {other:?}"),
    }
}

#[test]
fn ignores_flags_and_unknown_swarm_fields() {
    let info_hash = [0x33u8; 20];
    let body = bencode::encode_to_vec(&Value::dict([
        (
            "files",
            Value::dict([(
                info_hash.to_vec(),
                Value::dict([
                    ("complete", Value::int(1)),
                    ("incomplete", Value::int(2)),
                    ("name", Value::text("ignored")),
                    (
                        "flags",
                        Value::dict([("min_request_interval", Value::int(60))]),
                    ),
                ]),
            )]),
        ),
        (
            "flags",
            Value::dict([("min_request_interval", Value::int(300))]),
        ),
    ]));

    let stats = parse_scrape_body(&body).unwrap();
    assert_eq!(
        stats[&info_hash],
        ScrapeStats {
            complete: 1,
            downloaded: 0,
            incomplete: 2,
        }
    );
}

#[test]
fn rejects_non_scrape_bodies() {
    // A bencoded announce response is not a scrape response.
    let announce = bencode::encode_to_vec(&Value::dict([
        ("interval", Value::int(1800)),
        ("peers", Value::bytes(Vec::new())),
    ]));
    assert!(matches!(
        parse_scrape_body(&announce),
        Err(TrackerError::Malformed(_))
    ));
    // Plain text (for example an HTML error page) is malformed bencode.
    assert!(matches!(
        parse_scrape_body(b"<html>404 Not Found</html>"),
        Err(TrackerError::Malformed(_))
    ));
}
