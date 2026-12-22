//! BEP 33 scrape bloom-filter tests.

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
fn parses_bloom_filters_by_size() {
    assert!(parse_bloom(&Value::bytes(vec![0u8; SCRAPE_BYTES])).is_some());
    assert!(parse_bloom(&Value::bytes(vec![0u8; SCRAPE_BYTES - 1])).is_none());
    assert!(parse_bloom(&Value::bytes(vec![0u8; SCRAPE_BYTES + 1])).is_none());
    assert!(parse_bloom(&Value::text("not a filter")).is_none());
}

#[test]
fn bloom_filter_matches_bep33_test_vector() {
    let mut bloom = [0u8; SCRAPE_BYTES];
    for last in 0..=255u8 {
        bloom_insert(&mut bloom, IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)));
    }
    for last in 0..=0x03e7u16 {
        let address = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, last);
        bloom_insert(&mut bloom, IpAddr::V6(address));
    }

    let expected = from_hex(
        "F6C3F5EA A07FFD91 BDE89F77 7F26FB2B FF37BDB8 FB2BBAA2 FD3DDDE7 BACFFF75 EE7CCBAE
             FE5EEDB1 FBFAFF67 F6ABFF5E 43DDBCA3 FD9B9FFD F4FFD3E9 DFF12D1B DF59DB53 DBE9FA5B
             7FF3B8FD FCDE1AFB 8BEDD7BE 2F3EE71E BBBFE93B CDEEFE14 8246C2BC 5DBFF7E7 EFDCF24F
             D8DC7ADF FD8FFFDF DDFFF7A4 BBEEDF5C B95CE81F C7FCFF1F F4FFFFDF E5F7FDCB B7FD79B3
             FA1FC77B FE07FFF9 05B7B7FF C7FEFEFF E0B8370B B0CD3F5B 7F2BD93F EB4386CF DD6F7FD5
             BFAF2E9E BFFFFEEC D67ADBF7 C67F17EF D5D75EBA 6FFEBA7F FF47A91E B1BFBB53 E8ABFB57
             62ABE8FF 237279BF EFBFEEF5 FFC5FEBF DFE5ADFF ADFEE1FB 737FFFFB FD9F6AEF FEEE76B6
             FD8F72EF",
    );
    assert_eq!(bloom.to_vec(), expected);
    assert!((bloom_estimate(&bloom) - 1224.9308).abs() < 0.01);
}

#[test]
fn extracts_scrape_estimate_from_response() {
    let mut session = Session::open().unwrap();
    let from: SocketAddr = "192.0.2.1:6881".parse().unwrap();
    let transaction = 7u32;
    let mut pending = HashMap::new();
    pending.insert(transaction, from);

    let mut peers = [0u8; SCRAPE_BYTES];
    bloom_insert(&mut peers, "198.51.100.7".parse().unwrap());
    let mut seeds = [0u8; SCRAPE_BYTES];
    bloom_insert(&mut seeds, "203.0.113.9".parse().unwrap());
    bloom_insert(&mut seeds, "203.0.113.10".parse().unwrap());

    let response = Value::dict([
        ("t", Value::bytes(transaction.to_be_bytes().to_vec())),
        ("y", Value::text("r")),
        (
            "r",
            Value::dict([
                ("id", Value::bytes(vec![1u8; 20])),
                ("BFsd", Value::bytes(seeds.to_vec())),
                ("BFpe", Value::bytes(peers.to_vec())),
            ]),
        ),
    ]);
    session.handle(&bencode::encode_to_vec(&response), from, &mut pending);

    let estimate = session.scrape_estimate().unwrap();
    assert_eq!(estimate.seeders, 2);
    assert_eq!(estimate.peers, 1);
}

#[test]
fn ignores_wrong_size_filter_in_response() {
    let mut session = Session::open().unwrap();
    let from: SocketAddr = "192.0.2.1:6881".parse().unwrap();
    let transaction = 9u32;
    let mut pending = HashMap::new();
    pending.insert(transaction, from);

    let response = Value::dict([
        ("t", Value::bytes(transaction.to_be_bytes().to_vec())),
        ("y", Value::text("r")),
        (
            "r",
            Value::dict([
                ("id", Value::bytes(vec![1u8; 20])),
                ("BFpe", Value::bytes(vec![0xff; SCRAPE_BYTES - 1])),
            ]),
        ),
    ]);
    session.handle(&bencode::encode_to_vec(&response), from, &mut pending);

    assert!(session.scrape_estimate().is_none());
}

#[test]
fn answers_scrape_queries() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let client_address = client.local_addr().unwrap();
    let info_hash = [2u8; 20];
    session.stored.insert(
        info_hash,
        vec![
            StoredPeer {
                address: "192.0.2.9:6881".parse().unwrap(),
                seed: true,
                seen: Instant::now(),
            },
            StoredPeer {
                address: "192.0.2.10:6881".parse().unwrap(),
                seed: false,
                seen: Instant::now(),
            },
        ],
    );

    let query = Value::dict([
        ("t", Value::text("sc")),
        ("y", Value::text("q")),
        ("q", Value::text("get_peers")),
        (
            "a",
            Value::dict([
                ("id", Value::bytes(vec![1u8; 20])),
                ("info_hash", Value::bytes(info_hash.to_vec())),
                ("scrape", Value::int(1)),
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
    let body = response.get("r").unwrap();
    let seeds: Bloom = body
        .get("BFsd")
        .and_then(Value::as_bytes)
        .unwrap()
        .try_into()
        .unwrap();
    let peers: Bloom = body
        .get("BFpe")
        .and_then(Value::as_bytes)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(estimate_count(&seeds), 1);
    assert_eq!(estimate_count(&peers), 1);
    // Scrape responses drop the values list to stay within packet sizes.
    assert!(body.get("values").is_none());
}
