//! BEP 51 sample_infohashes tests.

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
fn answers_sample_infohashes_queries() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let announced = [2u8; 20];
    session.stored.insert(
        announced,
        vec![StoredPeer {
            address: "192.0.2.9:6881".parse().unwrap(),
            seed: false,
            seen: Instant::now(),
        }],
    );
    let item = [3u8; 20];
    session.items.insert(
        item,
        StoredItem {
            value: Value::bytes(b"data".to_vec()),
            mutable: None,
            seen: Instant::now(),
        },
    );

    let request = query(
        "sample_infohashes",
        "si",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(vec![4u8; 20])),
        ],
    );
    let response = exchange(&mut session, &client, &request);
    let body = response.get("r").unwrap();

    assert_eq!(
        body.get("interval").and_then(Value::as_int),
        Some(i64::from(SAMPLE_INTERVAL))
    );
    assert_eq!(body.get("num").and_then(Value::as_int), Some(2));
    let samples = parse_samples(body.get("samples").and_then(Value::as_bytes).unwrap());
    assert_eq!(samples.len(), 2);
    assert!(samples.contains(&announced));
    assert!(samples.contains(&item));
    assert!(body.get("nodes").is_some());
}

#[test]
fn sample_response_never_exceeds_the_packet_limit() {
    let hashes: Vec<[u8; 20]> = (0..100u8).map(|index| [index; 20]).collect();
    let sampled = sample_hashes(hashes.clone(), MAX_SAMPLES);

    assert_eq!(sampled.len(), MAX_SAMPLES);
    // No hash is returned twice.
    let unique: HashSet<[u8; 20]> = sampled.iter().copied().collect();
    assert_eq!(unique.len(), MAX_SAMPLES);
    assert!(sampled.iter().all(|hash| hashes.contains(hash)));
    // A small storage is returned whole.
    assert_eq!(sample_hashes(hashes[..3].to_vec(), MAX_SAMPLES).len(), 3);
}

#[test]
fn samples_infohashes_from_a_fake_node() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let first = [5u8; 20];
    let second = [6u8; 20];

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(
            request.get("q").and_then(Value::as_str),
            Some("sample_infohashes")
        );
        let target = request
            .get("a")
            .and_then(|args| args.get("target"))
            .and_then(Value::as_bytes)
            .unwrap();
        assert_eq!(target.len(), 20);
        let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();

        let mut samples = first.to_vec();
        samples.extend_from_slice(&second);
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("interval", Value::int(120)),
                    ("num", Value::int(3)),
                    ("samples", Value::bytes(samples)),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let config = Config {
        bootstrap: Vec::new(),
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    let result = sample_infohashes(server_address, &config).unwrap();
    assert_eq!(result.interval, 120);
    assert_eq!(result.total, 3);
    assert_eq!(result.samples, vec![first, second]);
    server_thread.join().unwrap();
}

#[test]
fn handles_empty_and_invalid_samples() {
    // Decoding: empty, a trailing partial hash, and a too-short value.
    assert!(parse_samples(&[]).is_empty());
    let mut partial = vec![1u8; 20];
    partial.extend_from_slice(&[2u8; 7]);
    assert_eq!(parse_samples(&partial), vec![[1u8; 20]]);
    assert!(parse_samples(&[3u8; 19]).is_empty());

    // A responder with nothing stored still includes a zero-length field.
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let request = query(
        "sample_infohashes",
        "e1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(vec![2u8; 20])),
        ],
    );
    let response = exchange(&mut session, &client, &request);
    let body = response.get("r").unwrap();
    assert_eq!(body.get("num").and_then(Value::as_int), Some(0));
    assert_eq!(body.get("samples").and_then(Value::as_bytes), Some(&[][..]));
}

#[test]
fn ignores_invalid_sample_metadata() {
    let mut session = Session::open().unwrap();
    let from: SocketAddr = "192.0.2.1:6881".parse().unwrap();
    let transaction = 11u32;
    let mut pending = HashMap::new();
    pending.insert(transaction, from);

    let response = Value::dict([
        ("t", Value::bytes(transaction.to_be_bytes().to_vec())),
        ("y", Value::text("r")),
        (
            "r",
            Value::dict([
                ("id", Value::bytes(vec![1u8; 20])),
                ("interval", Value::int(-1)),
                ("num", Value::text("many")),
                ("samples", Value::bytes(vec![9u8; 25])),
            ]),
        ),
    ]);
    session.handle(&bencode::encode_to_vec(&response), from, &mut pending);

    let result = session.sample_result();
    assert_eq!(result.interval, 0);
    assert_eq!(result.total, 0);
    assert_eq!(result.samples, vec![[9u8; 20]]);
}
