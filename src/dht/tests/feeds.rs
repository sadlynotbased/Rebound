//! BEP 49 feed tests.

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
fn feed_target_matches_bep46_vectors() {
    // BEP 49 has no target vectors of its own: a feed is a BEP 46 item,
    // so the BEP 46 magnet vectors apply unchanged.
    let key: [u8; 32] =
        from_hex("8543d3e6115f0f98c944077a4493dcd543e49c739fd998550a1f614ab36ed63e")
            .try_into()
            .unwrap();
    assert_eq!(
        feed_target(&key, None).to_vec(),
        from_hex("cc3f9d90b572172053626f9980ce261a850d050b")
    );
    assert_eq!(
        feed_target(&key, Some(&[0x6e])).to_vec(),
        from_hex("59ee7c2cb9b4f7eb1986ee2d18fd2fdb8a56554f")
    );
    // A salt separates feeds published under the same key.
    assert_ne!(
        feed_target(&key, Some(b"news")),
        feed_target(&key, Some(b"archive"))
    );
    // An empty salt is the same as no salt.
    assert_eq!(feed_target(&key, None), feed_target(&key, Some(&[])));
}

#[test]
fn feed_values_roundtrip() {
    let info_hash = [0x42u8; 20];
    let value = feed_value(&info_hash);
    assert_eq!(
        bencode::decode(&value)
            .unwrap()
            .get("ih")
            .and_then(Value::as_bytes),
        Some(&info_hash[..])
    );
    assert_eq!(parse_feed_value(&value), Some(info_hash));

    // Anything that is not a dictionary with a 20-byte `ih` is rejected.
    assert_eq!(parse_feed_value(b""), None);
    assert_eq!(
        parse_feed_value(&bencode::encode_to_vec(&Value::dict([(
            "ih",
            Value::text("short")
        )]))),
        None
    );
    assert_eq!(
        parse_feed_value(&bencode::encode_to_vec(&Value::dict([(
            "other",
            Value::bytes(info_hash.to_vec())
        )]))),
        None
    );
    assert_eq!(
        parse_feed_value(&bencode::encode_to_vec(&Value::bytes(info_hash.to_vec()))),
        None
    );
}

#[test]
fn feed_sequences_start_at_one_and_increase() {
    assert_eq!(next_feed_seq(None), 1);
    assert_eq!(next_feed_seq(Some(0)), 1);
    assert_eq!(next_feed_seq(Some(7)), 8);
    // A negative stored sequence is treated as no revision.
    assert_eq!(next_feed_seq(Some(-3)), 1);
    // Never panics or wraps around.
    assert_eq!(next_feed_seq(Some(i64::MAX)), i64::MAX);
}

#[test]
fn put_feed_rejects_malformed_items() {
    let key_pair = test_keypair(8);
    let config = Config::default();

    let not_a_feed = signed_item(&key_pair, None, 1, b"not a feed");
    assert!(matches!(
        put_feed(&not_a_feed, &config),
        Err(DhtError::InvalidFeed)
    ));

    let negative = signed_feed(&key_pair, None, -1, &[1u8; 20]);
    assert!(matches!(
        put_feed(&negative, &config),
        Err(DhtError::InvalidFeed)
    ));

    let salt = vec![0u8; MAX_SALT_BYTES + 1];
    let oversized = signed_feed(&key_pair, Some(&salt), 1, &[1u8; 20]);
    assert!(matches!(
        put_feed(&oversized, &config),
        Err(DhtError::InvalidFeed)
    ));
}

#[test]
fn put_feed_publishes_a_bep46_pointer() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let key_pair = test_keypair(5);
    let info_hash = [0x11u8; 20];
    let item = signed_feed(&key_pair, Some(b"feed"), 4, &info_hash);
    let expected = item.clone();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        // The lookup hands out a write token.
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("q").and_then(Value::as_str), Some("get"));
        let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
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

        // The put carries the feed pointer under the publisher's key and
        // feed salt, with its sequence number and signature.
        let (size, _) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("q").and_then(Value::as_str), Some("put"));
        let args = request.get("a").unwrap();
        assert_eq!(
            args.get("token").and_then(Value::as_bytes),
            Some(b"tok".as_slice())
        );
        assert_eq!(
            args.get("k").and_then(Value::as_bytes),
            Some(&expected.key[..])
        );
        assert_eq!(args.get("seq").and_then(Value::as_int), Some(expected.seq));
        assert_eq!(
            args.get("salt").and_then(Value::as_bytes),
            Some(b"feed".as_slice())
        );
        assert_eq!(
            args.get("sig").and_then(Value::as_bytes),
            Some(&expected.signature[..])
        );
        assert_eq!(
            args.get("v").and_then(Value::as_bytes),
            Some(expected.value.as_slice())
        );
    });

    let config = local_config(server_address);
    assert_eq!(
        put_feed(&item, &config).unwrap(),
        feed_target(&item.key, Some(b"feed"))
    );
    server_thread.join().unwrap();
}

#[test]
fn get_feed_returns_the_current_head() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let key_pair = test_keypair(6);
    let info_hash = [0x22u8; 20];
    let item = signed_feed(&key_pair, Some(b"feed"), 3, &info_hash);
    let target = item.target();
    let answered = item.clone();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("q").and_then(Value::as_str), Some("get"));
        let args = request.get("a").unwrap();
        assert_eq!(
            args.get("target").and_then(Value::as_bytes),
            Some(&target[..])
        );
        // A plain feed fetch does not restrict the sequence number.
        assert!(args.get("seq").is_none());
        let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("k", Value::bytes(answered.key.to_vec())),
                    ("seq", Value::int(answered.seq)),
                    ("sig", Value::bytes(answered.signature.to_vec())),
                    ("v", Value::bytes(answered.value.clone())),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let config = local_config(server_address);
    assert_eq!(
        get_feed(&target, Some(b"feed"), &config).unwrap(),
        Some(FeedEntry { seq: 3, info_hash })
    );
    server_thread.join().unwrap();
}

#[test]
fn get_feed_since_only_accepts_newer_revisions() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let key_pair = test_keypair(7);
    let info_hash = [0x33u8; 20];
    let item = signed_feed(&key_pair, Some(b"feed"), 3, &info_hash);
    let target = item.target();
    let answered = item.clone();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        // Two pollers: one behind the stored revision, one already at it.
        for expected in [2i64, 3] {
            let (size, from) = server.recv_from(&mut buffer).unwrap();
            let request = bencode::decode(&buffer[..size]).unwrap();
            assert_eq!(request.get("q").and_then(Value::as_str), Some("get"));
            assert_eq!(
                request
                    .get("a")
                    .and_then(|args| args.get("seq"))
                    .and_then(Value::as_int),
                Some(expected)
            );
            let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
            // The node ignores `seq` and always answers with revision 3.
            let response = Value::dict([
                ("t", Value::bytes(transaction)),
                ("y", Value::text("r")),
                (
                    "r",
                    Value::dict([
                        ("id", Value::bytes(vec![7u8; 20])),
                        ("k", Value::bytes(answered.key.to_vec())),
                        ("seq", Value::int(answered.seq)),
                        ("sig", Value::bytes(answered.signature.to_vec())),
                        ("v", Value::bytes(answered.value.clone())),
                    ]),
                ),
            ]);
            server
                .send_to(&bencode::encode_to_vec(&response), from)
                .unwrap();
        }
    });

    let config = local_config(server_address);
    assert_eq!(
        get_feed_since(&target, Some(b"feed"), 2, &config).unwrap(),
        Some(FeedEntry { seq: 3, info_hash })
    );
    // Revision 3 is not newer than 3, so it is discarded even though the
    // node sent it.
    assert_eq!(
        get_feed_since(&target, Some(b"feed"), 3, &config).unwrap(),
        None
    );
    server_thread.join().unwrap();
}

#[test]
fn feed_sequence_update_rejects_older_items() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let key_pair = test_keypair(9);
    let first = signed_feed(&key_pair, Some(b"feed"), 5, &[0x44u8; 20]);

    let response = put_mutable_to(&mut session, &client, &first);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));

    // An older revision is refused and leaves the head alone.
    let older = signed_feed(&key_pair, Some(b"feed"), 4, &[0x55u8; 20]);
    let response = put_mutable_to(&mut session, &client, &older);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    let error = response.get("e").and_then(Value::as_list).unwrap();
    assert_eq!(error[0].as_int(), Some(302));
    let stored = session.items.get(&first.target()).unwrap();
    assert_eq!(stored.mutable.as_ref().unwrap().seq, 5);
    assert_eq!(stored.value, Value::bytes(first.value.clone()));

    // A newer revision replaces it.
    let newer = signed_feed(&key_pair, Some(b"feed"), 6, &[0x66u8; 20]);
    let response = put_mutable_to(&mut session, &client, &newer);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));
    let stored = session.items.get(&first.target()).unwrap();
    assert_eq!(stored.mutable.as_ref().unwrap().seq, 6);
    assert_eq!(stored.value, Value::bytes(newer.value.clone()));
}
