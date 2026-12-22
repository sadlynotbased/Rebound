//! BEP 50 topic tests.

use super::*;

use std::thread;

use crate::bencode::{self, Value};
use ring::signature::KeyPair;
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
fn topic_target_is_the_mutable_item_target() {
    let key: [u8; 32] =
        from_hex("8543d3e6115f0f98c944077a4493dcd543e49c739fd998550a1f614ab36ed63e")
            .try_into()
            .unwrap();
    assert_eq!(topic_target(&key, None), mutable_target(&key, None));
    assert_eq!(
        topic_target(&key, Some(&[0x6e])).to_vec(),
        from_hex("59ee7c2cb9b4f7eb1986ee2d18fd2fdb8a56554f")
    );
    // A salt separates topics published under the same key.
    assert_ne!(
        topic_target(&key, Some(b"news")),
        topic_target(&key, Some(b"archive"))
    );
    // An empty salt is the same as no salt.
    assert_eq!(topic_target(&key, None), topic_target(&key, Some(&[])));
}

#[test]
fn topic_sequences_start_at_one_and_increase() {
    assert_eq!(next_topic_seq(None), 1);
    assert_eq!(next_topic_seq(Some(0)), 1);
    assert_eq!(next_topic_seq(Some(4)), 5);
    // A negative stored sequence is treated as no message.
    assert_eq!(next_topic_seq(Some(-2)), 1);
    // Never panics or wraps around.
    assert_eq!(next_topic_seq(Some(i64::MAX)), i64::MAX);
}

#[test]
fn rejects_malformed_topic_messages() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let topic = [3u8; 20];

    // `c` must be exactly 20 bytes.
    let short = [1u8; 19];
    let request = topic_query(
        "get",
        "c1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(topic.to_vec())),
        ],
        Some(&short),
    );
    let response = exchange(&mut session, &client, &request);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));

    // A get for another target is not allowed on a topic.
    let request = topic_query(
        "get",
        "c2",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(vec![4u8; 20])),
        ],
        Some(&topic),
    );
    let response = exchange(&mut session, &client, &request);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));

    // get_peers is prohibited on a topic.
    let request = topic_query(
        "get_peers",
        "c3",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("info_hash", Value::bytes(topic.to_vec())),
        ],
        Some(&topic),
    );
    let response = exchange(&mut session, &client, &request);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));

    // A topic only carries mutable items.
    let token = session.token_for(client.local_addr().unwrap().ip());
    let request = topic_query(
        "put",
        "c4",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("token", Value::bytes(token)),
            ("v", Value::bytes(b"immutable".to_vec())),
        ],
        Some(&topic),
    );
    let response = exchange(&mut session, &client, &request);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    assert!(session.items.is_empty());

    // A mutable item whose key and salt hash elsewhere is refused.
    let key_pair = test_keypair(10);
    let item = signed_item(&key_pair, Some(b"other"), 1, b"payload");
    let response = put_topic_to(&mut session, &client, &topic, &item);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    assert!(session.items.is_empty());
}

#[test]
fn publishes_and_fetches_topic_messages() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let key_pair = test_keypair(11);
    let key: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();
    let topic = topic_target(&key, Some(b"chat"));

    let first = signed_item(&key_pair, Some(b"chat"), 1, b"one");
    assert_eq!(first.target(), topic);
    let response = put_topic_to(&mut session, &client, &topic, &first);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));
    assert_eq!(
        response.get("c").and_then(Value::as_bytes),
        Some(&topic[..])
    );

    let get = topic_query(
        "get",
        "g1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(topic.to_vec())),
        ],
        Some(&topic),
    );
    let response = exchange(&mut session, &client, &get);
    let body = response.get("r").unwrap();
    assert_eq!(body.get("v"), Some(&Value::bytes(b"one".to_vec())));
    assert_eq!(body.get("seq").and_then(Value::as_int), Some(1));

    // A newer message replaces the stored one.
    let second = signed_item(&key_pair, Some(b"chat"), 2, b"two");
    let response = put_topic_to(&mut session, &client, &topic, &second);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));

    // An older one is refused.
    let older = signed_item(&key_pair, Some(b"chat"), 1, b"stale");
    let response = put_topic_to(&mut session, &client, &topic, &older);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    let error = response.get("e").and_then(Value::as_list).unwrap();
    assert_eq!(error[0].as_int(), Some(302));

    // A subscriber at sequence 1 receives revision 2.
    let get = topic_query(
        "get",
        "g2",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(topic.to_vec())),
            ("seq", Value::int(1)),
        ],
        Some(&topic),
    );
    let response = exchange(&mut session, &client, &get);
    let body = response.get("r").unwrap();
    assert_eq!(body.get("v"), Some(&Value::bytes(b"two".to_vec())));
    assert_eq!(body.get("seq").and_then(Value::as_int), Some(2));

    // One already at revision 2 gets no value back.
    let get = topic_query(
        "get",
        "g3",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(topic.to_vec())),
            ("seq", Value::int(2)),
        ],
        Some(&topic),
    );
    let response = exchange(&mut session, &client, &get);
    assert!(response.get("r").unwrap().get("v").is_none());
}

#[test]
fn publish_and_fetch_topic_against_a_fake_node() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let key_pair = test_keypair(12);
    let item = signed_item(&key_pair, Some(b"topic"), 7, b"payload");
    let topic = item.target();
    let expected = item.clone();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let mut stored: Option<MutableItem> = None;

        // Publish: the lookup get hands out a token, then the put arrives.
        for _ in 0..2 {
            let (size, from) = server.recv_from(&mut buffer).unwrap();
            let request = bencode::decode(&buffer[..size]).unwrap();
            assert_eq!(request.get("c").and_then(Value::as_bytes), Some(&topic[..]));
            let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
            let name = request.get("q").and_then(Value::as_str).unwrap();
            let mut body = vec![("id", Value::bytes(vec![7u8; 20]))];
            if name == "get" {
                body.push(("token", Value::text("tok")));
            } else {
                assert_eq!(name, "put");
                let args = request.get("a").unwrap();
                assert_eq!(
                    args.get("token").and_then(Value::as_bytes),
                    Some(b"tok".as_slice())
                );
                stored = Some(expected.clone());
            }
            let response = Value::dict([
                ("t", Value::bytes(transaction)),
                ("y", Value::text("r")),
                ("c", Value::bytes(topic.to_vec())),
                ("r", Value::dict(body)),
            ]);
            server
                .send_to(&bencode::encode_to_vec(&response), from)
                .unwrap();
        }

        // Fetch: answer the get with the mutable item published above.
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("c").and_then(Value::as_bytes), Some(&topic[..]));
        let args = request.get("a").unwrap();
        assert_eq!(
            args.get("target").and_then(Value::as_bytes),
            Some(&topic[..])
        );
        let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
        let stored = stored.unwrap();
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            ("c", Value::bytes(topic.to_vec())),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("token", Value::text("tok")),
                    ("k", Value::bytes(stored.key.to_vec())),
                    ("seq", Value::int(stored.seq)),
                    ("sig", Value::bytes(stored.signature.to_vec())),
                    ("v", Value::bytes(stored.value.clone())),
                ]),
            ),
        ]);
        server
            .send_to(&bencode::encode_to_vec(&response), from)
            .unwrap();
    });

    let config = local_config(server_address);
    assert_eq!(publish(&item, &config).unwrap(), topic);
    assert_eq!(
        fetch_topic(&topic, Some(b"topic"), &config).unwrap(),
        Some(TopicEntry {
            seq: 7,
            value: b"payload".to_vec(),
        })
    );
    server_thread.join().unwrap();
}
