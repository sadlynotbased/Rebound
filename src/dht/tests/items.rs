//! BEP 44 immutable and mutable item tests.

use super::*;

use std::thread;

use crate::bencode::{self, Value};
use crate::sha1;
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
fn roundtrips_put_and_get_messages() {
    let value = Value::bytes(b"Hello World!".to_vec());
    let put = query(
        "put",
        "p1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("token", Value::bytes(vec![2u8; 8])),
            ("v", value.clone()),
        ],
    );
    assert_eq!(bencode::decode(&bencode::encode_to_vec(&put)).unwrap(), put);

    let target = sha1::sha1(&bencode::encode_to_vec(&value));
    let get = query(
        "get",
        "g1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(target.to_vec())),
        ],
    );
    assert_eq!(bencode::decode(&bencode::encode_to_vec(&get)).unwrap(), get);
}

#[test]
fn stores_and_answers_immutable_items() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let value = Value::bytes(b"Hello World!".to_vec());
    let target = sha1::sha1(&bencode::encode_to_vec(&value));
    // BEP 44 test vector: the target of "12:Hello World!".
    assert_eq!(
        target.to_vec(),
        from_hex("e5f96f6f38320f0f33959cb4d3d656452117aadb")
    );

    let token = session.token_for(client.local_addr().unwrap().ip());
    let put = query(
        "put",
        "p1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("token", Value::bytes(token)),
            ("v", value.clone()),
        ],
    );
    let response = exchange(&mut session, &client, &put);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));
    assert_eq!(
        session.items.get(&target).map(|item| &item.value),
        Some(&value)
    );

    let get = query(
        "get",
        "g1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(target.to_vec())),
        ],
    );
    let response = exchange(&mut session, &client, &get);
    let body = response.get("r").unwrap();
    assert_eq!(body.get("v"), Some(&value));
    assert!(body.get("token").is_some());
    assert!(body.get("nodes").is_some());
}

#[test]
fn rejects_put_without_valid_token() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    // Both a wrong token and a missing one are refused.
    let tokens = [Some(Value::text("wrong")), None];
    for token in tokens {
        let mut args = vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("v", Value::bytes(b"data".to_vec())),
        ];
        if let Some(token) = token {
            args.push(("token", token));
        }
        let put = query("put", "p1", args);
        let response = exchange(&mut session, &client, &put);
        assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
        let error = response.get("e").and_then(Value::as_list).unwrap();
        assert_eq!(error[0].as_int(), Some(203));
    }
    assert!(session.items.is_empty());
}

#[test]
fn rejects_mutable_put_with_bad_signature() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let token = session.token_for(client.local_addr().unwrap().ip());
    let put = query(
        "put",
        "m1",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("token", Value::bytes(token)),
            ("k", Value::bytes(vec![3u8; MUTABLE_KEY_BYTES])),
            ("seq", Value::int(1)),
            ("sig", Value::bytes(vec![4u8; MUTABLE_SIGNATURE_BYTES])),
            ("salt", Value::text("foobar")),
            ("v", Value::bytes(b"Hello World!".to_vec())),
        ],
    );
    let response = exchange(&mut session, &client, &put);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    let error = response.get("e").and_then(Value::as_list).unwrap();
    assert_eq!(error[0].as_int(), Some(206));
    assert_eq!(error[1].as_str(), Some("invalid signature"));
    assert!(session.items.is_empty());
}

#[test]
fn get_immutable_returns_a_verified_value() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_address = server.local_addr().unwrap();
    let value = Value::bytes(b"Hello World!".to_vec());
    let target = sha1::sha1(&bencode::encode_to_vec(&value));

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("q").and_then(Value::as_str), Some("get"));
        assert_eq!(
            request
                .get("a")
                .and_then(|args| args.get("target"))
                .and_then(Value::as_bytes),
            Some(&target[..])
        );
        let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("token", Value::text("tok")),
                    ("v", value),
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
    assert_eq!(
        get_immutable(&target, &config).unwrap(),
        Some(b"Hello World!".to_vec())
    );
    server_thread.join().unwrap();
}

#[test]
fn store_immutable_sends_the_value_with_a_token() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let value = Value::bytes(b"Hello World!".to_vec());
    let target = sha1::sha1(&bencode::encode_to_vec(&value));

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

        // The put then carries that token and the value.
        let (size, _) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("q").and_then(Value::as_str), Some("put"));
        let args = request.get("a").unwrap();
        assert_eq!(
            args.get("token").and_then(Value::as_bytes),
            Some(b"tok".as_slice())
        );
        assert_eq!(args.get("v"), Some(&value));
    });

    let config = Config {
        bootstrap: vec![server_address.to_string()],
        timeout: Duration::from_millis(500),
        announce_port: 0,
        scrape: false,
        external_ip: None,
    };
    assert_eq!(store_immutable(&config, b"Hello World!").unwrap(), target);
    server_thread.join().unwrap();
}

#[test]
fn matches_bep44_mutable_vectors() {
    let key: [u8; 32] =
        from_hex("77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548")
            .try_into()
            .unwrap();
    let value = Value::bytes(b"Hello World!".to_vec());

    let buffer = mutable_signing_buffer(&[], 1, &value);
    assert_eq!(buffer, b"3:seqi1e1:v12:Hello World!");
    assert_eq!(
        mutable_target(&key, None).to_vec(),
        from_hex("4a533d47ec9c7d95b1ad75f576cffc641853b750")
    );
    let signature = from_hex(concat!(
        "305ac8aeb6c9c151fa120f120ea2cfb923564e11552d06a5d856091e5e853cff",
        "1260d3f39e4999684aa92eb73ffd136e6f4f3ecbfda0ce53a1608ecd7ae21f01"
    ));
    assert!(verify_ed25519(&key, &buffer, &signature));

    let salt = b"foobar";
    let buffer = mutable_signing_buffer(salt, 1, &value);
    assert_eq!(buffer, b"4:salt6:foobar3:seqi1e1:v12:Hello World!");
    assert_eq!(
        mutable_target(&key, Some(salt)).to_vec(),
        from_hex("411eba73b6f087ca51a3795d9c8c938d365e32c1")
    );
    let signature = from_hex(concat!(
        "6834284b6b24c3204eb2fea824d82f88883a3d95e8b4a21b8c0ded553d17d17d",
        "df9a8a7104b1258f30bed3787e6cb896fca78c58f8e03b5f18f14951a87d9a08"
    ));
    assert!(verify_ed25519(&key, &buffer, &signature));
}

#[test]
fn bep46_magnet_targets_match() {
    let key: [u8; 32] =
        from_hex("8543d3e6115f0f98c944077a4493dcd543e49c739fd998550a1f614ab36ed63e")
            .try_into()
            .unwrap();
    assert_eq!(
        mutable_target(&key, None).to_vec(),
        from_hex("cc3f9d90b572172053626f9980ce261a850d050b")
    );
    assert_eq!(
        mutable_target(&key, Some(&[0x6e])).to_vec(),
        from_hex("59ee7c2cb9b4f7eb1986ee2d18fd2fdb8a56554f")
    );
}

#[test]
fn salt_changes_the_mutable_target() {
    let key = [9u8; 32];
    assert_ne!(
        mutable_target(&key, None),
        mutable_target(&key, Some(b"salt"))
    );
    // An empty salt is the same as none, as the spec says.
    assert_eq!(mutable_target(&key, None), mutable_target(&key, Some(&[])));
}

#[test]
fn stores_valid_mutable_put_and_answers_get() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let key_pair = test_keypair(1);
    let item = signed_item(&key_pair, Some(b"torrent"), 3, b"payload");
    let target = item.target();

    let response = put_mutable_to(&mut session, &client, &item);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));
    let stored = session.items.get(&target).unwrap();
    assert_eq!(stored.value, Value::bytes(b"payload".to_vec()));
    assert_eq!(stored.mutable.as_ref().unwrap().seq, 3);

    let get = query(
        "get",
        "mg",
        vec![
            ("id", Value::bytes(vec![1u8; 20])),
            ("target", Value::bytes(target.to_vec())),
        ],
    );
    let response = exchange(&mut session, &client, &get);
    let body = response.get("r").unwrap();
    assert_eq!(body.get("v"), Some(&Value::bytes(b"payload".to_vec())));
    assert_eq!(body.get("k").and_then(Value::as_bytes), Some(&item.key[..]));
    assert_eq!(body.get("seq").and_then(Value::as_int), Some(3));
    assert_eq!(
        body.get("sig").and_then(Value::as_bytes),
        Some(&item.signature[..])
    );
}

#[test]
fn rejects_mutable_put_with_wrong_signature() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let key_pair = test_keypair(2);
    let mut item = signed_item(&key_pair, None, 1, b"payload");
    item.signature[0] ^= 0xff;

    let response = put_mutable_to(&mut session, &client, &item);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    let error = response.get("e").and_then(Value::as_list).unwrap();
    assert_eq!(error[0].as_int(), Some(206));
    assert!(session.items.is_empty());
}

#[test]
fn rejects_stale_mutable_put() {
    let mut session = Session::open().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let key_pair = test_keypair(3);
    let newer = signed_item(&key_pair, None, 5, b"new");
    let response = put_mutable_to(&mut session, &client, &newer);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));

    // An older sequence number is refused and leaves the stored item alone.
    let older = signed_item(&key_pair, None, 4, b"old");
    let response = put_mutable_to(&mut session, &client, &older);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("e"));
    let error = response.get("e").and_then(Value::as_list).unwrap();
    assert_eq!(error[0].as_int(), Some(302));
    assert_eq!(
        session.items.get(&newer.target()).unwrap().value,
        Value::bytes(b"new".to_vec())
    );

    // A newer one replaces it.
    let newest = signed_item(&key_pair, None, 6, b"newest");
    let response = put_mutable_to(&mut session, &client, &newest);
    assert_eq!(response.get("y").and_then(Value::as_str), Some("r"));
    assert_eq!(
        session.items.get(&newer.target()).unwrap().value,
        Value::bytes(b"newest".to_vec())
    );
}

#[test]
fn get_mutable_returns_a_verified_value() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let key_pair = test_keypair(4);
    let item = signed_item(&key_pair, Some(b"salt"), 2, b"Hello World!");
    let target = item.target();

    let server_thread = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (size, from) = server.recv_from(&mut buffer).unwrap();
        let request = bencode::decode(&buffer[..size]).unwrap();
        assert_eq!(request.get("q").and_then(Value::as_str), Some("get"));
        assert_eq!(
            request
                .get("a")
                .and_then(|args| args.get("target"))
                .and_then(Value::as_bytes),
            Some(&target[..])
        );
        let transaction = request.get("t").unwrap().as_bytes().unwrap().to_vec();
        let response = Value::dict([
            ("t", Value::bytes(transaction)),
            ("y", Value::text("r")),
            (
                "r",
                Value::dict([
                    ("id", Value::bytes(vec![7u8; 20])),
                    ("token", Value::text("tok")),
                    ("k", Value::bytes(item.key.to_vec())),
                    ("seq", Value::int(item.seq)),
                    ("sig", Value::bytes(item.signature.to_vec())),
                    ("v", Value::bytes(item.value.clone())),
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
    assert_eq!(
        get_mutable(&target, Some(b"salt"), &config).unwrap(),
        Some(b"Hello World!".to_vec())
    );
    server_thread.join().unwrap();
}
