use super::*;

#[test]
fn handshake_roundtrip() {
    let encoded = encode_handshake(Some(1234));
    let decoded = decode_handshake(&encoded).unwrap();
    assert_eq!(decoded.metadata_size, Some(1234));
    assert_eq!(decoded.ut_metadata, Some(1));
    assert_eq!(decoded.ut_pex, Some(2));
    assert_eq!(decoded.ut_holepunch, Some(4));
    assert_eq!(decoded.hashpiece, Some(5));
    assert_eq!(decoded.tex, Some(6));
    assert_eq!(decoded.tracker_hash, None);
    assert_eq!(decoded.client.as_deref(), Some("Rebound 0.1"));
}

#[test]
fn handshake_carries_the_tracker_hash() {
    let trackers = vec!["http://tracker.example/announce".to_string()];
    let payload = set_tracker_hash(encode_handshake(None), &trackers);
    let decoded = decode_handshake(&payload).unwrap();
    assert_eq!(decoded.tex, Some(OUR_TEX_ID));
    assert_eq!(decoded.tracker_hash, Some(tracker_list_hash(&trackers)));

    // A `tr` that is not 20 bytes is ignored rather than failing the peer.
    let bad = bencode::encode_to_vec(&Value::dict([("tr", Value::bytes(vec![0u8; 19]))]));
    assert_eq!(decode_handshake(&bad).unwrap().tracker_hash, None);
}

#[test]
fn tracker_exchange_roundtrip() {
    let urls = vec![
        "http://tracker.example/announce".to_string(),
        "udp://tracker.example:6969".to_string(),
    ];
    assert_eq!(
        decode_tracker_exchange(&encode_tracker_exchange(&urls)).unwrap(),
        TrackerExchange { added: urls }
    );
    // An empty update is encodable, though the session never sends one.
    assert!(decode_tracker_exchange(&encode_tracker_exchange(&[]))
        .unwrap()
        .added
        .is_empty());
}

#[test]
fn tracker_exchange_rejects_malformed_payloads() {
    assert!(matches!(
        decode_tracker_exchange(b"not bencode"),
        Err(ExtensionError::Bencode(_))
    ));
    let missing = bencode::encode_to_vec(&Value::dict([("other", Value::int(1))]));
    assert!(matches!(
        decode_tracker_exchange(&missing),
        Err(ExtensionError::MissingField("added"))
    ));
    let not_list = bencode::encode_to_vec(&Value::dict([("added", Value::int(1))]));
    assert!(matches!(
        decode_tracker_exchange(&not_list),
        Err(ExtensionError::InvalidPayload(_))
    ));
    let not_string =
        bencode::encode_to_vec(&Value::dict([("added", Value::list(vec![Value::int(1)]))]));
    assert!(matches!(
        decode_tracker_exchange(&not_string),
        Err(ExtensionError::InvalidPayload(_))
    ));
}

#[test]
fn tracker_list_hash_ignores_order_and_case() {
    let one = vec![
        "HTTP://Tracker.Example/announce".to_string(),
        "udp://b.example:80/x".to_string(),
    ];
    let two = vec![
        "udp://b.example:80/x".to_string(),
        "http://tracker.example/announce".to_string(),
    ];
    assert_eq!(tracker_list_hash(&one), tracker_list_hash(&two));
    assert_ne!(tracker_list_hash(&one), tracker_list_hash(&two[..1]));
    // Duplicates do not change the hash either.
    let mut doubled = two.clone();
    doubled.push(two[0].clone());
    assert_eq!(tracker_list_hash(&two), tracker_list_hash(&doubled));
}

#[test]
fn tracker_urls_are_quote_normalized() {
    // Unreserved escapes decode; the rest become lower-case hex.
    assert_eq!(normalize_tracker_url("http://A/%7e%2F"), "http://a/~%2f");
    // A URL without a scheme is left alone.
    assert_eq!(normalize_tracker_url("tracker.example"), "tracker.example");
}

#[test]
fn hashpiece_roundtrip() {
    let message = HashPiece {
        index: 7,
        begin: 16_384,
        hashes: vec![
            HashNode {
                offset: 30,
                hash: [0x11; 20],
            },
            HashNode {
                offset: 29,
                hash: [0x22; 20],
            },
            HashNode {
                offset: 0,
                hash: [0x33; 20],
            },
        ],
        data: vec![0xab, 0xcd, 0xef],
    };
    assert_eq!(
        decode_hashpiece(&encode_hashpiece(&message)).unwrap(),
        message
    );

    // Later subpieces carry no hash list.
    let later = HashPiece {
        index: 7,
        begin: 32_768,
        hashes: Vec::new(),
        data: vec![1, 2, 3, 4],
    };
    assert_eq!(decode_hashpiece(&encode_hashpiece(&later)).unwrap(), later);
}

#[test]
fn hashpiece_rejects_malformed_payloads() {
    // Shorter than the 12-byte header.
    assert!(matches!(
        decode_hashpiece(&[0u8; 11]),
        Err(ExtensionError::MissingField("hashpiece header"))
    ));

    // Hash list length runs past the end of the payload.
    let mut short = vec![0u8; 12];
    short[8..12].copy_from_slice(&8u32.to_be_bytes());
    assert!(matches!(
        decode_hashpiece(&short),
        Err(ExtensionError::MissingField("hashlist"))
    ));

    // Declared list is not valid bencode.
    let mut bad_bencode = vec![0u8; 12];
    bad_bencode[8..12].copy_from_slice(&2u32.to_be_bytes());
    bad_bencode.extend_from_slice(b"i1");
    assert!(matches!(
        decode_hashpiece(&bad_bencode),
        Err(ExtensionError::Bencode(_))
    ));

    // A hash node whose hash is not 20 bytes.
    let list = bencode::encode_to_vec(&Value::list(vec![Value::list(vec![
        Value::int(0),
        Value::bytes(vec![0u8; 19]),
    ])]));
    let mut short_hash = Vec::new();
    short_hash.extend_from_slice(&0u32.to_be_bytes());
    short_hash.extend_from_slice(&0u32.to_be_bytes());
    short_hash.extend_from_slice(&(list.len() as u32).to_be_bytes());
    short_hash.extend_from_slice(&list);
    assert!(matches!(
        decode_hashpiece(&short_hash),
        Err(ExtensionError::InvalidPayload("hash node hash"))
    ));

    // A hash node that is not a pair.
    let list = bencode::encode_to_vec(&Value::list(vec![Value::list(vec![Value::int(0)])]));
    let mut not_pair = Vec::new();
    not_pair.extend_from_slice(&0u32.to_be_bytes());
    not_pair.extend_from_slice(&0u32.to_be_bytes());
    not_pair.extend_from_slice(&(list.len() as u32).to_be_bytes());
    not_pair.extend_from_slice(&list);
    assert!(matches!(
        decode_hashpiece(&not_pair),
        Err(ExtensionError::InvalidPayload("hash node is not a pair"))
    ));

    // A negative node offset.
    let list = bencode::encode_to_vec(&Value::list(vec![Value::list(vec![
        Value::int(-1),
        Value::bytes(vec![0u8; 20]),
    ])]));
    let mut negative = Vec::new();
    negative.extend_from_slice(&0u32.to_be_bytes());
    negative.extend_from_slice(&0u32.to_be_bytes());
    negative.extend_from_slice(&(list.len() as u32).to_be_bytes());
    negative.extend_from_slice(&list);
    assert!(matches!(
        decode_hashpiece(&negative),
        Err(ExtensionError::InvalidPayload("hash node offset"))
    ));

    // The hash list itself must be a list.
    let list = bencode::encode_to_vec(&Value::int(1));
    let mut not_list = Vec::new();
    not_list.extend_from_slice(&0u32.to_be_bytes());
    not_list.extend_from_slice(&0u32.to_be_bytes());
    not_list.extend_from_slice(&(list.len() as u32).to_be_bytes());
    not_list.extend_from_slice(&list);
    assert!(matches!(
        decode_hashpiece(&not_list),
        Err(ExtensionError::InvalidPayload("hashlist is not a list"))
    ));
}

#[test]
fn handshake_without_metadata_size() {
    let decoded = decode_handshake(&encode_handshake(None)).unwrap();
    assert_eq!(decoded.metadata_size, None);
    assert_eq!(decoded.ut_metadata, Some(1));
}

#[test]
fn metadata_messages() {
    assert_eq!(
        decode_metadata_message(&encode_metadata_request(3)).unwrap(),
        MetadataMessage::Request { piece: 3 }
    );

    let mut data = bencode::encode_to_vec(&Value::dict([
        (b"msg_type".to_vec(), Value::int(1)),
        (b"piece".to_vec(), Value::int(0)),
        (b"total_size".to_vec(), Value::int(5)),
    ]));
    data.extend_from_slice(b"hello");
    assert_eq!(
        decode_metadata_message(&data).unwrap(),
        MetadataMessage::Data {
            piece: 0,
            total_size: 5,
            data: b"hello".to_vec()
        }
    );
}

#[test]
fn decodes_donthave() {
    let payload = bencode::encode_to_vec(&Value::dict([("piece", Value::int(7))]));
    assert_eq!(decode_donthave(&payload).unwrap(), 7);
    assert!(decode_donthave(b"d1:ai1ee").is_err());
}

fn address(text: &str) -> SocketAddr {
    text.parse().expect("valid test address")
}

#[test]
fn holepunch_messages_roundtrip() {
    for text in ["10.0.0.1:6881", "[2001:db8::1]:51413"] {
        let address = address(text);
        for message in [
            HolepunchMessage::Rendezvous { address },
            HolepunchMessage::Connect { address },
            HolepunchMessage::Error {
                address,
                code: HolepunchError::NoSupport,
            },
            HolepunchMessage::Error {
                address,
                code: HolepunchError::Unknown(99),
            },
        ] {
            assert_eq!(
                decode_holepunch(&encode_holepunch(message)).unwrap(),
                message
            );
        }
    }
}

#[test]
fn holepunch_rejects_missing_fields() {
    assert!(matches!(
        decode_holepunch(&[]),
        Err(ExtensionError::MissingField("msg_type"))
    ));
    assert!(matches!(
        decode_holepunch(&[HOLEPUNCH_CONNECT]),
        Err(ExtensionError::MissingField("addr_type"))
    ));
    // An IPv4 message is 12 bytes; every truncation must be an error.
    let full = encode_holepunch(HolepunchMessage::Connect {
        address: address("10.0.0.1:6881"),
    });
    for length in 0..full.len() {
        assert!(
            decode_holepunch(&full[..length]).is_err(),
            "length {length}"
        );
    }
    // An unknown address family is rejected rather than misread.
    assert!(matches!(
        decode_holepunch(&[HOLEPUNCH_CONNECT, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(ExtensionError::InvalidPayload(_))
    ));
}

#[test]
fn holepunch_rejects_unknown_message_type() {
    let mut payload = encode_holepunch(HolepunchMessage::Connect {
        address: address("10.0.0.1:6881"),
    });
    payload[0] = 9;
    assert!(matches!(
        decode_holepunch(&payload),
        Err(ExtensionError::UnknownMessage(9))
    ));
}

#[test]
fn rejects_unknown_messages() {
    let payload = bencode::encode_to_vec(&Value::dict([
        (b"msg_type".to_vec(), Value::int(9)),
        (b"piece".to_vec(), Value::int(0)),
    ]));
    assert!(matches!(
        decode_metadata_message(&payload),
        Err(ExtensionError::UnknownMessage(9))
    ));
}

/// BEP 10 reserves extension id 0 for "not supported".
#[test]
fn extension_id_zero_means_not_supported() {
    let payload = bencode::encode_to_vec(&Value::dict([(
        "m",
        Value::dict([
            (UT_METADATA, Value::int(0)),
            (UT_PEX, Value::int(0)),
            (UT_HOLEPUNCH, Value::int(0)),
            (TR_HASHPIECE, Value::int(0)),
            (LT_TEX, Value::int(0)),
        ]),
    )]));
    let decoded = decode_handshake(&payload).unwrap();
    assert_eq!(decoded.ut_metadata, None);
    assert_eq!(decoded.ut_pex, None);
    assert_eq!(decoded.ut_holepunch, None);
    assert_eq!(decoded.hashpiece, None);
    assert_eq!(decoded.tex, None);

    // A nonzero id is still usable.
    let payload = bencode::encode_to_vec(&Value::dict([(
        "m",
        Value::dict([(UT_METADATA, Value::int(3))]),
    )]));
    assert_eq!(decode_handshake(&payload).unwrap().ut_metadata, Some(3));
}
