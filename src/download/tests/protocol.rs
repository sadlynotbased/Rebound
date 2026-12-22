use super::*;

#[test]
fn extension_handshake_marks_partial_seeds_upload_only() {
    let plain = extension_handshake(false, false);
    let value = bencode::decode(&plain).unwrap();
    assert_eq!(value.get("upload_only"), None);
    assert_eq!(
        value
            .get("m")
            .and_then(|map| map.get(extension::UT_PEX))
            .and_then(bencode::Value::as_int),
        Some(extension::OUR_PEX_ID as i64)
    );

    let marked = extension_handshake(true, false);
    let value = bencode::decode(&marked).unwrap();
    assert_eq!(
        value.get("upload_only").and_then(bencode::Value::as_int),
        Some(1)
    );
    // The extra key does not break the normal handshake parser.
    assert!(extension::decode_handshake(&marked).is_ok());

    // A private torrent does not advertise PEX at all (BEP 27).
    let private = bencode::decode(&extension_handshake(false, true)).unwrap();
    assert_eq!(
        private.get("m").and_then(|map| map.get(extension::UT_PEX)),
        None
    );
}

#[test]
fn private_torrents_only_use_the_tracker() {
    let private = Discovery::for_torrent(true, true, true);
    assert!(!private.dht);
    assert!(!private.lsd);
    assert!(!private.pex);

    // Public torrents keep the user's discovery settings.
    assert_eq!(
        Discovery::for_torrent(false, true, false),
        Discovery {
            dht: true,
            lsd: false,
            pex: true,
        }
    );
}

#[test]
fn lan_discovery_is_off_for_private_torrents() {
    // BEP 27 wins over the user's LSD switch.
    assert!(!lan_discovery(true, true));
    assert!(!lan_discovery(true, false));
    // Public torrents follow the switch.
    assert!(lan_discovery(false, true));
    assert!(!lan_discovery(false, false));
}

#[test]
fn peer_upload_only_flag_is_parsed() {
    let one = bencode::Value::dict([("upload_only", bencode::Value::int(1))]);
    assert!(peer_upload_only(&bencode::encode_to_vec(&one)));
    let zero = bencode::Value::dict([("upload_only", bencode::Value::int(0))]);
    assert!(!peer_upload_only(&bencode::encode_to_vec(&zero)));
    // Absent, malformed or wrongly typed values are not upload-only.
    let absent = bencode::Value::dict([(
        "m",
        bencode::Value::dict([("ut_pex", bencode::Value::int(2))]),
    )]);
    assert!(!peer_upload_only(&bencode::encode_to_vec(&absent)));
    assert!(!peer_upload_only(b"not bencode"));
    assert!(!peer_upload_only(b"d11:upload_only3:nonee"));
}

#[test]
fn paused_announce_query_marks_the_event_and_reports_left() {
    let request = AnnounceRequest {
        info_hash: [0xab; 20],
        peer_id: [b'A'; 20],
        port: 6881,
        uploaded: 10,
        downloaded: 20,
        left: 42,
        event: Event::Started,
    };
    let query = paused_query(&request);
    assert!(query.contains("event=paused"));
    assert!(!query.contains("event=started"));
    assert!(query.contains("left=42"));
    assert!(query.contains("port=6881"));
    assert!(query.contains("compact=1"));
    assert!(query.contains(&format!("key={}", request.key())));
    assert!(query.contains(&format!("info_hash={}", util::percent_encode(&[0xab; 20]))));
}
