use super::*;

#[test]
fn parses_ipv4_peers() {
    let data = [10, 0, 0, 1, 0x1a, 0xe1, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        parse_peers(&data, false),
        vec!["10.0.0.1:6881".parse().unwrap()]
    );
}

#[test]
fn parses_ipv6_peers() {
    let mut data = vec![0u8; 18];
    data[15] = 1;
    data[16] = 0x1a;
    data[17] = 0xe1;
    assert_eq!(
        parse_peers(&data, true),
        vec!["[::1]:6881".parse().unwrap()]
    );
}

#[test]
fn reads_header_fields() {
    let response = [0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 5];
    assert_eq!(read_u32(&response, 0), 1);
    check_header(&response, 0xdead_beef).unwrap();
    assert!(check_header(&response, 1).is_err());
}

fn request() -> AnnounceRequest {
    AnnounceRequest {
        info_hash: [0x11; 20],
        peer_id: [0x22; 20],
        port: 6881,
        uploaded: 1,
        downloaded: 2,
        left: 3,
        event: crate::tracker::Event::Started,
    }
}

#[test]
fn empty_options_leave_the_bep15_packet_unchanged() {
    let request = request();
    let connection_id = 0x0102_0304_0506_0708u64;
    let transaction = 0xdead_beefu32;
    let packet = announce_packet(connection_id, transaction, &request, &[]);

    let mut expected = Vec::new();
    expected.extend_from_slice(&connection_id.to_be_bytes());
    expected.extend_from_slice(&ANNOUNCE_ACTION.to_be_bytes());
    expected.extend_from_slice(&transaction.to_be_bytes());
    expected.extend_from_slice(&request.info_hash);
    expected.extend_from_slice(&request.peer_id);
    expected.extend_from_slice(&request.downloaded.to_be_bytes());
    expected.extend_from_slice(&request.left.to_be_bytes());
    expected.extend_from_slice(&request.uploaded.to_be_bytes());
    expected.extend_from_slice(&request.event.as_u32().to_be_bytes());
    expected.extend_from_slice(&0u32.to_be_bytes());
    expected.extend_from_slice(&request.key().to_be_bytes());
    expected.extend_from_slice(&(-1i32).to_be_bytes());
    expected.extend_from_slice(&request.port.to_be_bytes());

    assert_eq!(packet, expected);
    assert_eq!(packet.len(), 98);
    assert!(encode_options(&[]).is_empty());
}

#[test]
fn encodes_and_parses_options_roundtrip() {
    let options = vec![
        url_data("/announce?passkey=secret"),
        (0x42, vec![0, 1, 2, 3]),
        (0x7f, Vec::new()),
    ];
    let encoded = encode_options(&options);
    assert_eq!(encoded.last(), Some(&OPTION_END_OF_OPTIONS));
    assert_eq!(parse_options(&encoded).unwrap(), options);
}

#[test]
fn skips_unknown_options_when_parsing() {
    // NOP, unknown type 0x42 with three bytes, URLData, EndOfOptions.
    let data = [1, 0x42, 3, 9, 8, 7, 2, 2, b'h', b'i', 0];
    assert_eq!(
        parse_options(&data).unwrap(),
        vec![(0x42, vec![9, 8, 7]), (2, b"hi".to_vec())]
    );
}

#[test]
fn end_of_options_stops_parsing() {
    assert_eq!(
        parse_options(&[2, 1, b'a', 0, 0xff, 0xff]).unwrap(),
        vec![(2, b"a".to_vec())]
    );
}

#[test]
fn rejects_malformed_option_lengths() {
    for data in [
        &[2u8][..],
        &[2, 5, 1, 2][..],
        &[0x42][..],
        &[2, 1, 0xaa, 2, 4, 1][..],
    ] {
        assert!(
            matches!(parse_options(data), Err(TrackerError::Malformed(_))),
            "expected {data:?} to be rejected"
        );
    }
}

#[test]
fn chunks_option_data_at_255_bytes() {
    let encoded = encode_options(&[(OPTION_URL_DATA, vec![7u8; 300])]);
    assert_eq!(
        parse_options(&encoded).unwrap(),
        vec![
            (OPTION_URL_DATA, vec![7; 255]),
            (OPTION_URL_DATA, vec![7; 45]),
        ]
    );
}
