use super::*;

#[test]
fn roundtrips_ipv4_and_ipv6() {
    let added: Vec<SocketAddr> = vec![
        "10.0.0.1:6881".parse().unwrap(),
        "[::1]:51413".parse().unwrap(),
    ];
    let dropped: Vec<SocketAddr> = vec!["10.0.0.2:80".parse().unwrap()];
    let decoded = decode(&encode(&added, &dropped)).unwrap();
    assert_eq!(decoded.added, added);
    assert_eq!(decoded.dropped, dropped);
}

#[test]
fn ignores_malformed_entries() {
    // 6-byte entries with a zero port and an unspecified address.
    let payload = Value::dict([(
        "added",
        Value::bytes(vec![0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0]),
    )]);
    let decoded = decode(&bencode::encode_to_vec(&payload)).unwrap();
    assert!(decoded.added.is_empty());
}

#[test]
fn rejects_non_bencode_payloads() {
    assert!(decode(b"not bencode").is_err());
}
