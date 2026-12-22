use super::*;
use std::net::{IpAddr, Ipv6Addr};

const INFO_HASH: [u8; 20] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67,
];
const INFO_HASH_HEX: &str = "0123456789abcdef0123456789abcdef01234567";

fn from() -> SocketAddr {
    "192.0.2.10:5555".parse().unwrap()
}

#[test]
fn encodes_a_well_formed_search() {
    let message = encode_search(&INFO_HASH, 6881, "cookie-value");
    let text = String::from_utf8(message).unwrap();
    assert!(text.starts_with("BT-SEARCH * HTTP/1.1\r\n"));
    assert!(text.contains("Host: 239.192.152.143:6771\r\n"));
    assert!(text.contains("Port: 6881\r\n"));
    assert!(text.contains(&format!("Infohash: {INFO_HASH_HEX}\r\n")));
    assert!(text.contains("cookie: cookie-value\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn round_trips_through_parse() {
    let message = encode_search(&INFO_HASH, 51413, "abc");
    let (peer, info_hash) = parse_search(&message, from()).unwrap();
    assert_eq!(peer, "192.0.2.10:51413".parse().unwrap());
    assert_eq!(info_hash, INFO_HASH);
}

#[test]
fn uses_source_ip_not_host_header() {
    let message = b"BT-SEARCH * HTTP/1.1\r\n\
                    Host: 10.0.0.1:6771\r\n\
                    Port: 6881\r\n\
                    Infohash: 0123456789abcdef0123456789abcdef01234567\r\n\
                    \r\n";
    let (peer, _) = parse_search(message, from()).unwrap();
    assert_eq!(peer.ip(), from().ip());
}

#[test]
fn header_names_are_case_insensitive() {
    let message = b"BT-SEARCH * HTTP/1.1\r\n\
                    PORT: 6881\r\n\
                    InfoHash: 0123456789ABCDEF0123456789ABCDEF01234567\r\n\
                    \r\n";
    let (peer, info_hash) = parse_search(message, from()).unwrap();
    assert_eq!(peer.port(), 6881);
    assert_eq!(info_hash, INFO_HASH);
}

#[test]
fn ignores_non_search_messages() {
    for message in [
        &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        &b"BT-ANNOUNCE * HTTP/1.1\r\nPort: 1\r\n\r\n"[..],
        &b"BT-SEARCH * HTTP/1.0\r\nPort: 1\r\n\r\n"[..],
        &b"BT-SEARCH\r\nPort: 1\r\n\r\n"[..],
        &b""[..],
    ] {
        assert!(parse_search(message, from()).is_none(), "{message:?}");
    }
}

#[test]
fn ignores_malformed_messages() {
    let cases: &[&[u8]] = &[
        // Not UTF-8.
        &[0xff, 0xfe, 0x00],
        // Header without a colon.
        b"BT-SEARCH * HTTP/1.1\r\nPort 6881\r\n\r\n",
        // Only LF line endings.
        b"BT-SEARCH * HTTP/1.1\nPort: 6881\nInfohash: 0123456789abcdef0123456789abcdef01234567\n\n",
    ];
    for message in cases {
        assert!(parse_search(message, from()).is_none(), "{message:?}");
    }
}

#[test]
fn requires_port_and_infohash() {
    let no_port =
        b"BT-SEARCH * HTTP/1.1\r\nInfohash: 0123456789abcdef0123456789abcdef01234567\r\n\r\n";
    let no_hash = b"BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\n\r\n";
    assert!(parse_search(no_port, from()).is_none());
    assert!(parse_search(no_hash, from()).is_none());
}

#[test]
fn rejects_bad_ports() {
    for port in ["0", "not-a-number", "70000", "-1"] {
        let message =
            format!("BT-SEARCH * HTTP/1.1\r\nPort: {port}\r\nInfohash: {INFO_HASH_HEX}\r\n\r\n");
        assert!(
            parse_search(message.as_bytes(), from()).is_none(),
            "port {port}"
        );
    }
}

#[test]
fn rejects_bad_info_hashes() {
    let cases = [
        // Too short.
        "0123456789abcdef0123456789abcdef0123456",
        // Too long.
        "0123456789abcdef0123456789abcdef012345678",
        // Not hex.
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        // Empty.
        "",
    ];
    for hash in cases {
        let message = format!("BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: {hash}\r\n\r\n");
        assert!(
            parse_search(message.as_bytes(), from()).is_none(),
            "hash {hash:?}"
        );
    }
}

#[test]
fn keeps_ipv6_source_addresses() {
    let from = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 6771);
    let message = encode_search(&INFO_HASH, 6881, "abc");
    let (peer, _) = parse_search(&message, from).unwrap();
    assert_eq!(peer, "[::1]:6881".parse().unwrap());
}

#[test]
fn extra_headers_and_body_are_ignored() {
    let message = b"BT-SEARCH * HTTP/1.1\r\n\
                    Host: 239.192.152.143:6771\r\n\
                    X-Whatever: yes\r\n\
                    Port: 6881\r\n\
                    Infohash: 0123456789abcdef0123456789abcdef01234567\r\n\
                    \r\n\
                    ignored body";
    let (peer, info_hash) = parse_search(message, from()).unwrap();
    assert_eq!(peer.port(), 6881);
    assert_eq!(info_hash, INFO_HASH);
}

#[test]
fn cookie_is_opaque_and_random() {
    let first = random_cookie();
    let second = random_cookie();
    assert_eq!(first.len(), 16);
    assert_ne!(first, second);
}
