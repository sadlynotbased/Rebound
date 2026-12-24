use crate::bencode;
use crate::bencode::Value;
use crate::feed::latest;
use crate::feed::parse::parse_feed_body;
use crate::feed::xml::parse_feed_xml;
use crate::feed::FeedError;

#[test]
fn empty_feed_has_no_entries() {
    let entries =
        parse_feed_xml("<rss><channel></channel></rss>", "http://example.com/feed").unwrap();
    assert!(entries.is_empty());
    assert_eq!(latest(&entries), None);
    assert!(parse_feed_body(b"   \n", "http://example.com/feed")
        .unwrap()
        .is_empty());
}

#[test]
fn parses_a_bep39_torrent_response() {
    let info = Value::dict([
        ("name", Value::text("episode-2.bin")),
        ("length", Value::int(4)),
        ("piece length", Value::int(4)),
        ("pieces", Value::bytes(vec![0u8; 20])),
    ]);
    let body = bencode::encode_to_vec(&Value::dict([("info", info)]));
    let entries = parse_feed_body(&body, "http://updates.example/feed?info_hash=00").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title.as_deref(), Some("episode-2.bin"));
    assert_eq!(
        entries[0].torrent_url,
        "http://updates.example/feed?info_hash=00"
    );
    assert_eq!(entries[0].torrent.as_deref(), Some(body.as_slice()));
}

#[test]
fn rejects_a_bencoded_non_torrent() {
    let body = bencode::encode_to_vec(&Value::dict([(
        "announce",
        Value::text("http://tracker.example/announce"),
    )]));
    assert!(matches!(
        parse_feed_body(&body, "http://updates.example/feed"),
        Err(FeedError::Malformed(_))
    ));
}

#[test]
fn leading_whitespace_is_trimmed_before_parsing() {
    let info = Value::dict([
        ("name", Value::text("episode.bin")),
        ("length", Value::int(4)),
        ("piece length", Value::int(4)),
        ("pieces", Value::bytes(vec![0u8; 20])),
    ]);
    let torrent = bencode::encode_to_vec(&Value::dict([("info", info)]));

    let mut body = b" \n\t".to_vec();
    body.extend_from_slice(&torrent);
    let entries = parse_feed_body(&body, "http://updates.example/feed").unwrap();
    assert_eq!(entries.len(), 1);
    // The trimmed bytes are what got parsed and kept, not the padding.
    assert_eq!(entries[0].torrent.as_deref(), Some(torrent.as_slice()));

    let xml =
        b"\n  <rss><channel><item><title>x</title><link>a.torrent</link></item></channel></rss>";
    let entries = parse_feed_body(xml, "http://updates.example/feed").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title.as_deref(), Some("x"));
}

#[test]
fn rejects_a_body_that_is_neither_torrent_nor_xml() {
    assert!(matches!(
        parse_feed_body(b"hello", "http://updates.example/feed"),
        Err(FeedError::Malformed(_))
    ));
    assert!(matches!(
        parse_feed_body(&[0xff, 0xfe], "http://updates.example/feed"),
        Err(FeedError::Malformed(_))
    ));
}
