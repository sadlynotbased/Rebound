use crate::bencode::Value;
use crate::feed::{feed_url, originator, with_info_hash};

use super::torrent_with_info;

#[test]
fn feed_url_comes_from_the_info_dictionary() {
    let torrent = torrent_with_info(vec![(
        "update-url",
        Value::text("http://updates.example/feed"),
    )]);
    assert_eq!(
        feed_url(&torrent).as_deref(),
        Some("http://updates.example/feed")
    );
}

#[test]
fn feed_url_is_absent_or_empty_without_a_usable_field() {
    assert_eq!(feed_url(&torrent_with_info(Vec::new())), None);
    let empty = torrent_with_info(vec![("update-url", Value::text("  "))]);
    assert_eq!(feed_url(&empty), None);
    let wrong_type = torrent_with_info(vec![("update-url", Value::int(1))]);
    assert_eq!(feed_url(&wrong_type), None);
}

#[test]
fn originator_certificate_is_exposed() {
    let torrent = torrent_with_info(vec![("originator", Value::bytes(vec![0x30, 0x82, 0x01]))]);
    assert_eq!(originator(&torrent), Some(vec![0x30, 0x82, 0x01]));
}

#[test]
fn info_hash_is_appended_as_hex() {
    let hash = [0xab; 20];
    assert_eq!(
        with_info_hash("http://updates.example/feed", &hash),
        format!("http://updates.example/feed?info_hash={}", "ab".repeat(20))
    );
}

#[test]
fn info_hash_goes_before_a_fragment() {
    let hash = [0x01; 20];
    assert_eq!(
        with_info_hash("http://updates.example/feed#frag", &hash),
        format!(
            "http://updates.example/feed?info_hash={}#frag",
            "01".repeat(20)
        )
    );
    assert_eq!(
        with_info_hash("http://updates.example/feed?key=1#frag", &hash),
        format!(
            "http://updates.example/feed?key=1&info_hash={}#frag",
            "01".repeat(20)
        )
    );
}

#[test]
fn info_hash_keeps_an_existing_query() {
    let hash = [0x01; 20];
    assert_eq!(
        with_info_hash("http://updates.example/feed?key=1", &hash),
        format!(
            "http://updates.example/feed?key=1&info_hash={}",
            "01".repeat(20)
        )
    );
    assert_eq!(
        with_info_hash("http://updates.example/feed?", &hash),
        format!("http://updates.example/feed?info_hash={}", "01".repeat(20))
    );
}
