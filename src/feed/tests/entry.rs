use crate::feed::date::timestamp;
use crate::feed::{latest, latest_torrent};

use super::entry;

#[test]
fn latest_falls_back_to_the_last_undated_entry() {
    let feed = vec![
        entry(Some("first"), "http://example.com/1", None),
        entry(Some("second"), "http://example.com/2", None),
    ];
    assert_eq!(latest(&feed).unwrap().title.as_deref(), Some("second"));
}

#[test]
fn latest_orders_rfc3339_and_rfc822_dates() {
    let feed = vec![
        entry(
            Some("newer"),
            "http://example.com/2",
            Some("2024-01-03T00:00:00Z"),
        ),
        entry(
            Some("older"),
            "http://example.com/1",
            Some("Tue, 02 Jan 2024 00:00:00 GMT"),
        ),
    ];
    assert_eq!(latest(&feed).unwrap().title.as_deref(), Some("newer"));
    assert_eq!(
        timestamp("2024-01-03T00:00:00Z"),
        Some([2024, 1, 3, 0, 0, 0])
    );
    assert_eq!(
        timestamp("Tue, 02 Jan 2024 03:04:05 GMT"),
        Some([2024, 1, 2, 3, 4, 5])
    );
    assert_eq!(timestamp("not a date"), None);
}

#[test]
fn latest_torrent_skips_entries_without_inline_metainfo() {
    let mut older = entry(
        Some("older"),
        "http://example.com/1",
        Some("2024-01-01T00:00:00Z"),
    );
    older.torrent = Some(vec![1]);
    let mut newer = entry(
        Some("newer"),
        "http://example.com/2",
        Some("2024-01-02T00:00:00Z"),
    );
    newer.torrent = Some(vec![2]);
    // Newest overall, but only a link: not a candidate for latest_torrent.
    let link_only = entry(
        Some("link"),
        "http://example.com/3",
        Some("2024-01-03T00:00:00Z"),
    );
    let feed = vec![older, link_only, newer];
    assert_eq!(
        latest_torrent(&feed).unwrap().title.as_deref(),
        Some("newer")
    );
    assert_eq!(latest(&feed).unwrap().title.as_deref(), Some("link"));
}

#[test]
fn latest_torrent_is_none_without_torrents() {
    let feed = vec![
        entry(Some("a"), "http://example.com/a", None),
        entry(Some("b"), "http://example.com/b", None),
    ];
    assert_eq!(latest_torrent(&feed), None);
    assert_eq!(latest_torrent(&[]), None);
}
