use crate::feed::rss::parse_torrent_feed_xml;
use crate::feed::{latest_torrent_feed, FeedError, TorrentFeedEntry};

const FEED: &str = "http://example.com/feeds/updates.xml";

fn entry(
    title: Option<&str>,
    url: &str,
    length: Option<u64>,
    published: Option<&str>,
) -> TorrentFeedEntry {
    TorrentFeedEntry {
        title: title.map(str::to_string),
        torrent_url: url.to_string(),
        length,
        published: published.map(str::to_string),
    }
}

#[test]
fn parses_enclosure_items() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel>
            <title>Featured content</title>
            <item>
                <title>WillisEarlBeal-BitTorrent</title>
                <guid>e380a6c5ae0fb15f296d29964a56250780b05ad7</guid>
                <pubDate>Tue, 02 Jan 2024 03:04:05 GMT</pubDate>
                <enclosure url="torrents/ep2.torrent"
                           type="application/x-bittorrent" length="12216"/>
            </item>
        </channel></rss>"#;
    let entries = parse_torrent_feed_xml(xml, FEED).unwrap();
    assert_eq!(
        entries,
        vec![entry(
            Some("WillisEarlBeal-BitTorrent"),
            "http://example.com/feeds/torrents/ep2.torrent",
            Some(12216),
            Some("Tue, 02 Jan 2024 03:04:05 GMT"),
        )]
    );
}

#[test]
fn missing_enclosure_falls_back_to_link_and_guid() {
    let xml = r#"<rss><channel>
        <item><title>by link</title><link>ep1.torrent</link></item>
        <item><title>by guid</title><guid>magnet:?xt=urn:btih:00</guid></item>
        <item>
            <title>wrong enclosure</title>
            <enclosure url="song.mp3" type="audio/mpeg"/>
            <link>ep4.torrent?mirror=1</link>
        </item>
        <item>
            <title>not a torrent</title>
            <link>http://example.com/page.html</link>
            <guid>unique-id</guid>
        </item>
    </channel></rss>"#;
    let entries = parse_torrent_feed_xml(xml, FEED).unwrap();
    let titles: Vec<_> = entries
        .iter()
        .map(|entry| entry.title.as_deref().unwrap())
        .collect();
    assert_eq!(titles, ["by link", "by guid", "wrong enclosure"]);
    assert_eq!(
        entries[0].torrent_url,
        "http://example.com/feeds/ep1.torrent"
    );
    assert_eq!(entries[1].torrent_url, "magnet:?xt=urn:btih:00");
    assert_eq!(
        entries[2].torrent_url,
        "http://example.com/feeds/ep4.torrent?mirror=1"
    );
    assert_eq!(entries[0].length, None);
}

#[test]
fn skips_malformed_items() {
    let xml = r#"<rss><channel>
        <item><title>no url</title><enclosure type="application/x-bittorrent"/></item>
        <item>
            <title>bad length</title>
            <enclosure url="a.torrent" type="application/x-bittorrent" length="lots"/>
        </item>
        <item><title>empty</title></item>
    </channel></rss>"#;
    let entries = parse_torrent_feed_xml(xml, FEED).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title.as_deref(), Some("bad length"));
    assert_eq!(entries[0].length, None);
}

#[test]
fn malformed_xml_is_rejected() {
    for xml in [
        "<rss><channel>",
        "<rss></channel></rss>",
        "<rss><item></rss>",
    ] {
        assert!(matches!(
            parse_torrent_feed_xml(xml, FEED),
            Err(FeedError::Malformed(_))
        ));
    }
}

#[test]
fn empty_feed_has_no_entries() {
    for xml in ["<rss><channel></channel></rss>", "<rss/>"] {
        let entries = parse_torrent_feed_xml(xml, FEED).unwrap();
        assert!(entries.is_empty());
        assert_eq!(latest_torrent_feed(&entries), None);
    }
}

#[test]
fn newest_entry_wins() {
    let feed = vec![
        entry(
            Some("newest"),
            "http://example.com/3.torrent",
            None,
            Some("2024-01-03T00:00:00Z"),
        ),
        entry(
            Some("older"),
            "http://example.com/1.torrent",
            None,
            Some("Tue, 02 Jan 2024 00:00:00 GMT"),
        ),
        entry(
            Some("middle"),
            "http://example.com/2.torrent",
            None,
            Some("2024-01-02T12:00:00Z"),
        ),
        entry(Some("undated"), "http://example.com/4.torrent", None, None),
    ];
    assert_eq!(
        latest_torrent_feed(&feed).unwrap().title.as_deref(),
        Some("newest")
    );
}

#[test]
fn newest_falls_back_to_the_last_undated_entry() {
    let feed = vec![
        entry(Some("first"), "http://example.com/1.torrent", None, None),
        entry(Some("second"), "http://example.com/2.torrent", None, None),
    ];
    assert_eq!(
        latest_torrent_feed(&feed).unwrap().title.as_deref(),
        Some("second")
    );
}
