use crate::feed::latest;
use crate::feed::xml::{parse_feed_xml, parse_xml};
use crate::feed::FeedError;

const BASE: &str = "http://example.com/feed";

#[test]
fn parses_rss_items_and_resolves_relative_links() {
    let xml = r#"<?xml version="1.0"?>
        <rss version="2.0"><channel>
            <title>Updates</title>
            <item>
                <title>Episode 2</title>
                <link>ep2.torrent</link>
                <pubDate>Tue, 02 Jan 2024 03:04:05 GMT</pubDate>
            </item>
            <item>
                <title>Episode 1</title>
                <enclosure url="/torrents/ep1.torrent" type="application/x-bittorrent"/>
                <pubDate>Mon, 01 Jan 2024 03:04:05 GMT</pubDate>
            </item>
        </channel></rss>"#;
    let entries = parse_feed_xml(xml, "http://example.com/feeds/updates.xml").unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].title.as_deref(), Some("Episode 2"));
    assert_eq!(
        entries[0].torrent_url,
        "http://example.com/feeds/ep2.torrent"
    );
    assert_eq!(
        entries[1].torrent_url,
        "http://example.com/torrents/ep1.torrent"
    );
    assert_eq!(
        latest(&entries).unwrap().title.as_deref(),
        Some("Episode 2")
    );
}

#[test]
fn parses_atom_entries_preferring_enclosures() {
    let xml = r#"<feed xmlns="http://www.w3.org/2005/Atom">
            <title>Updates</title>
            <entry>
                <title>Episode 3</title>
                <link rel="alternate" href="ep3.html"/>
                <link rel="enclosure" type="application/x-bittorrent" href="ep3.torrent"/>
                <updated>2024-01-03T03:04:05Z</updated>
            </entry>
        </feed>"#;
    let entries = parse_feed_xml(xml, "http://example.com/feeds/atom.xml").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].torrent_url,
        "http://example.com/feeds/ep3.torrent"
    );
    assert_eq!(
        entries[0].published.as_deref(),
        Some("2024-01-03T03:04:05Z")
    );
}

#[test]
fn decodes_entities_and_cdata() {
    let xml = r#"<rss><channel><item>
            <title><![CDATA[Episode & 4]]></title>
            <link>http://example.com/4.torrent?a=1&amp;b=2</link>
        </item></channel></rss>"#;
    let entries = parse_feed_xml(xml, "http://example.com/feed").unwrap();
    assert_eq!(entries[0].title.as_deref(), Some("Episode & 4"));
    assert_eq!(
        entries[0].torrent_url,
        "http://example.com/4.torrent?a=1&b=2"
    );
}

#[test]
fn rejects_malformed_xml() {
    assert!(matches!(
        parse_feed_xml("<rss><channel>", "http://example.com/feed"),
        Err(FeedError::Malformed(_))
    ));
    assert!(matches!(
        parse_feed_xml("<rss></channel></rss>", "http://example.com/feed"),
        Err(FeedError::Malformed(_))
    ));
    assert!(matches!(
        parse_feed_xml("<rss><item></rss>", "http://example.com/feed"),
        Err(FeedError::Malformed(_))
    ));
}

#[test]
fn cdata_content_is_not_entity_decoded() {
    let xml = r#"<rss><channel><item>
            <title><![CDATA[A &amp; B < C]]></title>
            <link>x.torrent</link>
        </item></channel></rss>"#;
    let entries = parse_feed_xml(xml, BASE).unwrap();
    assert_eq!(entries[0].title.as_deref(), Some("A &amp; B < C"));
}

#[test]
fn rejects_unbounded_nesting() {
    let xml = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
    assert!(matches!(
        parse_feed_xml(&xml, BASE),
        Err(FeedError::Malformed(_))
    ));
}

#[test]
fn rejects_documents_with_too_many_elements() {
    let xml = format!("<rss>{}</rss>", "<a/>".repeat(200_000));
    assert!(matches!(
        parse_feed_xml(&xml, BASE),
        Err(FeedError::Malformed(_))
    ));
}

#[test]
fn decoding_many_ampersands_stays_linear() {
    // Every `&` used to rescan the rest of the text for a `;`, so this input
    // was quadratic. The bound is generous: the bounded scan takes milliseconds.
    let text = "&".repeat(200_000);
    let xml = format!("<rss><channel><title>{text}</title></channel></rss>");
    let started = std::time::Instant::now();
    let root = parse_xml(&xml).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(
        root.children()[0].children()[0].children()[0].trimmed_text(),
        Some(text)
    );
}
