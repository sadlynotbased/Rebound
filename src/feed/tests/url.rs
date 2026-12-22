use crate::feed::url::resolve_url;

#[test]
fn resolves_relative_urls() {
    let base = "http://example.com/feeds/updates.xml";
    assert_eq!(
        resolve_url(base, "episode.torrent"),
        "http://example.com/feeds/episode.torrent"
    );
    assert_eq!(
        resolve_url(base, "/torrents/episode.torrent"),
        "http://example.com/torrents/episode.torrent"
    );
    assert_eq!(
        resolve_url(base, "//cdn.example.com/episode.torrent"),
        "http://cdn.example.com/episode.torrent"
    );
    assert_eq!(
        resolve_url(base, "../archive/old.torrent"),
        "http://example.com/archive/old.torrent"
    );
    assert_eq!(
        resolve_url(base, "https://other.example/x.torrent"),
        "https://other.example/x.torrent"
    );
    assert_eq!(resolve_url(base, ""), base);
}
