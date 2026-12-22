//! Fetching feed documents over HTTP, bounded by a caller-supplied size limit.

use std::io::Read;
use std::time::Duration;

use super::parse::parse_feed_body;
use super::rss::parse_torrent_feed_xml;
use super::torrent::with_info_hash;
use super::types::{FeedEntry, FeedError, TorrentFeedEntry};

/// Timeout for a feed request (connect, read and write).
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Fetch and parse a feed, reading at most `limit` bytes.
///
/// The body is interpreted as a BEP 39 torrent response when it is bencoded,
/// and as RSS/Atom XML when it starts with `<`. HTTP redirects are left to the
/// underlying client.
pub fn fetch_feed(url: &str, limit: usize) -> Result<Vec<FeedEntry>, FeedError> {
    let body = fetch_bytes(url, limit)?;
    parse_feed_body(&body, url)
}

/// Fetch a BEP 36 torrent RSS feed, reading at most `limit` bytes.
///
/// Relative torrent links are resolved against `url`. A response that is not
/// an RSS document is rejected as malformed.
pub fn fetch_torrent_feed(url: &str, limit: usize) -> Result<Vec<TorrentFeedEntry>, FeedError> {
    let body = fetch_bytes(url, limit)?;
    parse_torrent_feed_body(&body, url)
}

/// Fetch the BEP 39 update for `info_hash` from `url`.
///
/// This is [`fetch_feed`] on [`with_info_hash`], the request the BEP describes.
pub fn fetch_update(
    url: &str,
    info_hash: &[u8; 20],
    limit: usize,
) -> Result<Vec<FeedEntry>, FeedError> {
    fetch_feed(&with_info_hash(url, info_hash), limit)
}

/// GET `url`, reading at most `limit` bytes of the response body.
fn fetch_bytes(url: &str, limit: usize) -> Result<Vec<u8>, FeedError> {
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some(scheme)
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => {}
        _ => return Err(FeedError::InvalidUrl(url.to_string())),
    }

    let response = ureq::get(url)
        .set("User-Agent", "Rebound/0.1")
        .timeout(FETCH_TIMEOUT)
        .call()
        .map_err(|error| FeedError::Http(error.to_string()))?;

    let max = u64::try_from(limit).unwrap_or(u64::MAX);
    let mut body = Vec::new();
    response
        .into_reader()
        .take(max.saturating_add(1))
        .read_to_end(&mut body)?;
    if body.len() > limit {
        return Err(FeedError::TooLarge { limit });
    }
    Ok(body)
}

/// Parse an RSS feed body, tolerating a UTF-8 BOM and an empty response.
fn parse_torrent_feed_body(body: &[u8], source: &str) -> Result<Vec<TorrentFeedEntry>, FeedError> {
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(body);
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| FeedError::Malformed("feed is not valid UTF-8".to_string()))?;
    parse_torrent_feed_xml(text, source)
}
