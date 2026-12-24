//! Dispatching a fetched feed body to the torrent or XML parser.

use super::types::{FeedEntry, FeedError};
use super::xml::parse_feed_xml;

/// Parse a fetched feed body into entries.
pub(super) fn parse_feed_body(body: &[u8], source: &str) -> Result<Vec<FeedEntry>, FeedError> {
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(body);
    // Dispatch on the first meaningful byte and pass the same trimmed slice
    // to the parser: the bencode reader does not skip leading whitespace.
    let body = trim_ascii_start(body);
    match body.first().copied() {
        None => Ok(Vec::new()),
        Some(b'd') => parse_torrent_feed(body, source),
        Some(b'<') => {
            let text = std::str::from_utf8(body)
                .map_err(|_| FeedError::Malformed("feed is not valid UTF-8".to_string()))?;
            parse_feed_xml(text, source)
        }
        Some(_) => Err(FeedError::Malformed(
            "feed is neither a torrent nor an XML document".to_string(),
        )),
    }
}

/// Turn a BEP 39 torrent response into a single entry.
fn parse_torrent_feed(body: &[u8], source: &str) -> Result<Vec<FeedEntry>, FeedError> {
    match crate::torrent::parse(body) {
        Ok(torrent) => Ok(vec![FeedEntry {
            title: Some(torrent.name),
            torrent_url: source.to_string(),
            published: None,
            torrent: Some(body.to_vec()),
        }]),
        Err(error) => Err(FeedError::Malformed(format!(
            "invalid torrent in feed: {error}"
        ))),
    }
}

/// Skip leading ASCII whitespace.
fn trim_ascii_start(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while let Some(byte) = bytes.get(start) {
        if !byte.is_ascii_whitespace() {
            break;
        }
        start += 1;
    }
    &bytes[start..]
}
