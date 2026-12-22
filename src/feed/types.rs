//! Entry and error types shared by the feed parsers and fetcher.

use std::fmt;
use std::io;

/// One update advertised by a feed.
///
/// For a torrent response the entry describes that torrent (`torrent` holds
/// the metainfo bytes and `torrent_url` is the URL that returned it). For an
/// RSS/Atom feed each item or entry becomes one of these with the link
/// resolved against the feed URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedEntry {
    /// Human-readable title, when the feed provides one.
    pub title: Option<String>,
    /// Absolute URL the torrent can be fetched from.
    pub torrent_url: String,
    /// Publication date exactly as written by the feed, when present.
    pub published: Option<String>,
    /// Inline torrent metainfo, when the feed response was itself a torrent.
    pub torrent: Option<Vec<u8>>,
}

/// One torrent advertised by a BEP 36 RSS feed item.
///
/// The torrent link is resolved against the feed URL. `length` is the size of
/// the `.torrent` file from the enclosure's `length` attribute, when the feed
/// provides it, and `published` is the item's `pubDate` exactly as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFeedEntry {
    /// Human-readable title, when the item provides one.
    pub title: Option<String>,
    /// Absolute URL of the `.torrent` file (or magnet link).
    pub torrent_url: String,
    /// Size of the `.torrent` file in bytes, when advertised.
    pub length: Option<u64>,
    /// Publication date exactly as written by the feed, when present.
    pub published: Option<String>,
}

/// Something that went wrong while locating, fetching or parsing a feed.
#[derive(Debug)]
pub enum FeedError {
    /// The URL is not an `http://` or `https://` URL.
    InvalidUrl(String),
    /// The HTTP request failed or returned a non-success status.
    Http(String),
    /// Reading the response body failed.
    Io(io::Error),
    /// The response was larger than the caller's limit.
    TooLarge { limit: usize },
    /// The response was neither a torrent nor a usable XML feed.
    Malformed(String),
}

impl fmt::Display for FeedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeedError::InvalidUrl(url) => write!(formatter, "not an HTTP(S) feed URL: {url}"),
            FeedError::Http(message) => write!(formatter, "feed request failed: {message}"),
            FeedError::Io(error) => write!(formatter, "reading feed failed: {error}"),
            FeedError::TooLarge { limit } => {
                write!(formatter, "feed response exceeds the {limit}-byte limit")
            }
            FeedError::Malformed(message) => write!(formatter, "malformed feed: {message}"),
        }
    }
}

impl std::error::Error for FeedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FeedError::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FeedError {
    fn from(error: io::Error) -> Self {
        FeedError::Io(error)
    }
}
