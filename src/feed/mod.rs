//! Torrent feeds (BEP 36 and BEP 39).
//!
//! [BEP 36] standardizes RSS 2.0 feeds that advertise `.torrent` files, and
//! this module parses them into [`TorrentFeedEntry`] values: the enclosure (or
//! a link/guid that looks like a torrent) supplies the URL and size, `title`
//! names the torrent and `pubDate` orders the items. [`fetch_torrent_feed`]
//! downloads such a feed and [`latest_torrent_feed`] picks its newest entry.
//!
//! [BEP 39] lets a content provider embed a feed URL in a torrent's info
//! dictionary under `update-url`. A client periodically GETs that URL after
//! adding an `info_hash` query parameter holding the hexadecimal info hash of
//! the torrent it already has. A `200` response carrying a valid torrent file
//! is the next revision; that torrent's own `update-url` then supersedes the
//! old one, so an update chain keeps working without re-checking stale feeds.
//!
//! What BEP 39 actually defines is a torrent response, not an RSS or Atom
//! document. For interoperability this module also accepts RSS 2.0 and Atom
//! feeds (one torrent link per item/entry), but the torrent response is the
//! normative format. [`feed_url`] reads the URL from the info dictionary; the
//! signed-info-dictionary override and the `originator` certificate described
//! by the BEP are exposed only as far as Rebound's BEP 35 Ed25519 profile can
//! see them.
//!
//! Wiring feeds into the download engine is left for a later batch: this
//! module only locates, fetches and parses updates.
//!
//! [BEP 36]: https://www.bittorrent.org/beps/bep_0036.html
//! [BEP 39]: https://www.bittorrent.org/beps/bep_0039.html

mod date;
mod fetch;
mod parse;
mod rss;
mod torrent;
mod types;
mod url;
mod xml;

#[cfg(test)]
mod tests;

pub use fetch::{fetch_feed, fetch_torrent_feed, fetch_update};
pub use torrent::{feed_url, originator, with_info_hash};
pub use types::{FeedEntry, FeedError, TorrentFeedEntry};

use date::timestamp;

/// The newest entry in a feed.
///
/// Entries are ordered by their parsed `published` timestamp when they have
/// one (RFC 3339 and RFC 822 are both understood). Entries without a timestamp
/// sort first, so a dated entry always wins; when nothing is dated the last
/// entry is returned, matching feeds that append new items.
pub fn latest(feed: &[FeedEntry]) -> Option<&FeedEntry> {
    newest(feed.iter(), |entry| entry.published.as_deref())
}

/// The newest entry in a BEP 36 torrent feed.
///
/// Ordering follows [`latest`]. Use it to choose which torrent to download
/// when a feed lists many.
pub fn latest_torrent_feed(feed: &[TorrentFeedEntry]) -> Option<&TorrentFeedEntry> {
    newest(feed.iter(), |entry| entry.published.as_deref())
}

/// The newest entry in a feed that carries an inline torrent.
///
/// A BEP 39 torrent response has exactly one such entry. RSS and Atom feeds
/// only link to their torrents (see [`FeedEntry::torrent_url`]), so entries
/// without inline metainfo are skipped here.
pub fn latest_torrent(feed: &[FeedEntry]) -> Option<&FeedEntry> {
    newest(
        feed.iter().filter(|entry| entry.torrent.is_some()),
        |entry| entry.published.as_deref(),
    )
}

/// Pick the newest of `entries` by parsed publication date.
///
/// Dated entries always beat undated ones; among undated entries the last one
/// wins, matching feeds that append new items.
fn newest<'a, T>(
    entries: impl Iterator<Item = &'a T>,
    published: impl Fn(&T) -> Option<&str>,
) -> Option<&'a T> {
    let mut newest: Option<(&T, [u32; 6])> = None;
    let mut undated = None;
    for entry in entries {
        match published(entry).and_then(timestamp) {
            Some(stamp) => {
                if newest.map_or(true, |(_, current)| stamp > current) {
                    newest = Some((entry, stamp));
                }
            }
            None => undated = Some(entry),
        }
    }
    newest.map(|(entry, _)| entry).or(undated)
}
