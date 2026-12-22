//! BEP 36 torrent RSS feeds: RSS 2.0 items that advertise `.torrent` files.
//!
//! The standard item shape is an `<enclosure type="application/x-bittorrent"
//! url="..." length="..."/>`, which takes priority over every other tag. For
//! feeds that publish the torrent link as an ordinary `<link>` or `<guid>`, the
//! link is used only when it looks like a torrent (a `.torrent` path or a
//! magnet link). Items with no usable torrent link are skipped.

use super::types::{FeedError, TorrentFeedEntry};
use super::url::resolve_url;
use super::xml::{parse_xml, Node};

/// Parse an RSS 2.0 torrent feed into entries.
///
/// Relative links are resolved against `base`, the URL the feed was fetched
/// from. A malformed XML document is reported as [`FeedError::Malformed`].
pub(super) fn parse_torrent_feed_xml(
    body: &str,
    base: &str,
) -> Result<Vec<TorrentFeedEntry>, FeedError> {
    let root = parse_xml(body)?;
    let mut entries = Vec::new();
    collect_items(&root, base, &mut entries);
    Ok(entries)
}

/// Walk the document collecting RSS `item` elements.
fn collect_items(node: &Node, base: &str, entries: &mut Vec<TorrentFeedEntry>) {
    for child in node.children() {
        if child.name() == "item" {
            if let Some(entry) = item_from_node(child, base) {
                entries.push(entry);
            }
        } else {
            collect_items(child, base, entries);
        }
    }
}

/// Read one RSS item, requiring a torrent link.
fn item_from_node(node: &Node, base: &str) -> Option<TorrentFeedEntry> {
    let (link, length) = item_link(node)?;
    Some(TorrentFeedEntry {
        title: node.child_text("title"),
        torrent_url: resolve_url(base, &link),
        length,
        published: node.child_text("pubDate"),
    })
}

/// The torrent link of an item and, for enclosures, the advertised size.
fn item_link(node: &Node) -> Option<(String, Option<u64>)> {
    if let Some(enclosure) = enclosure_link(node) {
        return Some(enclosure);
    }
    let link = torrent_text_link(node)
        .or_else(|| node.child_text("guid").filter(|guid| is_torrent_link(guid)))?;
    Some((link, None))
}

/// A BitTorrent enclosure: its URL and optional `.torrent` size.
///
/// An enclosure without a type is accepted only when its URL already looks
/// like a torrent, so an unrelated media enclosure is never mistaken for one.
fn enclosure_link(node: &Node) -> Option<(String, Option<u64>)> {
    node.children_named("enclosure").find_map(|enclosure| {
        let url = enclosure.attr("url")?.trim();
        if url.is_empty() {
            return None;
        }
        let kind = enclosure.attr("type").unwrap_or("").trim();
        let torrent_type = kind.is_empty() || kind.to_ascii_lowercase().contains("bittorrent");
        if !torrent_type || (kind.is_empty() && !is_torrent_link(url)) {
            return None;
        }
        let length = enclosure.attr("length").and_then(parse_length);
        Some((url.to_string(), length))
    })
}

/// The first `<link>` whose body is a torrent link.
fn torrent_text_link(node: &Node) -> Option<String> {
    node.children_named("link")
        .filter_map(|link| link.trimmed_text())
        .find(|text| is_torrent_link(text))
}

/// Parse a non-negative byte count.
fn parse_length(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// Whether `link` points at a torrent: a `.torrent` path or a magnet link.
fn is_torrent_link(link: &str) -> bool {
    let link = link.trim();
    if link.to_ascii_lowercase().starts_with("magnet:") {
        return true;
    }
    let path = link
        .split(|ch| ch == '?' || ch == '#')
        .next()
        .unwrap_or(link);
    path.to_ascii_lowercase().ends_with(".torrent")
}
