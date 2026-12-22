//! Tests for the feed module, grouped by area.

use crate::bencode;
use crate::bencode::Value;
use crate::feed::FeedEntry;
use crate::torrent::TorrentFile;

mod entry;
mod error;
mod parse;
mod rss;
mod torrent;
mod url;
mod xml;

/// Build a parsed torrent whose info dictionary has the given extra fields.
fn torrent_with_info(extra: Vec<(&str, Value)>) -> TorrentFile {
    let mut fields = vec![
        ("name", Value::text("update.bin")),
        ("length", Value::int(10)),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
    ];
    fields.extend(extra);
    let info = Value::dict(fields);
    let encoded = bencode::encode_to_vec(&Value::dict([("info", info)]));
    crate::torrent::parse(&encoded).unwrap()
}

fn entry(title: Option<&str>, url: &str, published: Option<&str>) -> FeedEntry {
    FeedEntry {
        title: title.map(str::to_string),
        torrent_url: url.to_string(),
        published: published.map(str::to_string),
        torrent: None,
    }
}
