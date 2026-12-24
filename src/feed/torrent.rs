//! Locating a feed on a torrent and building the BEP 39 request URL.

use crate::bencode;
use crate::torrent::TorrentFile;

/// The BEP 39 feed URL of a torrent, from `update-url` in its info dictionary.
///
/// The BEP also allows a signed torrent's originator to put a different URL in
/// the signed info dictionary; Rebound's BEP 35 Ed25519 profile does not carry
/// that separate dictionary, so only the plain info dictionary is consulted.
pub fn feed_url(torrent: &TorrentFile) -> Option<String> {
    let info = bencode::decode(&torrent.info).ok()?;
    let url = info.get("update-url")?.as_str()?.trim();
    (!url.is_empty()).then(|| url.to_string())
}

/// The `originator` certificate from a torrent's info dictionary, if any.
///
/// BEP 39 stores the originator's DER-encoded X.509 certificate here so that
/// clients can decide whether an automatically downloaded update is signed by
/// the same party.
pub fn originator(torrent: &TorrentFile) -> Option<Vec<u8>> {
    let info = bencode::decode(&torrent.info).ok()?;
    let certificate = info.get("originator")?.as_bytes()?;
    (!certificate.is_empty()).then(|| certificate.to_vec())
}

/// Append the BEP 39 `info_hash` parameter to a feed URL.
///
/// The value is the lowercase hexadecimal info hash, as the BEP specifies. An
/// existing query string is preserved.
pub fn with_info_hash(url: &str, info_hash: &[u8; 20]) -> String {
    // A fragment is not part of the query, so the parameter goes before it.
    let (base, fragment) = match url.find('#') {
        Some(index) => (&url[..index], Some(&url[index..])),
        None => (url, None),
    };
    let mut url = base.to_string();
    let separator = match url.find('?') {
        None => '?',
        Some(_) if url.ends_with('?') || url.ends_with('&') => '\0',
        Some(_) => '&',
    };
    if separator != '\0' {
        url.push(separator);
    }
    url.push_str("info_hash=");
    url.push_str(&hex(info_hash));
    if let Some(fragment) = fragment {
        url.push_str(fragment);
    }
    url
}

/// Lowercase hexadecimal encoding.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}
