//! Magnet URI parsing (BEP 9 style links).
//!
//! A magnet link carries the info hash, optional display name and a list of
//! trackers:
//!
//! ```text
//! magnet:?xt=urn:btih:<info-hash>&dn=name&tr=udp%3A%2F%2Ftracker%2Fannounce
//! ```

use crate::util;
use std::fmt;

/// Most file indices a `so` parameter may expand to, bounding memory and time
/// for a hostile range such as `so=0-18446744073709551615`.
const MAX_SELECT_ONLY: usize = 1 << 16;

/// A parsed magnet link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Magnet {
    /// The 20-byte BitTorrent info hash.
    ///
    /// This is the BEP 3 SHA-1 hash from `btih` when present. For a v2-only
    /// link it is the first 20 bytes of the SHA-256 hash from `btmh`, which is
    /// what trackers, DHT and the handshake use.
    pub info_hash: [u8; 20],
    /// Full SHA-256 info hash from a `urn:btmh` multihash (BEP 52).
    pub info_hash_v2: Option<[u8; 32]>,
    /// Optional display name (`dn`).
    pub display_name: Option<String>,
    /// Trackers (`tr` parameters), in the order they appeared.
    pub trackers: Vec<String>,
    /// Files to download (`so`, BEP 53), as sorted, deduplicated indices.
    pub select_only: Option<Vec<usize>>,
    /// Web seed URLs (`ws`, BEP 53), in the order they appeared.
    pub web_seeds: Vec<String>,
    /// Exact source URLs (`xs`, BEP 53), in the order they appeared.
    pub exact_sources: Vec<String>,
    /// Acceptable source URLs (`as`, BEP 53), in the order they appeared.
    pub acceptable_sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagnetError {
    NotAMagnet,
    MissingInfoHash,
    InvalidInfoHash(String),
    InvalidV2InfoHash(String),
}

impl fmt::Display for MagnetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MagnetError::NotAMagnet => write!(formatter, "not a magnet link"),
            MagnetError::MissingInfoHash => write!(formatter, "magnet link has no btih info hash"),
            MagnetError::InvalidInfoHash(value) => write!(formatter, "invalid info hash: {value}"),
            MagnetError::InvalidV2InfoHash(value) => {
                write!(formatter, "invalid v2 info hash: {value}")
            }
        }
    }
}

impl std::error::Error for MagnetError {}

impl Magnet {
    /// The info hash as lowercase hex, handy for file names and logging.
    pub fn info_hash_hex(&self) -> String {
        util::hex_encode(&self.info_hash)
    }

    /// The full v2 info hash as lowercase hex, when the link carried one.
    pub fn info_hash_v2_hex(&self) -> Option<String> {
        self.info_hash_v2.map(|hash| util::hex_encode(&hash))
    }
}

/// Whether `uri` starts with a `magnet:` scheme, ignoring ASCII case and
/// leading whitespace.
pub fn is_magnet(uri: &str) -> bool {
    uri.trim_start()
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("magnet:"))
}

/// Parse a `magnet:?xt=urn:btih:...` URI.
pub fn parse(uri: &str) -> Result<Magnet, MagnetError> {
    let trimmed = uri.trim();
    if !is_magnet(trimmed) {
        return Err(MagnetError::NotAMagnet);
    }

    let rest = trimmed[7..].strip_prefix('?').unwrap_or(&trimmed[7..]);
    // A fragment is not part of the query string; without this a trailing
    // `#...` would be parsed as part of the last parameter.
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
    let mut info_hash = None;
    let mut info_hash_v2 = None;
    let mut display_name = None;
    let mut trackers = Vec::new();
    let mut select_only = Vec::new();
    let mut web_seeds = Vec::new();
    let mut exact_sources = Vec::new();
    let mut acceptable_sources = Vec::new();

    for pair in rest.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "xt" => {
                let decoded = String::from_utf8_lossy(&util::percent_decode(value)).into_owned();
                if let Some(hash) = strip_urn(&decoded, "urn:btih:") {
                    if info_hash.is_none() {
                        info_hash = Some(decode_info_hash(hash)?);
                    }
                } else if let Some(hash) = strip_urn(&decoded, "urn:btmh:") {
                    if info_hash_v2.is_none() {
                        info_hash_v2 = Some(decode_v2_info_hash(hash)?);
                    }
                }
            }
            "dn" => {
                let with_spaces = value.replace('+', " ");
                let bytes = util::percent_decode(&with_spaces);
                display_name = Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            "tr" => {
                let bytes = util::percent_decode(value);
                let tracker = String::from_utf8_lossy(&bytes).into_owned();
                if !tracker.is_empty() {
                    trackers.push(tracker);
                }
            }
            "so" => {
                let bytes = util::percent_decode(value);
                select_only.extend(parse_select_only(&String::from_utf8_lossy(&bytes)));
            }
            "ws" => push_source(&mut web_seeds, value),
            "xs" => push_source(&mut exact_sources, value),
            "as" => push_source(&mut acceptable_sources, value),
            _ => {}
        }
    }

    select_only.sort_unstable();
    select_only.dedup();

    // A v2-only link still needs a 20-byte identifier, so fall back to the
    // truncated SHA-256 hash.
    let info_hash = match (info_hash, info_hash_v2) {
        (Some(hash), _) => hash,
        (None, Some(hash)) => truncate_v2(&hash),
        (None, None) => return Err(MagnetError::MissingInfoHash),
    };

    Ok(Magnet {
        info_hash,
        info_hash_v2,
        display_name,
        trackers,
        select_only: (!select_only.is_empty()).then_some(select_only),
        web_seeds,
        exact_sources,
        acceptable_sources,
    })
}

/// Strip a case-insensitive URN prefix.
fn strip_urn<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|candidate| candidate.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

/// Truncate a SHA-256 info hash to the 20-byte wire field.
fn truncate_v2(hash: &[u8; 32]) -> [u8; 20] {
    let mut truncated = [0u8; 20];
    truncated.copy_from_slice(&hash[..20]);
    truncated
}

/// Expand a BEP 53 `so` value: comma-separated file indices, each either a
/// single index or an inclusive `a-b` range. Invalid items are ignored.
fn parse_select_only(value: &str) -> Vec<usize> {
    let mut indices = Vec::new();
    for item in value.split(',') {
        if indices.len() >= MAX_SELECT_ONLY {
            break;
        }
        let item = item.trim();
        if let Some((start, end)) = item.split_once('-') {
            if let (Ok(start), Ok(end)) = (start.parse::<usize>(), end.parse::<usize>()) {
                if start <= end {
                    let room = MAX_SELECT_ONLY - indices.len();
                    // `take` keeps a huge range from ever being materialized.
                    indices.extend((start..=end).take(room));
                }
            }
        } else if let Ok(index) = item.parse::<usize>() {
            indices.push(index);
        }
    }
    indices
}

/// Percent-decode a BEP 53 source URL, ignoring empty values.
fn push_source(sources: &mut Vec<String>, value: &str) {
    let bytes = util::percent_decode(value);
    let source = String::from_utf8_lossy(&bytes).into_owned();
    if !source.is_empty() {
        sources.push(source);
    }
}

fn decode_info_hash(value: &str) -> Result<[u8; 20], MagnetError> {
    let bytes = if value.len() == 40 {
        util::hex_decode(value)
    } else if value.len() == 32 {
        base32_decode(value)
    } else {
        None
    };
    let bytes = bytes.ok_or_else(|| MagnetError::InvalidInfoHash(value.to_string()))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| MagnetError::InvalidInfoHash(value.to_string()))
}

/// Decode a `btmh` multihash: `0x12 0x20` followed by a 32-byte SHA-256.
///
/// Hex is the common encoding; base32 is accepted for links that use the
/// multibase text form.
fn decode_v2_info_hash(value: &str) -> Result<[u8; 32], MagnetError> {
    let bytes = if value.len() == 68 {
        util::hex_decode(value)
    } else {
        base32_decode(value)
    }
    .ok_or_else(|| MagnetError::InvalidV2InfoHash(value.to_string()))?;
    if bytes.len() != 34 || bytes[0] != 0x12 || bytes[1] != 0x20 {
        return Err(MagnetError::InvalidV2InfoHash(value.to_string()));
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[2..]);
    Ok(hash)
}

/// RFC 4648 base32 (the alphabet used by `urn:btih` for 32-char hashes).
fn base32_decode(value: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            b'=' => break,
            _ => return None,
        };
        buffer = (buffer << 5) | digit as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
