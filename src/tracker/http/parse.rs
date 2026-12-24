//! Decoding bencoded announce and scrape responses from HTTP trackers.

use crate::bencode::{self, Value};
use crate::tracker::{obfuscation, AnnounceResponse, ScrapeStats, TrackerError};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

#[cfg(test)]
pub(super) fn parse_tracker_body(body: &[u8]) -> Result<AnnounceResponse, TrackerError> {
    parse_tracker_body_with(body, None)
}

/// Parse an announce response, decoding BEP 8 peer lists when the request was
/// obfuscated (`info_hash` is then the hash the mask is derived from).
pub(super) fn parse_tracker_body_with(
    body: &[u8],
    info_hash: Option<&[u8; 20]>,
) -> Result<AnnounceResponse, TrackerError> {
    let value = bencode::decode(body)?;
    if let Some(reason) = value.get("failure reason").and_then(Value::as_str) {
        return Err(TrackerError::Failure {
            reason: reason.to_string(),
            retry_in: parse_retry_in(value.get("retry in")),
        });
    }

    let interval = match value.get("interval").and_then(Value::as_int) {
        // Saturate instead of truncating: a huge interval must not wrap to a
        // tiny one, which would make the client re-announce in a tight loop.
        Some(interval) if interval >= 0 => u32::try_from(interval).unwrap_or(u32::MAX),
        _ => 1800,
    };
    let complete = value
        .get("complete")
        .and_then(Value::as_int)
        .and_then(|n| u32::try_from(n).ok());
    let incomplete = value
        .get("incomplete")
        .and_then(Value::as_int)
        .and_then(|n| u32::try_from(n).ok());
    let warning = value
        .get("warning message")
        .and_then(Value::as_str)
        .map(str::to_string);
    let external_ip = parse_external_ip(value.get("external ip"));

    // BEP 8 response fields: `iv` is the optional initialization vector and
    // `i`/`n` are the obscured offset and mask length in ip-port pairs.
    let iv = value.get("iv").and_then(Value::as_bytes);
    let i = value
        .get("i")
        .and_then(Value::as_int)
        .and_then(|value| u32::try_from(value).ok());
    let n = value
        .get("n")
        .and_then(Value::as_int)
        .and_then(|value| u32::try_from(value).ok());

    let mut peers = Vec::new();
    match value.get("peers") {
        Some(Value::Bytes(bytes)) => {
            let decoded = info_hash.is_some_and(|info_hash| {
                parse_obfuscated_bytes(
                    bytes,
                    obfuscation::IPV4_PEER_SIZE,
                    false,
                    info_hash,
                    iv,
                    i,
                    n,
                    &mut peers,
                )
            });
            if !decoded {
                parse_compact_v4(bytes, &mut peers);
            }
        }
        Some(Value::List(items)) => parse_peer_entries(items, &mut peers, false),
        _ => {}
    }
    // BEP 7: `peers6` uses the same compact layout as `peers`, but with
    // 18-byte (128-bit address + port) entries. Some trackers return the
    // dictionary form instead, so accept both.
    match value.get("peers6") {
        Some(Value::Bytes(bytes)) => {
            let decoded = info_hash.is_some_and(|info_hash| {
                parse_obfuscated_bytes(
                    bytes,
                    obfuscation::IPV6_PEER_SIZE,
                    true,
                    info_hash,
                    iv,
                    i,
                    n,
                    &mut peers,
                )
            });
            if !decoded {
                parse_compact_v6(bytes, &mut peers);
            }
        }
        Some(Value::List(items)) => parse_peer_entries(items, &mut peers, true),
        _ => {}
    }

    Ok(AnnounceResponse {
        peers,
        interval,
        complete,
        incomplete,
        warning,
        external_ip,
    })
}

/// Parse a BEP 48 scrape response into stats keyed by raw info hash.
///
/// Unknown top-level keys (such as `flags`) and unknown swarm fields are
/// ignored, while a `failure reason` becomes a [`TrackerError::Failure`].
pub(super) fn parse_scrape_body(
    body: &[u8],
) -> Result<BTreeMap<[u8; 20], ScrapeStats>, TrackerError> {
    let value = bencode::decode(body)?;
    if let Some(reason) = value.get("failure reason").and_then(Value::as_str) {
        return Err(TrackerError::Failure {
            reason: reason.to_string(),
            retry_in: parse_retry_in(value.get("retry in")),
        });
    }

    let files = value.get("files").and_then(Value::as_dict).ok_or_else(|| {
        TrackerError::Malformed(
            "scrape response has no files dictionary (not a scrape response)".to_string(),
        )
    })?;

    let mut stats = BTreeMap::new();
    for (key, entry) in files {
        let info_hash: [u8; 20] = match key.as_slice().try_into() {
            Ok(info_hash) => info_hash,
            // A `files` key that is not a raw 20-byte info hash is not ours.
            Err(_) => continue,
        };
        stats.insert(info_hash, parse_scrape_stats(entry));
    }
    Ok(stats)
}

/// Read the swarm counts from one `files` entry, defaulting missing or
/// out-of-range fields to zero.
fn parse_scrape_stats(entry: &Value) -> ScrapeStats {
    ScrapeStats {
        complete: scrape_count(entry, "complete"),
        downloaded: scrape_count(entry, "downloaded"),
        incomplete: scrape_count(entry, "incomplete"),
    }
}

fn scrape_count(entry: &Value, key: &str) -> u32 {
    entry
        .get(key)
        .and_then(Value::as_int)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0)
}

/// Parse a BEP 31 `retry in` value: a number of minutes (integer or numeric
/// string) or the string "never".
fn parse_retry_in(value: Option<&Value>) -> Option<Duration> {
    let minutes = match value? {
        Value::Int(minutes) => *minutes,
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(bytes).ok()?.trim();
            if text.eq_ignore_ascii_case("never") {
                return Some(Duration::MAX);
            }
            text.parse::<i64>().ok()?
        }
        _ => return None,
    };
    if minutes <= 0 {
        return None;
    }
    let seconds = u64::try_from(minutes).ok()?.checked_mul(60)?;
    Some(Duration::from_secs(seconds))
}

/// Parse a BEP 24 `external ip` value: a packed 32-bit IPv4 or 128-bit IPv6
/// address. Values of any other length are ignored.
fn parse_external_ip(value: Option<&Value>) -> Option<IpAddr> {
    let bytes = value?.as_bytes()?;
    match bytes.len() {
        4 => {
            let octets: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

pub(super) fn parse_compact_v4(bytes: &[u8], peers: &mut Vec<SocketAddr>) {
    for chunk in bytes.as_chunks::<6>().0 {
        let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        if port != 0 && !ip.is_unspecified() {
            peers.push(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
}

fn parse_compact_v6(bytes: &[u8], peers: &mut Vec<SocketAddr>) {
    for chunk in bytes.as_chunks::<18>().0 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&chunk[..16]);
        let ip = Ipv6Addr::from(octets);
        let port = u16::from_be_bytes([chunk[16], chunk[17]]);
        if port != 0 && !ip.is_unspecified() {
            peers.push(SocketAddr::new(IpAddr::V6(ip), port));
        }
    }
}

/// Append valid `{ip, port}` entries from a dictionary-form peer list.
///
/// Entries with a missing or unparsable address, a port outside `1..=65535`,
/// or (when `ipv6_only` is set, as for `peers6`) an IPv4 address are ignored.
fn parse_peer_entries(items: &[Value], peers: &mut Vec<SocketAddr>, ipv6_only: bool) {
    for item in items {
        let ip = item
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<IpAddr>().ok());
        let port = item
            .get("port")
            .and_then(Value::as_int)
            .and_then(|port| u16::try_from(port).ok());
        if let (Some(ip), Some(port)) = (ip, port) {
            if port != 0 && (!ipv6_only || ip.is_ipv6()) {
                peers.push(SocketAddr::new(ip, port));
            }
        }
    }
}

/// Decode one BEP 8 peer field and append its peers.
///
/// The deobfuscated plaintext is either a compact ip-port array or a bencoded
/// non-compact peer list (which a tracker may have obfuscated as one opaque
/// string). Returns `false` when the mask parameters are malformed, so the
/// caller can keep parsing the field as plaintext.
#[allow(clippy::too_many_arguments)]
fn parse_obfuscated_bytes(
    bytes: &[u8],
    entry_size: usize,
    ipv6_only: bool,
    info_hash: &[u8; 20],
    iv: Option<&[u8]>,
    i: Option<u32>,
    n: Option<u32>,
    peers: &mut Vec<SocketAddr>,
) -> bool {
    let Some(plain) = obfuscation::deobfuscate_peers(bytes, info_hash, iv, i, n, entry_size) else {
        return false;
    };
    if plain.first() == Some(&b'l') {
        if let Ok(Value::List(items)) = bencode::decode(&plain) {
            parse_peer_entries(&items, peers, ipv6_only);
            return true;
        }
    }
    if plain.len() % entry_size != 0 {
        // The mask was applied, so these are not plaintext peers; there is
        // just nothing aligned to parse. Reporting failure would make the
        // caller read the obfuscated bytes as peers.
        return true;
    }
    if ipv6_only {
        parse_compact_v6(&plain, peers);
    } else {
        parse_compact_v4(&plain, peers);
    }
    true
}
