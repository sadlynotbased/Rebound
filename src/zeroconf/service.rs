//! DNS-SD service, instance and subtype names for BitTorrent peer discovery.

use super::name::Name;
use crate::util;

/// The DNS-SD service type BitTorrent peers advertise.
pub const SERVICE_TYPE: &str = "_bittorrent._tcp.local.";

/// The service type peers advertise: `_bittorrent._tcp.local.`.
pub fn service_name() -> Name {
    Name::new(["_bittorrent", "_tcp", "local"])
}

/// The instance name of `peer_id`: `<peer-id-hex>._bittorrent._tcp.local.`.
pub fn instance_name(peer_id: &[u8; 20]) -> Name {
    let label = util::hex_encode(peer_id);
    Name::new([label.as_str(), "_bittorrent", "_tcp", "local"])
}

/// The browse name of one torrent:
/// `_<info-hash-hex>._sub._bittorrent._tcp.local.`.
pub fn subtype_name(info_hash: &[u8; 20]) -> Name {
    let label = format!("_{}", util::hex_encode(info_hash));
    Name::new([label.as_str(), "_sub", "_bittorrent", "_tcp", "local"])
}

/// The legacy `_bittorrent-<info-hash-hex>._tcp.local.` name that some
/// Macintosh clients publish. It is only parsed, never published.
pub fn legacy_name(info_hash: &[u8; 20]) -> Name {
    let label = format!("_bittorrent-{}", util::hex_encode(info_hash));
    Name::new([label.as_str(), "_tcp", "local"])
}

/// The host name announced for a peer: `<peer-id-hex>.local.`.
pub(crate) fn host_name(peer_id: &[u8; 20]) -> Name {
    let label = util::hex_encode(peer_id);
    Name::new([label.as_str(), "local"])
}

/// Decode exactly 40 hex characters into 20 bytes.
fn decode_hex_20(value: &str) -> Option<[u8; 20]> {
    if value.len() != 40 {
        return None;
    }
    util::hex_decode(value)?.try_into().ok()
}

/// The peer id encoded in the first label of an instance name.
pub fn peer_id_from_instance(name: &Name) -> Option<[u8; 20]> {
    decode_hex_20(name.labels().first()?)
}

/// The info hash encoded in `_<hash>._sub._bittorrent._tcp.local.`.
pub fn info_hash_from_subtype(name: &Name) -> Option<[u8; 20]> {
    let labels = name.labels();
    let first = labels.first()?;
    if labels.get(1)?.eq_ignore_ascii_case("_sub") {
        return decode_hex_20(first.strip_prefix('_')?);
    }
    None
}

/// The info hash a PTR owner name refers to.
///
/// Accepts the standard subtype name, the `<peer-id>._<hash>._sub...` form
/// some implementations use, and the legacy `_bittorrent-<hash>._tcp` name.
pub(crate) fn info_hash_for_ptr(name: &Name) -> Option<[u8; 20]> {
    if let Some(info_hash) = info_hash_from_subtype(name) {
        return Some(info_hash);
    }
    let labels = name.labels();
    let first = labels.first()?;
    if labels.get(1)?.eq_ignore_ascii_case("_tcp") {
        if let Some(hex) = first.strip_prefix("_bittorrent-") {
            return decode_hex_20(hex);
        }
    }
    if labels
        .get(2)
        .is_some_and(|label| label.eq_ignore_ascii_case("_sub"))
    {
        if let Some(hex) = labels.get(1)?.strip_prefix('_') {
            return decode_hex_20(hex);
        }
    }
    None
}
