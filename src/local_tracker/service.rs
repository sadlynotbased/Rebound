//! DNS-SD service names for local trackers.

use super::Name;

/// The service label BEP 22 defines for local trackers.
pub const SERVICE_LABEL: &str = "_bittorrent-tracker";

/// The DNS-SD service type browsed on the local link.
pub const SERVICE_TYPE: &str = "_bittorrent-tracker._tcp.local.";

/// The service type browsed on the local link:
/// `_bittorrent-tracker._tcp.local.`.
pub fn service_name() -> Name {
    Name::new([SERVICE_LABEL, "_tcp", "local"])
}

/// The SRV name BEP 22 defines for `domain`:
/// `_bittorrent-tracker._tcp.<domain>`.
///
/// This is the unicast-DNS form; the mDNS form appends `local.` instead of a
/// reverse-looked-up domain and is returned by [`service_name`].
pub fn srv_name(domain: &Name) -> Name {
    let mut labels = vec![SERVICE_LABEL.to_string(), "_tcp".to_string()];
    labels.extend(domain.labels().iter().cloned());
    Name::new(labels)
}
