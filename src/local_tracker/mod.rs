//! BitTorrent Local Tracker Discovery Protocol (BEP 22).
//!
//! BEP 22 defines the service type `_bittorrent-tracker._tcp`. Its original
//! discovery mechanism is unicast DNS: reverse-lookup the client's external IP
//! address to a PTR name, query the SRV record at
//! `_bittorrent-tracker._tcp.<domain>`, and retry after removing the leftmost
//! label until a record is found. The SRV target and port identify a tracker
//! that speaks the ordinary BitTorrent tracker protocol.
//!
//! On a local link the same service type can be browsed with mDNS/DNS-SD, and
//! that is what this module implements: it queries
//! `_bittorrent-tracker._tcp.local.`, follows PTR records to their SRV record,
//! resolves the SRV target through A/AAAA records and turns each result into
//! an announce URL such as `http://192.0.2.10:6969/announce`.
//!
//! Queries and responses use the mDNS multicast groups `224.0.0.251:5353` and
//! `[ff02::fb]:5353`. The module carries its own small DNS message codec
//! (adapted from [`crate::zeroconf`]) because the crate only relies on the
//! standard library. Every buffer, name and record count is bounded, and
//! malformed packets are simply dropped.
//!
//! When multicast is unavailable (for example because a system-wide mDNS
//! daemon already owns port 5353) binding returns an [`io::Error`] and callers
//! can disable local tracker discovery. Wiring the discovered trackers into
//! the download engine is left for a later batch; this module only provides
//! the transport, the codec and the tracker parsing. A later integration must
//! not announce private torrents to a local tracker, as BEP 22 requires.
//!
//! [`io::Error`]: std::io::Error

mod discovery;
mod message;
mod name;
mod service;
mod tracker;

#[cfg(test)]
mod tests;

pub use discovery::{LocalTracker, MDNS_IPV4, MDNS_IPV6, MDNS_PORT};
pub use message::{
    Message, Question, RData, Record, CLASS_IN, TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_PTR, TYPE_SRV,
};
pub use name::Name;
pub use service::{service_name, srv_name, SERVICE_LABEL, SERVICE_TYPE};
pub use tracker::{parse_trackers, Tracker, TRACKER_PATH};
