//! Zeroconf Peer Advertising and Discovery (BEP 26).
//!
//! Peers on the same link find each other with mDNS/DNS-SD. A client
//! advertises the service `_bittorrent._tcp.local.` with its hex peer id as the
//! instance name and publishes one subtype per torrent:
//!
//! ```text
//! <peer-id-hex>._bittorrent._tcp.local.
//! _<info-hash-hex>._sub._bittorrent._tcp.local.
//! ```
//!
//! Other clients browse the subtype of a torrent and learn the instance name
//! (and with it the peer id), the TCP port from the SRV record and the address
//! from the A/AAAA records of the target host.
//!
//! Queries and responses are sent to the mDNS multicast groups
//! `224.0.0.251:5353` and `[ff02::fb]:5353`. The module carries its own small
//! DNS message codec, because the crate only relies on the standard library.
//! Every buffer, name and record count is bounded, and malformed packets are
//! simply dropped.
//!
//! When multicast is unavailable (for example because a system-wide mDNS
//! daemon already owns port 5353) binding returns an [`std::io::Error`] and
//! callers can disable zeroconf discovery.

mod message;
mod name;
mod peer;
mod service;
mod transport;

pub use message::{
    Message, Question, RData, Record, CLASS_FLUSH, CLASS_IN, CLASS_UNICAST, TYPE_A, TYPE_AAAA,
    TYPE_ANY, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
pub use name::Name;
pub use peer::{parse_peers, Peer};
pub use service::{
    info_hash_from_subtype, instance_name, legacy_name, peer_id_from_instance, service_name,
    subtype_name, SERVICE_TYPE,
};
pub use transport::{Zeroconf, MDNS_IPV4, MDNS_IPV6, MDNS_PORT, RECORD_TTL};

#[cfg(test)]
mod tests;
