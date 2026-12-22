//! Peers discovered through mDNS, parsed out of response records.

use super::message::{Message, RData, Record};
use super::service::{info_hash_for_ptr, peer_id_from_instance};
use std::net::{IpAddr, SocketAddr};

/// A peer discovered through mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The peer's 20-byte peer id.
    pub peer_id: [u8; 20],
    /// The torrent the peer participates in.
    pub info_hash: [u8; 20],
    /// The peer's TCP listening port.
    pub port: u16,
    /// Addresses from A/AAAA records, or the packet source as a fallback.
    pub addresses: Vec<IpAddr>,
}

impl Peer {
    /// The socket addresses a connection could be attempted on.
    pub fn socket_addrs(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses
            .iter()
            .map(move |address| SocketAddr::new(*address, self.port))
    }
}

/// Extract peers from an mDNS response.
///
/// A peer is reported for every PTR record naming a torrent subtype (or a
/// legacy service name) whose target has an SRV record. The SRV target's
/// A/AAAA records provide the addresses; when there are none, `source` (the
/// datagram's origin) is used so link-local peers remain reachable.
pub fn parse_peers(
    message: &Message,
    only: Option<&[u8; 20]>,
    source: Option<IpAddr>,
) -> Vec<Peer> {
    if !message.is_response() {
        return Vec::new();
    }
    let records: Vec<&Record> = message.records().collect();
    let mut peers = Vec::new();
    for record in &records {
        let RData::Ptr(instance) = &record.data else {
            continue;
        };
        let Some(info_hash) = info_hash_for_ptr(&record.name) else {
            continue;
        };
        if only.is_some_and(|wanted| *wanted != info_hash) {
            continue;
        }
        let Some(peer_id) = peer_id_from_instance(instance) else {
            continue;
        };
        let Some((port, host)) = records.iter().find_map(|record| match &record.data {
            RData::Srv { port, target, .. } if record.name.eq_ignore_case(instance) => {
                Some((*port, target.clone()))
            }
            _ => None,
        }) else {
            continue;
        };
        let mut addresses: Vec<IpAddr> = records
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) if record.name.eq_ignore_case(&host) => {
                    Some(IpAddr::V4(*address))
                }
                RData::Aaaa(address) if record.name.eq_ignore_case(&host) => {
                    Some(IpAddr::V6(*address))
                }
                _ => None,
            })
            .collect();
        if addresses.is_empty() {
            if let Some(address) = source {
                addresses.push(address);
            }
        }
        peers.push(Peer {
            peer_id,
            info_hash,
            port,
            addresses,
        });
    }
    peers
}

/// Merge peers with the same id, torrent and port, combining addresses.
pub(crate) fn dedupe_peers(peers: Vec<Peer>) -> Vec<Peer> {
    let mut out: Vec<Peer> = Vec::new();
    for peer in peers {
        if let Some(existing) = out.iter_mut().find(|known| {
            known.peer_id == peer.peer_id
                && known.info_hash == peer.info_hash
                && known.port == peer.port
        }) {
            for address in peer.addresses {
                if !existing.addresses.contains(&address) {
                    existing.addresses.push(address);
                }
            }
        } else {
            out.push(peer);
        }
    }
    out
}
