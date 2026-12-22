//! Trackers discovered through mDNS.

use super::{service_name, Message, RData, Record};
use std::net::{IpAddr, SocketAddr};

/// The announce path used by the tracker URLs this module produces.
pub const TRACKER_PATH: &str = "/announce";

/// A local tracker discovered through mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracker {
    /// SRV priority; lower values are preferred.
    pub priority: u16,
    /// SRV weight, used to balance equal priorities.
    pub weight: u16,
    /// An address of the SRV target, or the packet source as a fallback.
    pub address: IpAddr,
    /// The tracker's TCP port.
    pub port: u16,
}

impl Tracker {
    /// The socket address the tracker listens on.
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.port)
    }

    /// The announce URL for this tracker, e.g.
    /// `http://192.0.2.10:6969/announce`.
    pub fn announce_url(&self) -> String {
        let host = match self.address {
            IpAddr::V4(address) => address.to_string(),
            IpAddr::V6(address) => format!("[{address}]"),
        };
        format!("http://{host}:{}{}", self.port, TRACKER_PATH)
    }
}

/// Extract trackers from an mDNS response.
///
/// A tracker is reported for every PTR record owned by
/// [`service_name`] whose target has an SRV record with a non-zero port. The
/// SRV target's A/AAAA records provide the addresses; when there are none,
/// `source` (the datagram's origin) is used so link-local trackers remain
/// reachable.
pub fn parse_trackers(message: &Message, source: Option<IpAddr>) -> Vec<Tracker> {
    if !message.is_response() {
        return Vec::new();
    }
    let service = service_name();
    let records: Vec<&Record> = message.records().collect();
    let mut trackers = Vec::new();
    for record in &records {
        let RData::Ptr(instance) = &record.data else {
            continue;
        };
        if !record.name.eq_ignore_case(&service) {
            continue;
        }
        let Some((priority, weight, port, target)) =
            records.iter().find_map(|record| match &record.data {
                RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                } if record.name.eq_ignore_case(instance) => {
                    Some((*priority, *weight, *port, target.clone()))
                }
                _ => None,
            })
        else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let mut addresses: Vec<IpAddr> = records
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) if record.name.eq_ignore_case(&target) => {
                    Some(IpAddr::V4(*address))
                }
                RData::Aaaa(address) if record.name.eq_ignore_case(&target) => {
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
        for address in addresses {
            let tracker = Tracker {
                priority,
                weight,
                address,
                port,
            };
            if !trackers.contains(&tracker) {
                trackers.push(tracker);
            }
        }
    }
    trackers
}
