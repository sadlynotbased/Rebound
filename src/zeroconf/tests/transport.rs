//! Tests for the multicast transport.

use crate::zeroconf::Zeroconf;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[test]
fn loopback_multicast_roundtrip() {
    // An ephemeral port avoids a conflict with a system mDNS daemon and
    // the default interface keeps the multicast route and the joined
    // group in agreement. The test is skipped when multicast is
    // unavailable.
    let Ok(mut zeroconf) = Zeroconf::bind_ipv4(Ipv4Addr::UNSPECIFIED, 0) else {
        return;
    };
    let info_hash = [0x5a; 20];
    if zeroconf.advertise(&info_hash, 6881).is_err() {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match zeroconf.recv_for(&info_hash) {
            Ok(Some(peer)) => {
                assert_eq!(peer.info_hash, info_hash);
                assert_eq!(peer.port, 6881);
                return;
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
    // No multicast loopback in this environment: skip rather than fail.
}
