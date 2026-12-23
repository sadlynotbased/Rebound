//! Peer exchange (BEP 11).
//!
//! The `ut_pex` extension sends compact peer lists over the extension
//! protocol, letting a swarm share addresses without a tracker.

use crate::bencode::{self, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The peers a `ut_pex` message adds or drops.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeerExchange {
    pub added: Vec<SocketAddr>,
    pub dropped: Vec<SocketAddr>,
}

/// Decode a `ut_pex` payload.
pub fn decode(payload: &[u8]) -> Result<PeerExchange, bencode::Error> {
    let value = bencode::decode(payload)?;
    let mut exchange = PeerExchange::default();
    if let Some(bytes) = value.get("added").and_then(Value::as_bytes) {
        parse_v4(bytes, &mut exchange.added);
    }
    if let Some(bytes) = value.get("added6").and_then(Value::as_bytes) {
        parse_v6(bytes, &mut exchange.added);
    }
    if let Some(bytes) = value.get("dropped").and_then(Value::as_bytes) {
        parse_v4(bytes, &mut exchange.dropped);
    }
    if let Some(bytes) = value.get("dropped6").and_then(Value::as_bytes) {
        parse_v6(bytes, &mut exchange.dropped);
    }
    Ok(exchange)
}

/// Encode a `ut_pex` payload.
pub fn encode(added: &[SocketAddr], dropped: &[SocketAddr]) -> Vec<u8> {
    let (added4, added6, flags4, flags6) = split_peers(added);
    let (dropped4, dropped6, _, _) = split_peers(dropped);

    let mut entries: Vec<(Vec<u8>, Value)> = vec![
        (b"added".to_vec(), Value::bytes(added4)),
        (b"added.f".to_vec(), Value::bytes(flags4)),
        (b"dropped".to_vec(), Value::bytes(dropped4)),
    ];
    if !added6.is_empty() {
        entries.push((b"added6".to_vec(), Value::bytes(added6)));
        entries.push((b"added6.f".to_vec(), Value::bytes(flags6)));
    }
    if !dropped6.is_empty() {
        entries.push((b"dropped6".to_vec(), Value::bytes(dropped6)));
    }
    bencode::encode_to_vec(&Value::Dict(entries.into_iter().collect()))
}

fn split_peers(peers: &[SocketAddr]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut flags4 = Vec::new();
    let mut flags6 = Vec::new();
    for address in peers {
        match address {
            SocketAddr::V4(address) => {
                v4.extend_from_slice(&address.ip().octets());
                v4.extend_from_slice(&address.port().to_be_bytes());
                flags4.push(0);
            }
            SocketAddr::V6(address) => {
                v6.extend_from_slice(&address.ip().octets());
                v6.extend_from_slice(&address.port().to_be_bytes());
                flags6.push(0);
            }
        }
    }
    (v4, v6, flags4, flags6)
}

fn parse_v4(bytes: &[u8], out: &mut Vec<SocketAddr>) {
    for chunk in bytes.as_chunks::<6>().0 {
        let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        if port != 0 && !ip.is_unspecified() {
            out.push(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
}

fn parse_v6(bytes: &[u8], out: &mut Vec<SocketAddr>) {
    for chunk in bytes.as_chunks::<18>().0 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&chunk[..16]);
        let ip = Ipv6Addr::from(octets);
        let port = u16::from_be_bytes([chunk[16], chunk[17]]);
        if port != 0 && !ip.is_unspecified() {
            out.push(SocketAddr::new(IpAddr::V6(ip), port));
        }
    }
}

#[cfg(test)]
mod tests;
