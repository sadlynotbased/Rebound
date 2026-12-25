//! Wire-format, node-id and bloom-filter helpers shared by the DHT modules.

use crate::bencode::{self, Value};
use crate::sha1;
use crate::util;
use ring::signature::{UnparsedPublicKey, ED25519};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use super::types::*;

/// Whether a `put` argument dictionary carries any mutable-item field.
pub(super) fn has_mutable_fields(args: &Value) -> bool {
    ["k", "salt", "seq", "sig"]
        .iter()
        .any(|field| args.get(field).is_some())
}

/// The buffer BEP 44 signs for a mutable item.
///
/// A non-empty salt is prepended as the bencoded dictionary entry
/// `4:salt<len>:<salt>`, then the sequence number and value are appended
/// separately encoded so a parser bug cannot shift bytes between them.
pub(super) fn mutable_signing_buffer(salt: &[u8], seq: i64, value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    if !salt.is_empty() {
        out.extend_from_slice(b"4:salt");
        out.extend_from_slice(&bencode::encode_to_vec(&Value::bytes(salt.to_vec())));
    }
    out.extend_from_slice(b"3:seqi");
    out.extend_from_slice(seq.to_string().as_bytes());
    out.extend_from_slice(b"e1:v");
    out.extend_from_slice(&bencode::encode_to_vec(value));
    out
}

/// Whether `signature` is a valid Ed25519 signature of `buffer` by `key`.
pub(super) fn verify_ed25519(key: &[u8], buffer: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(buffer, signature)
        .is_ok()
}

/// Parse the mutable fields of a `put`, rejecting malformed lengths.
///
/// The salt limit is checked by the caller so it can answer with error 207.
pub(super) fn parse_mutable_put(args: &Value) -> Option<MutablePut> {
    let key = args.get("k").and_then(Value::as_bytes)?;
    let signature = args.get("sig").and_then(Value::as_bytes)?;
    let seq = args.get("seq").and_then(Value::as_int)?;
    let salt = args.get("salt").and_then(Value::as_bytes).unwrap_or(&[]);
    if key.len() != MUTABLE_KEY_BYTES || signature.len() != MUTABLE_SIGNATURE_BYTES || seq < 0 {
        return None;
    }
    Some(MutablePut {
        key: key.try_into().ok()?,
        salt: salt.to_vec(),
        seq,
        signature: signature.try_into().ok()?,
    })
}

/// Parse the mutable metadata of a message, rejecting malformed lengths.
///
/// The salt is not returned by the responder, so it is not kept here; a
/// requester derives it from the target it looked up.
pub(super) fn parse_mutable(args: &Value) -> Option<MutableMeta> {
    let key = args.get("k").and_then(Value::as_bytes)?;
    let signature = args.get("sig").and_then(Value::as_bytes)?;
    let seq = args.get("seq").and_then(Value::as_int)?;
    let salt = args.get("salt").and_then(Value::as_bytes).unwrap_or(&[]);
    if key.len() != MUTABLE_KEY_BYTES
        || signature.len() != MUTABLE_SIGNATURE_BYTES
        || salt.len() > MAX_SALT_BYTES
        || seq < 0
    {
        return None;
    }
    Some(MutableMeta {
        key: key.to_vec(),
        seq,
        signature: signature.to_vec(),
    })
}

/// Receive one datagram, returning `None` on a read timeout.
pub(super) fn recv_one(
    socket: &UdpSocket,
    buffer: &mut [u8],
    timeout: Duration,
) -> io::Result<Option<(usize, SocketAddr)>> {
    socket.set_read_timeout(Some(timeout))?;
    match socket.recv_from(buffer) {
        Ok(received) => Ok(Some(received)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Resolve bootstrap entries concurrently.
///
/// Every entry resolves on its own thread, so the lookup starts once the
/// slowest resolver finishes instead of after the sum of all of them: serial
/// `getaddrinfo` calls used to add every resolver's delay to the time the
/// first `get_peers` could go out.
pub(super) fn resolve(bootstrap: &[String], ipv6: bool) -> Vec<SocketAddr> {
    let handles: Vec<_> = bootstrap
        .iter()
        .map(|entry| {
            let entry = entry.clone();
            std::thread::spawn(move || {
                entry
                    .to_socket_addrs()
                    .map(|addresses| {
                        addresses
                            .filter(|address| address.is_ipv4() || ipv6)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
        })
        .collect();
    let mut addresses = Vec::new();
    for handle in handles {
        addresses.extend(handle.join().unwrap_or_default());
    }
    addresses.sort();
    addresses.dedup();
    addresses
}

pub(super) fn random_id() -> [u8; 20] {
    let bytes = util::random_bytes(20);
    let mut id = [0u8; 20];
    id.copy_from_slice(&bytes);
    id
}

/// Derive a second node id from `base` by incrementing it in reverse bit
/// order, as BEP 45 suggests: the high-order bits flip first, so the two ids
/// are far apart in XOR space instead of sharing a long prefix.
pub(super) fn sibling_id(base: &[u8; 20]) -> [u8; 20] {
    let mut id = *base;
    for byte in id.iter_mut() {
        for bit in (0..8).rev() {
            let mask = 1u8 << bit;
            if *byte & mask == 0 {
                *byte |= mask;
                return id;
            }
            *byte &= !mask;
        }
    }
    id
}

/// A BEP 42 compliant node id for `ip`.
///
/// Callers get the public address from a tracker announce
/// ([`crate::tracker::AnnounceResponse::external_ip`], BEP 24) and put it in
/// [`Config::external_ip`](super::Config::external_ip). This helper exposes the same
/// derivation for callers that only need the id itself.
pub fn node_id_for(ip: IpAddr) -> [u8; 20] {
    generate_id(Some(ip))
}

/// Build our node id. With a known external address it satisfies BEP 42;
/// without one it is fully random so the public API never has to fail.
pub(super) fn generate_id(external: Option<IpAddr>) -> [u8; 20] {
    let Some(ip) = external else {
        return random_id();
    };
    let mut id = random_id();
    // `r` comes from the last byte, matching the reference implementation.
    let crc = id_crc(ip, id[19] & 0x7);
    id[0] = (crc >> 24) as u8;
    id[1] = (crc >> 16) as u8;
    id[2] = ((crc >> 8) as u8 & 0xf8) | (id[2] & 0x7);
    id
}

/// The CRC32C value BEP 42 derives from an address and the random `r`.
pub(super) fn id_crc(ip: IpAddr, r: u8) -> u32 {
    let r = u32::from(r & 0x7);
    match ip {
        IpAddr::V4(address) => {
            let value = (u32::from(address) & 0x030f_3fff) | (r << 29);
            crc32c(&value.to_be_bytes())
        }
        IpAddr::V6(address) => {
            // BEP 42 only considers the high 64 bits of an IPv6 address.
            let high = u64::from_be_bytes(address.octets()[..8].try_into().unwrap_or([0u8; 8]));
            let value = (high & 0x0103_070f_1f3f_7fff) | (u64::from(r) << 61);
            crc32c(&value.to_be_bytes())
        }
    }
}

/// Whether `id` is a BEP 42 compliant node id for `ip`.
///
/// Only the first 21 bits of the CRC32C result are compared, and `r` is read
/// from the low three bits of the last node-id byte, as in the reference
/// implementation. Local addresses are exempt from the check.
pub(super) fn valid_node_id(id: &[u8; 20], ip: IpAddr) -> bool {
    if is_local(ip) {
        return true;
    }
    if id.iter().all(|byte| *byte == 0) {
        return false;
    }
    let crc = id_crc(ip, id[19] & 0x7);
    id[0] == (crc >> 24) as u8
        && id[1] == (crc >> 16) as u8
        && (id[2] & 0xf8) == ((crc >> 8) as u8 & 0xf8)
}

/// Whether an address is exempt from BEP 42 verification.
///
/// BEP 42 lists the IPv4 local ranges explicitly; the equivalent IPv6
/// loopback, unspecified, link-local and unique-local ranges are exempt too.
pub(super) fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_unspecified()
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
        }
    }
}

/// CRC32C (Castagnoli) of `data`, the checksum BEP 42 uses for node ids.
pub(super) fn crc32c(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    !crc
}

/// The compact address+port bytes BEP 42 puts in the top-level `ip` field.
pub(super) fn compact_address(address: SocketAddr) -> Vec<u8> {
    let mut out = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    out.extend_from_slice(&address.port().to_be_bytes());
    out
}

pub(super) fn xor(left: &[u8; 20], right: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = left[index] ^ right[index];
    }
    out
}

pub(super) fn to_hash(bytes: &[u8]) -> Option<[u8; 20]> {
    bytes.try_into().ok()
}

/// Whether a KRPC message marks its sender as a read-only node (BEP 43).
///
/// Only an integer `ro` of exactly 1 counts; a missing key, 0 or any other
/// type means the node is a normal node.
pub(super) fn is_read_only(message: &Value) -> bool {
    message.get("ro").and_then(Value::as_int) == Some(1)
}

/// Parse a scrape bloom filter, ignoring values of the wrong size.
pub(super) fn parse_bloom(value: &Value) -> Option<Bloom> {
    value.as_bytes()?.try_into().ok()
}

/// OR a filter into an accumulator, as BEP 33 unions sets.
pub(super) fn merge_bloom(slot: &mut Option<Bloom>, bloom: Bloom) {
    match slot {
        Some(existing) => {
            for (byte, extra) in existing.iter_mut().zip(bloom.iter().copied()) {
                *byte |= extra;
            }
        }
        None => *slot = Some(bloom),
    }
}

/// Insert one IP address into a BEP 33 bloom filter (k = 2, m = 2048).
pub(super) fn bloom_insert(bloom: &mut Bloom, ip: IpAddr) {
    let mut hasher = sha1::Sha1::new();
    match ip {
        IpAddr::V4(address) => hasher.update(&address.octets()),
        IpAddr::V6(address) => hasher.update(&address.octets()),
    }
    let hash = hasher.finalize();
    for offset in [0, 2] {
        // Two little-endian 16-bit words of the hash, truncated to m.
        let index = (u32::from(hash[offset]) | (u32::from(hash[offset + 1]) << 8)) % SCRAPE_BITS;
        bloom[(index / 8) as usize] |= 0x01u8 << (index % 8);
    }
}

/// Estimate the number of items in a bloom filter using BEP 33's formula.
pub(super) fn bloom_estimate(bloom: &Bloom) -> f64 {
    let m = f64::from(SCRAPE_BITS);
    let zeros = bloom.iter().map(|byte| byte.count_zeros()).sum::<u32>() as f64;
    let c = zeros.min(m - 1.0);
    (c / m).ln() / (SCRAPE_HASHES * (1.0 - 1.0 / m).ln())
}

/// The estimate `N`, rounded to a whole number; an empty filter is zero.
pub(super) fn estimate_count(bloom: &Bloom) -> u32 {
    if bloom.iter().all(|byte| *byte == 0) {
        return 0;
    }
    let estimate = bloom_estimate(bloom);
    if estimate.is_finite() && estimate > 0.0 {
        estimate.round() as u32
    } else {
        0
    }
}

/// Split a BEP 51 `samples` byte string into 20-byte info hashes.
///
/// A trailing partial hash is ignored, and an empty string yields no samples.
pub(super) fn parse_samples(bytes: &[u8]) -> Vec<[u8; 20]> {
    bytes.as_chunks::<20>().0.to_vec()
}

/// Read a non-negative integer field of a BEP 51 response, or zero.
pub(super) fn sample_metadata(body: &Value, key: &str) -> u32 {
    body.get(key)
        .and_then(Value::as_int)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0)
}

/// Pick at most `limit` hashes at random without replacement.
///
/// BEP 51 asks for a random subset when the storage holds more hashes than fit
/// in a packet. A partial Fisher-Yates shuffle only touches the returned slots.
pub(super) fn sample_hashes(mut hashes: Vec<[u8; 20]>, limit: usize) -> Vec<[u8; 20]> {
    if hashes.len() <= limit {
        return hashes;
    }
    for index in 0..limit {
        let remaining = hashes.len() - index;
        let pick = index + (util::random_u32() as usize) % remaining;
        hashes.swap(index, pick);
    }
    hashes.truncate(limit);
    hashes
}

pub(super) fn parse_nodes(bytes: &[u8]) -> Vec<Node> {
    bytes
        .as_chunks::<26>()
        .0
        .iter()
        .filter_map(|chunk| {
            let id = to_hash(&chunk[..20])?;
            let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
            let port = u16::from_be_bytes([chunk[24], chunk[25]]);
            if port == 0 || ip.is_unspecified() {
                return None;
            }
            Some(Node {
                id,
                address: SocketAddr::new(IpAddr::V4(ip), port),
            })
        })
        .collect()
}

pub(super) fn compact_nodes(nodes: &[Node]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len() * 26);
    for node in nodes {
        if let SocketAddr::V4(address) = node.address {
            out.extend_from_slice(&node.id);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
    out
}

pub(super) fn parse_nodes6(bytes: &[u8]) -> Vec<Node> {
    bytes
        .as_chunks::<38>()
        .0
        .iter()
        .filter_map(|chunk| {
            let id = to_hash(&chunk[..20])?;
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&chunk[20..36]).ok()?);
            let port = u16::from_be_bytes([chunk[36], chunk[37]]);
            if port == 0 || ip.is_unspecified() {
                return None;
            }
            Some(Node {
                id,
                address: SocketAddr::new(IpAddr::V6(ip), port),
            })
        })
        .collect()
}

pub(super) fn compact_nodes6(nodes: &[Node]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len() * 38);
    for node in nodes {
        if let SocketAddr::V6(address) = node.address {
            out.extend_from_slice(&node.id);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
    out
}

pub(super) fn parse_peer(value: &Value) -> Option<SocketAddr> {
    let bytes = value.as_bytes()?;
    match bytes.len() {
        6 => {
            let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            let port = u16::from_be_bytes([bytes[4], bytes[5]]);
            (port != 0 && !ip.is_unspecified()).then(|| SocketAddr::new(IpAddr::V4(ip), port))
        }
        18 => {
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).ok()?);
            let port = u16::from_be_bytes([bytes[16], bytes[17]]);
            (port != 0 && !ip.is_unspecified()).then(|| SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => None,
    }
}

pub(super) fn compact_peer(address: SocketAddr) -> Option<Vec<u8>> {
    if address.port() == 0 || address.ip().is_unspecified() {
        return None;
    }
    let mut out = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    out.extend_from_slice(&address.port().to_be_bytes());
    Some(out)
}

pub(super) fn dedup(peers: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    peers
        .into_iter()
        .filter(|peer| seen.insert(*peer))
        .collect()
}
