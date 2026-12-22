//! UDP tracker announces (BEP 15).

use crate::tracker::{AnnounceRequest, AnnounceResponse, TrackerError};
use crate::util;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// Magic protocol id from BEP 15.
const PROTOCOL_ID: u64 = 0x0000_0417_2710_1980;
const CONNECT_ACTION: u32 = 0;
const ANNOUNCE_ACTION: u32 = 1;
const ERROR_ACTION: u32 = 3;

/// BEP 41 option types. Types `0` and `1` are single-byte special cases;
/// every type from `2` upwards is followed by a length byte and that many
/// bytes of data.
const OPTION_END_OF_OPTIONS: u8 = 0;
const OPTION_NOP: u8 = 1;
/// The URLData option carries the PATH and QUERY of the tracker URL.
pub const OPTION_URL_DATA: u8 = 2;

/// One BEP 41 option: an option type and its associated data.
pub type UdpOption = (u8, Vec<u8>);

/// Build a URLData option carrying tracker authentication data.
///
/// `path_and_query` is the PATH and QUERY portion of the tracker URL (for
/// example `/announce?passkey=abc`). Trackers concatenate repeated URLData
/// options, so callers may also send long data in several chunks.
pub fn url_data(path_and_query: &str) -> UdpOption {
    (OPTION_URL_DATA, path_and_query.as_bytes().to_vec())
}

pub fn announce(url: &str, request: &AnnounceRequest) -> Result<AnnounceResponse, TrackerError> {
    announce_with_options(url, request, &[])
}

/// Announce with extra BEP 41 options appended to the UDP announce request.
///
/// BEP 41 only defines options in the request direction, so responses are
/// parsed exactly as in BEP 15. Passing an empty slice sends the unchanged
/// BEP 15 packet.
pub fn announce_with_options(
    url: &str,
    request: &AnnounceRequest,
    options: &[UdpOption],
) -> Result<AnnounceResponse, TrackerError> {
    let authority = url.split('/').next().unwrap_or(url);
    let (host, port) = super::split_host_port(authority, 6969)?;
    let addresses = super::dns::resolve(&host, port)?;
    let address = addresses
        .first()
        .copied()
        .ok_or_else(|| TrackerError::Malformed(format!("cannot resolve {host}")))?;

    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(address)?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;

    // --- connect ---
    let transaction = util::random_u32();
    let mut packet = Vec::with_capacity(16);
    packet.extend_from_slice(&PROTOCOL_ID.to_be_bytes());
    packet.extend_from_slice(&CONNECT_ACTION.to_be_bytes());
    packet.extend_from_slice(&transaction.to_be_bytes());
    socket.send(&packet)?;

    let mut buffer = [0u8; 4096];
    let size = receive(&socket, &mut buffer)?;
    if size < 16 {
        return Err(TrackerError::Malformed(
            "short UDP connect response".to_string(),
        ));
    }
    check_header(&buffer[..size], transaction)?;
    let action = read_u32(&buffer, 0);
    if action == ERROR_ACTION {
        // BEP 31 applies to the bencoded HTTP response; UDP errors only carry text.
        return Err(TrackerError::Failure {
            reason: read_error(&buffer[8..size]),
            retry_in: None,
        });
    }
    if action != CONNECT_ACTION {
        return Err(TrackerError::Malformed(format!(
            "unexpected UDP connect action {action}"
        )));
    }
    let connection_id = read_u64(&buffer, 8);

    // --- announce ---
    let transaction = util::random_u32();
    let packet = announce_packet(connection_id, transaction, request, options);
    socket.send(&packet)?;

    let size = receive(&socket, &mut buffer)?;
    if size < 20 {
        return Err(TrackerError::Malformed(
            "short UDP announce response".to_string(),
        ));
    }
    check_header(&buffer[..size], transaction)?;
    let action = read_u32(&buffer, 0);
    if action == ERROR_ACTION {
        return Err(TrackerError::Failure {
            reason: read_error(&buffer[8..size]),
            retry_in: None,
        });
    }
    if action != ANNOUNCE_ACTION {
        return Err(TrackerError::Malformed(format!(
            "unexpected UDP announce action {action}"
        )));
    }

    let interval = read_u32(&buffer, 8);
    let incomplete = read_u32(&buffer, 12);
    let complete = read_u32(&buffer, 16);
    let peers = parse_peers(&buffer[20..size], address.is_ipv6());

    Ok(AnnounceResponse {
        peers,
        interval,
        complete: Some(complete),
        incomplete: Some(incomplete),
        warning: None,
        external_ip: None,
    })
}

/// Build an announce request: the BEP 15 fields followed by BEP 41 options.
///
/// Option parsing starts at byte 98, immediately after the BEP 15 packet.
fn announce_packet(
    connection_id: u64,
    transaction: u32,
    request: &AnnounceRequest,
    options: &[UdpOption],
) -> Vec<u8> {
    let mut packet = Vec::with_capacity(98);
    packet.extend_from_slice(&connection_id.to_be_bytes());
    packet.extend_from_slice(&ANNOUNCE_ACTION.to_be_bytes());
    packet.extend_from_slice(&transaction.to_be_bytes());
    packet.extend_from_slice(&request.info_hash);
    packet.extend_from_slice(&request.peer_id);
    packet.extend_from_slice(&request.downloaded.to_be_bytes());
    packet.extend_from_slice(&request.left.to_be_bytes());
    packet.extend_from_slice(&request.uploaded.to_be_bytes());
    packet.extend_from_slice(&request.event.as_u32().to_be_bytes());
    packet.extend_from_slice(&0u32.to_be_bytes()); // IP address (0 = source address)
    packet.extend_from_slice(&request.key().to_be_bytes()); // stable BEP 7 key
    packet.extend_from_slice(&(-1i32).to_be_bytes()); // number of peers wanted
    packet.extend_from_slice(&request.port.to_be_bytes());
    packet.extend_from_slice(&encode_options(options));
    packet
}

/// Encode BEP 41 options, terminated by EndOfOptions.
///
/// Special option types are written as a single byte: `0` ends the section
/// and `1` is a no-op. Data for other types is split into chunks of at most
/// 255 bytes, matching URLData's concatenation rule. No options produce no
/// bytes at all, keeping the packet identical to plain BEP 15.
fn encode_options(options: &[UdpOption]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for (kind, data) in options {
        match *kind {
            OPTION_END_OF_OPTIONS => {
                encoded.push(OPTION_END_OF_OPTIONS);
                return encoded;
            }
            OPTION_NOP => encoded.push(OPTION_NOP),
            kind if data.is_empty() => encoded.extend_from_slice(&[kind, 0]),
            kind => {
                for chunk in data.chunks(usize::from(u8::MAX)) {
                    encoded.push(kind);
                    encoded.push(chunk.len() as u8);
                    encoded.extend_from_slice(chunk);
                }
            }
        }
    }
    if !options.is_empty() {
        encoded.push(OPTION_END_OF_OPTIONS);
    }
    encoded
}

/// Parse a BEP 41 options section.
///
/// Parsing stops at EndOfOptions or the end of the data. Unknown option
/// types are skipped correctly because every type above `1` carries a length
/// byte, and they are returned alongside the known ones.
pub fn parse_options(mut data: &[u8]) -> Result<Vec<UdpOption>, TrackerError> {
    let mut options = Vec::new();
    while let Some((&kind, rest)) = data.split_first() {
        data = rest;
        match kind {
            OPTION_END_OF_OPTIONS => break,
            OPTION_NOP => continue,
            kind => {
                let Some((&length, rest)) = data.split_first() else {
                    return Err(TrackerError::Malformed(format!(
                        "BEP 41 option {kind} is missing its length byte"
                    )));
                };
                let length = usize::from(length);
                if rest.len() < length {
                    return Err(TrackerError::Malformed(format!(
                        "BEP 41 option {kind} claims {length} bytes but only {} remain",
                        rest.len()
                    )));
                }
                let (value, rest) = rest.split_at(length);
                options.push((kind, value.to_vec()));
                data = rest;
            }
        }
    }
    Ok(options)
}

fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> Result<usize, TrackerError> {
    match socket.recv(buffer) {
        Ok(size) => Ok(size),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Err(TrackerError::Timeout(
                "no response from UDP tracker".to_string(),
            ))
        }
        Err(error) => Err(TrackerError::Io(error)),
    }
}

fn check_header(response: &[u8], transaction: u32) -> Result<(), TrackerError> {
    let received = read_u32(response, 4);
    if received != transaction {
        return Err(TrackerError::Malformed(format!(
            "UDP transaction id mismatch (sent {transaction}, got {received})"
        )));
    }
    Ok(())
}

fn read_error(payload: &[u8]) -> String {
    String::from_utf8_lossy(payload).trim().to_string()
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().expect("checked length"))
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().expect("checked length"))
}

fn parse_peers(data: &[u8], ipv6: bool) -> Vec<SocketAddr> {
    let entry = if ipv6 { 18 } else { 6 };
    let mut peers = Vec::new();
    for chunk in data.chunks_exact(entry) {
        if ipv6 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&chunk[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([chunk[16], chunk[17]]);
            if port != 0 && !ip.is_unspecified() {
                peers.push(SocketAddr::new(IpAddr::V6(ip), port));
            }
        } else {
            let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
            let port = u16::from_be_bytes([chunk[4], chunk[5]]);
            if port != 0 && !ip.is_unspecified() {
                peers.push(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
    }
    peers
}

#[cfg(test)]
mod tests;
