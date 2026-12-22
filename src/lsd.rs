//! Local Service Discovery (BEP 14).
//!
//! Peers on the same LAN find each other by multicasting a small HTTP-like
//! message to `239.192.152.143:6771`:
//!
//! ```text
//! BT-SEARCH * HTTP/1.1
//! Host: 239.192.152.143:6771
//! Port: 6881
//! Infohash: 0123456789abcdef0123456789abcdef01234567
//! cookie: 0123456789abcdef
//!
//! ```
//!
//! The sender's IP is taken from the UDP source address and its TCP listening
//! port from the `Port` header, so the message itself never has to be trusted
//! for the peer address.
//!
//! Only IPv4 multicast is used here; the optional IPv6 group is not joined.

use crate::util;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

/// The IPv4 multicast group peers announce to.
pub const MULTICAST_ADDRESS: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);

/// The UDP port used by Local Service Discovery.
pub const MULTICAST_PORT: u16 = 6771;

/// How often a client should re-announce, per BEP 14.
pub const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// A short receive timeout so callers can poll without blocking forever.
const READ_TIMEOUT: Duration = Duration::from_millis(250);

/// Datagrams larger than this are not valid LSD messages anyway.
const MAX_MESSAGE: usize = 2048;

/// Length in hex characters of an info hash in a `BT-SEARCH` message.
const INFO_HASH_HEX_LEN: usize = 40;

/// A joined multicast socket that can announce and receive local peers.
pub struct Lsd {
    socket: UdpSocket,
    cookie: String,
}

impl Lsd {
    /// Bind `0.0.0.0:6771` and join the LSD multicast group on the default
    /// interface.
    pub fn bind() -> io::Result<Self> {
        Self::bind_on(Ipv4Addr::UNSPECIFIED)
    }

    /// Bind and join the multicast group on a specific interface address.
    ///
    /// Use `0.0.0.0` to let the operating system pick the default interface.
    pub fn bind_on(interface: Ipv4Addr) -> io::Result<Self> {
        let address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MULTICAST_PORT);
        let socket = UdpSocket::bind(address)?;
        socket.set_read_timeout(Some(READ_TIMEOUT))?;
        socket.join_multicast_v4(&MULTICAST_ADDRESS, &interface)?;
        Ok(Self {
            socket,
            cookie: random_cookie(),
        })
    }

    /// This session's opaque cookie, used to recognise our own announcements.
    pub fn cookie(&self) -> &str {
        &self.cookie
    }

    /// The local UDP address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Multicast a `BT-SEARCH` message advertising our TCP listening port.
    pub fn announce(&self, info_hash: [u8; 20], port: u16) -> io::Result<()> {
        let message = encode_search(&info_hash, port, &self.cookie);
        self.socket.send_to(&message, multicast_destination())?;
        Ok(())
    }

    /// Receive one datagram and parse it.
    ///
    /// Returns `Ok(None)` when the short read timeout expires, when the
    /// datagram is not a valid `BT-SEARCH`, or when it is our own
    /// announcement.  Other socket errors are returned.
    pub fn recv(&self) -> io::Result<Option<(SocketAddr, [u8; 20])>> {
        let mut buffer = [0u8; MAX_MESSAGE];
        let (size, from) = match self.socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error) if is_timeout(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some(search) = parse_message(&buffer[..size]) else {
            return Ok(None);
        };
        if search.cookie == Some(self.cookie.as_str()) {
            return Ok(None);
        }
        Ok(Some(search.peer(from)))
    }

    /// Receive one datagram and return the peer only if it is looking for
    /// `info_hash`.
    pub fn recv_for(&self, info_hash: &[u8; 20]) -> io::Result<Option<SocketAddr>> {
        Ok(self
            .recv()?
            .and_then(|(peer, hash)| (hash == *info_hash).then_some(peer)))
    }
}

/// Encode a `BT-SEARCH` announcement for `info_hash` and TCP `port`.
///
/// The info hash is written as 40 lowercase hex characters and `cookie` is an
/// opaque string echoed back by other clients.
pub fn encode_search(info_hash: &[u8; 20], port: u16, cookie: &str) -> Vec<u8> {
    let host = multicast_destination();
    let info_hash = util::hex_encode(info_hash);
    format!(
        "BT-SEARCH * HTTP/1.1\r\n\
         Host: {host}\r\n\
         Port: {port}\r\n\
         Infohash: {info_hash}\r\n\
         cookie: {cookie}\r\n\
         \r\n"
    )
    .into_bytes()
}

/// Parse a `BT-SEARCH` message received from `from`.
///
/// Returns the peer's TCP address (source IP plus the advertised port) and the
/// info hash it is looking for.  Anything that is not a well-formed message
/// with both a non-zero `Port` and a 40-character hex `Infohash` is ignored.
pub fn parse_search(message: &[u8], from: SocketAddr) -> Option<(SocketAddr, [u8; 20])> {
    let search = parse_message(message)?;
    Some(search.peer(from))
}

/// A `BT-SEARCH` request parsed out of a datagram.
#[derive(Debug)]
struct Search<'a> {
    info_hash: [u8; 20],
    port: u16,
    cookie: Option<&'a str>,
}

impl Search<'_> {
    /// The peer address implied by the UDP source and the advertised port.
    fn peer(&self, from: SocketAddr) -> (SocketAddr, [u8; 20]) {
        (SocketAddr::new(from.ip(), self.port), self.info_hash)
    }
}

/// Parse the request line and the headers we care about.
fn parse_message(message: &[u8]) -> Option<Search<'_>> {
    let text = std::str::from_utf8(message).ok()?;
    let mut lines = text.split("\r\n");

    let mut request = lines.next()?.split_whitespace();
    if request.next()? != "BT-SEARCH"
        || request.next()? != "*"
        || request.next()? != "HTTP/1.1"
        || request.next().is_some()
    {
        return None;
    }

    let mut port = None;
    let mut info_hash = None;
    let mut cookie = None;
    for line in lines {
        // An empty line ends the headers; anything after it is a body we
        // do not understand and can ignore.
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "port" => port = value.parse::<u16>().ok().filter(|port| *port != 0),
            "infohash" => info_hash = parse_info_hash(value),
            "cookie" => cookie = Some(value),
            _ => {}
        }
    }

    Some(Search {
        info_hash: info_hash?,
        port: port?,
        cookie,
    })
}

/// Decode a 40-character hex info hash.
fn parse_info_hash(value: &str) -> Option<[u8; 20]> {
    if value.len() != INFO_HASH_HEX_LEN {
        return None;
    }
    util::hex_decode(value)?.as_slice().try_into().ok()
}

/// The multicast destination announcements are sent to.
fn multicast_destination() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(MULTICAST_ADDRESS, MULTICAST_PORT))
}

/// A fresh opaque cookie for this session.
fn random_cookie() -> String {
    util::hex_encode(&util::random_bytes(8))
}

/// Whether an error is just the receive timeout firing.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests;
