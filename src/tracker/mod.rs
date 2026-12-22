//! Tracker announces over HTTP and UDP.

pub mod dns;
pub mod http;
pub mod obfuscation;
pub mod udp;

use crate::bencode;
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// Announce events, as defined by the BitTorrent specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    None,
    Started,
    Completed,
    Stopped,
}

impl Event {
    /// The query-string form used by HTTP trackers (`None` is omitted).
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Event::None => None,
            Event::Started => Some("started"),
            Event::Completed => Some("completed"),
            Event::Stopped => Some("stopped"),
        }
    }

    /// The numeric form used by UDP trackers.
    pub fn as_u32(self) -> u32 {
        match self {
            Event::None => 0,
            Event::Completed => 1,
            Event::Started => 2,
            Event::Stopped => 3,
        }
    }
}

/// Everything a tracker needs to know about this client.
#[derive(Debug, Clone)]
pub struct AnnounceRequest {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: Event,
}

impl AnnounceRequest {
    /// A stable per-torrent announce key (BEP 7).
    ///
    /// Trackers use `key` together with the peer id to correlate announces
    /// that arrive from several addresses. It only has to stay the same for
    /// one info hash during a session, so it is derived from the info hash and
    /// peer id instead of being regenerated for every request. The FNV-1a mix
    /// gives it well over the 32 bits of entropy the BEP asks for.
    pub fn key(&self) -> u32 {
        let mut hash = 0x811c_9dc5u32;
        for byte in self.info_hash.iter().chain(self.peer_id.iter()) {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash
    }

    /// The BEP 8 `sha_ih` value: the info hash with a second SHA-1 applied.
    pub fn sha_ih(&self) -> [u8; 20] {
        obfuscation::sha_ih(&self.info_hash)
    }
}

/// Peers and scheduling hints returned by a tracker.
#[derive(Debug, Clone)]
pub struct AnnounceResponse {
    pub peers: Vec<SocketAddr>,
    pub interval: u32,
    pub complete: Option<u32>,
    pub incomplete: Option<u32>,
    /// Optional human-readable message the tracker wants shown to the user.
    pub warning: Option<String>,
    /// The public address the tracker saw this client connect from (BEP 24).
    pub external_ip: Option<IpAddr>,
}

/// Swarm counts returned for one info hash by a scrape (BEP 48).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrapeStats {
    /// Active peers that have completed downloading.
    pub complete: u32,
    /// Peers that have ever completed downloading.
    pub downloaded: u32,
    /// Active peers that have not completed downloading.
    pub incomplete: u32,
}

#[derive(Debug)]
pub enum TrackerError {
    InvalidUrl(String),
    Unsupported(String),
    Io(io::Error),
    Malformed(String),
    /// The tracker refused the announce (BEP 3), optionally asking the client
    /// to wait before retrying (BEP 31).
    Failure {
        reason: String,
        /// Delay before retrying, or [`Duration::MAX`] when the tracker said
        /// "never". `None` when the tracker gave no hint.
        retry_in: Option<Duration>,
    },
    Timeout(String),
    /// The tracker host's DNS record says it runs no tracker (BEP 34), so
    /// there is nothing to announce to.
    NoTracker,
}

impl TrackerError {
    /// The retry delay requested by the tracker, if this is a failure response
    /// that carried a BEP 31 `retry in` value.
    ///
    /// [`Duration::MAX`] represents the spec's "never" value.
    pub fn retry_in(&self) -> Option<Duration> {
        match self {
            TrackerError::Failure { retry_in, .. } => *retry_in,
            _ => None,
        }
    }
}

impl fmt::Display for TrackerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrackerError::InvalidUrl(url) => write!(formatter, "invalid tracker URL: {url}"),
            TrackerError::Unsupported(scheme) => write!(formatter, "unsupported tracker: {scheme}"),
            TrackerError::Io(error) => write!(formatter, "tracker i/o error: {error}"),
            TrackerError::Malformed(message) => {
                write!(formatter, "malformed tracker response: {message}")
            }
            TrackerError::Failure { reason, retry_in } => {
                write!(formatter, "tracker refused the announce: {reason}")?;
                match retry_in {
                    Some(delay) if *delay == Duration::MAX => write!(formatter, " (retry never)"),
                    Some(delay) => write!(formatter, " (retry in {}s)", delay.as_secs()),
                    None => Ok(()),
                }
            }
            TrackerError::Timeout(message) => write!(formatter, "tracker timed out: {message}"),
            TrackerError::NoTracker => {
                write!(
                    formatter,
                    "the tracker host declares no trackers in DNS (BEP 34)"
                )
            }
        }
    }
}

impl std::error::Error for TrackerError {}

impl From<io::Error> for TrackerError {
    fn from(error: io::Error) -> Self {
        TrackerError::Io(error)
    }
}

impl From<bencode::Error> for TrackerError {
    fn from(error: bencode::Error) -> Self {
        TrackerError::Malformed(error.to_string())
    }
}

/// Announce to whichever tracker protocol the URL uses.
pub fn announce(url: &str, request: &AnnounceRequest) -> Result<AnnounceResponse, TrackerError> {
    announce_with_options(url, request, &[])
}

/// Announce with BEP 41 options for UDP trackers.
///
/// BEP 41 only extends the UDP announce request, so HTTP(S) trackers ignore
/// the options. See [`udp::UdpOption`] for the option format.
pub fn announce_with_options(
    url: &str,
    request: &AnnounceRequest,
    options: &[udp::UdpOption],
) -> Result<AnnounceResponse, TrackerError> {
    // BEP 34: a host's TXT record may say which ports actually run a tracker.
    // When it does, announce to the preferred one instead of the stale URL.
    // Lookup failures leave the URL untouched.
    let url = match dns::preferred_tracker_url(url) {
        dns::Preference::Use(preferred) => preferred,
        dns::Preference::NoTracker => return Err(TrackerError::NoTracker),
        dns::Preference::Keep => url.to_string(),
    };
    let url = url.as_str();

    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| TrackerError::InvalidUrl(url.to_string()))?;
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => http::announce(url, request),
        "udp" => udp::announce_with_options(rest, request, options),
        other => Err(TrackerError::Unsupported(format!("scheme '{other}'"))),
    }
}

/// Announce with BEP 8 tracker peer obfuscation.
///
/// The request carries `sha_ih` instead of `info_hash` and an obscured port,
/// and obfuscated peer lists in the response are decoded. Only HTTP(S)
/// trackers define the query parameters BEP 8 needs; UDP trackers are
/// reported as unsupported.
pub fn announce_obfuscated(
    url: &str,
    request: &AnnounceRequest,
) -> Result<AnnounceResponse, TrackerError> {
    let (scheme, _) = url
        .split_once("://")
        .ok_or_else(|| TrackerError::InvalidUrl(url.to_string()))?;
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => http::announce_obfuscated(url, request),
        "udp" => Err(TrackerError::Unsupported(
            "BEP 8 obfuscation over UDP trackers".to_string(),
        )),
        other => Err(TrackerError::Unsupported(format!("scheme '{other}'"))),
    }
}

/// Scrape one or more swarms from whichever tracker protocol the URL uses.
///
/// BEP 48 defines the HTTP form; UDP trackers use the scrape action from
/// BEP 15, which this client does not implement.
pub fn scrape(
    url: &str,
    info_hashes: &[[u8; 20]],
) -> Result<BTreeMap<[u8; 20], ScrapeStats>, TrackerError> {
    let (scheme, _) = url
        .split_once("://")
        .ok_or_else(|| TrackerError::InvalidUrl(url.to_string()))?;
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => http::scrape(url, info_hashes),
        "udp" => Err(TrackerError::Unsupported(
            "scrape over UDP trackers".to_string(),
        )),
        other => Err(TrackerError::Unsupported(format!("scheme '{other}'"))),
    }
}

/// Derive the scrape URL from an announce URL as described by BEP 48.
///
/// The last `announce` component of the URL path is replaced with `scrape`,
/// keeping any query string or fragment. A URL whose path already contains
/// `scrape` is returned unchanged.
pub fn scrape_url(announce_url: &str) -> Result<String, TrackerError> {
    let (scheme, rest) = announce_url
        .split_once("://")
        .ok_or_else(|| TrackerError::InvalidUrl(announce_url.to_string()))?;
    let path_start = rest.find('/').unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(path_start);
    let path_end = tail
        .find(|character| character == '?' || character == '#')
        .unwrap_or(tail.len());
    let (path, suffix) = tail.split_at(path_end);

    let path = match path.rfind("announce") {
        Some(index) => {
            let mut replaced = String::with_capacity(path.len());
            replaced.push_str(&path[..index]);
            replaced.push_str("scrape");
            replaced.push_str(&path[index + "announce".len()..]);
            replaced
        }
        None if path.contains("scrape") => path.to_string(),
        None => {
            return Err(TrackerError::InvalidUrl(format!(
                "cannot derive a scrape URL from {announce_url}: no announce component in the path"
            )))
        }
    };

    Ok(format!("{scheme}://{authority}{path}{suffix}"))
}

/// Split `host[:port]` (with IPv6 brackets) from an authority component.
pub(crate) fn split_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), TrackerError> {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| TrackerError::InvalidUrl(authority.to_string()))?;
        let host = rest[..end].to_string();
        let port = match &rest[end + 1..] {
            "" => default_port,
            suffix => suffix
                .strip_prefix(':')
                .ok_or_else(|| TrackerError::InvalidUrl(authority.to_string()))?
                .parse()
                .map_err(|_| TrackerError::InvalidUrl(authority.to_string()))?,
        };
        Ok((host, port))
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            let port = port
                .parse()
                .map_err(|_| TrackerError::InvalidUrl(authority.to_string()))?;
            Ok((host.to_string(), port))
        } else {
            Ok((authority.to_string(), default_port))
        }
    } else {
        Ok((authority.to_string(), default_port))
    }
}

/// Connect to the first reachable address of a host.
///
/// Addresses come from the DNS client (A and AAAA records), which falls
/// back to the platform resolver when DNS is unavailable.
pub(crate) fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<std::net::TcpStream> {
    let addresses = dns::resolve(host, port)?;
    let mut last_error = None;
    for address in addresses {
        match std::net::TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host did not resolve")))
}

/// The local IPv6 address the kernel would use to reach `host:port`, if any.
///
/// BEP 7 wants each announce to describe an address the client listens on for
/// incoming IPv6 connections. The standard library cannot enumerate
/// interfaces, so this probes the route to the tracker with a connected UDP
/// socket (which sends no packets) and reports its source address. It returns
/// `None` when the tracker has no IPv6 address, there is no IPv6 route, or
/// only an unspecified or link-local address is available; callers then omit
/// the optional announce parameter rather than failing.
pub(crate) fn local_ipv6(host: &str, port: u16) -> Option<Ipv6Addr> {
    let addresses = dns::resolve(host, port).ok()?;
    for address in addresses.into_iter().filter(|address| address.is_ipv6()) {
        let Ok(socket) = UdpSocket::bind("[::]:0") else {
            continue;
        };
        if socket.connect(address).is_err() {
            continue;
        }
        let Ok(SocketAddr::V6(local)) = socket.local_addr() else {
            continue;
        };
        let ip = *local.ip();
        // A link-local address is useless without the scope id that the
        // announce parameter cannot carry.
        let link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
        if !ip.is_unspecified() && !link_local {
            return Some(ip);
        }
    }
    None
}

#[cfg(test)]
mod tests;
