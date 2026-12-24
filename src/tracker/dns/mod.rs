//! A small DNS client (RFC 1035), used for BEP 34 tracker preferences and
//! for resolving tracker host names.
//!
//! Only the standard library is available, so this module implements the
//! little of DNS the tracker needs: encoding a query, and decoding a
//! response with name compression for the record types we understand
//! (A, AAAA, TXT and SRV). Queries go over UDP; responses are bounded in
//! size and every length is checked, so hostile packets fail cleanly
//! instead of panicking.

mod codec;

#[cfg(test)]
mod tests;

use codec::{build_query, check_response};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

/// IPv4 address record.
pub const TYPE_A: u16 = 1;
/// Text record, which carries the BEP 34 tracker preferences.
pub const TYPE_TXT: u16 = 16;
/// IPv6 address record.
pub const TYPE_AAAA: u16 = 28;
/// Service locator record.
pub const TYPE_SRV: u16 = 33;

const CLASS_IN: u16 = 1;

/// Largest response we accept, bounding memory for hostile servers.
const MAX_RESPONSE: usize = 4096;
/// Longest encoded domain name (RFC 1035 section 2.3.4).
const MAX_NAME_LEN: usize = 255;
/// Longest single label.
const MAX_LABEL_LEN: usize = 63;
/// Compression pointers may chain, but must not loop.
const MAX_POINTER_JUMPS: usize = 32;
/// Default per-query wait for a response.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;

/// Why a DNS lookup failed.
#[derive(Debug)]
pub enum DnsError {
    Io(io::Error),
    /// The server sent something that is not a valid DNS message.
    Malformed(&'static str),
    /// The response ended early, or the server truncated it.
    Truncated,
    /// The server answered with a non-zero response code (NXDOMAIN, ...).
    Rcode(u8),
    /// No nameserver is configured.
    NoNameserver,
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::Io(error) => write!(formatter, "DNS i/o error: {error}"),
            DnsError::Malformed(message) => write!(formatter, "malformed DNS message: {message}"),
            DnsError::Truncated => write!(formatter, "truncated DNS message"),
            DnsError::Rcode(code) => write!(formatter, "DNS server returned response code {code}"),
            DnsError::NoNameserver => write!(formatter, "no DNS nameserver is configured"),
        }
    }
}

impl std::error::Error for DnsError {}

impl From<io::Error> for DnsError {
    fn from(error: io::Error) -> Self {
        DnsError::Io(error)
    }
}

/// A parsed resource record this client understands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// The character strings of a TXT record, in wire order.
    Txt(Vec<Vec<u8>>),
    Srv(SrvRecord),
}

/// The data of an SRV record (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    /// The target host name; `.` means the service is not available.
    pub target: String,
}

/// The transport a BEP 34 tracker listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerTransport {
    Tcp,
    Udp,
}

/// One tracker advertised by a BEP 34 TXT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackerService {
    pub transport: TrackerTransport,
    pub port: u16,
}

/// A DNS resolver that queries the nameservers directly over UDP.
#[derive(Debug, Clone)]
pub struct Resolver {
    servers: Vec<SocketAddr>,
    timeout: Duration,
}

impl Resolver {
    /// A resolver for the given nameservers.
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Resolver {
            servers,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// A resolver using the nameservers from `/etc/resolv.conf`.
    ///
    /// An empty list is possible (no resolv.conf, or no `nameserver` lines);
    /// lookups then fail with [`DnsError::NoNameserver`] and callers fall
    /// back to the platform resolver.
    pub fn system() -> Self {
        Resolver::new(system_nameservers())
    }

    /// Override how long one query waits for a response.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Query `name` for records of type `qtype`.
    ///
    /// Every nameserver is tried in order until one answers. A response
    /// with the truncation bit set is an error: this client does not retry
    /// over TCP.
    pub fn query(&self, name: &str, qtype: u16) -> Result<Vec<Record>, DnsError> {
        if self.servers.is_empty() {
            return Err(DnsError::NoNameserver);
        }
        let id = crate::util::random_u32() as u16;
        let query = build_query(id, name, qtype)?;
        let mut last_error = DnsError::NoNameserver;
        for server in &self.servers {
            match self.exchange(*server, &query) {
                Ok(response) => match check_response(id, &response) {
                    Ok(records) => return Ok(records),
                    // A broken answer from one server says nothing about the
                    // next one, so keep trying.
                    Err(
                        error @ (DnsError::Rcode(_) | DnsError::Malformed(_) | DnsError::Truncated),
                    ) => last_error = error,
                    Err(error) => return Err(error),
                },
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    /// Send one query to `server` and return the raw response.
    fn exchange(&self, server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let bind = if server.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(server)?;
        socket.set_read_timeout(Some(self.timeout))?;
        socket.set_write_timeout(Some(self.timeout))?;
        socket.send(query)?;
        let mut buffer = [0u8; MAX_RESPONSE];
        let size = socket.recv(&mut buffer)?;
        Ok(buffer[..size].to_vec())
    }
}

/// Nameservers listed in `/etc/resolv.conf`, all on port 53.
fn system_nameservers() -> Vec<SocketAddr> {
    let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    contents
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut fields = line.split_whitespace();
            if fields.next() != Some("nameserver") {
                return None;
            }
            let server = fields.next()?.parse::<IpAddr>().ok()?;
            Some(SocketAddr::new(server, 53))
        })
        .collect()
}

/// Resolve `host` to socket addresses over DNS, with a platform fallback.
///
/// A and AAAA records are queried directly; when the lookup fails or finds
/// nothing (for example on a system that only resolves through
/// `/etc/hosts` or `nsswitch`), [`ToSocketAddrs`] is used instead. An IP
/// literal is returned as-is without any query.
pub fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    resolve_with(&Resolver::system(), host, port)
}

fn resolve_with(resolver: &Resolver, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut addresses = Vec::new();
    if let Ok(records) = resolver.query(host, TYPE_A) {
        for record in records {
            if let Record::A(ip) = record {
                addresses.push(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
    }
    if let Ok(records) = resolver.query(host, TYPE_AAAA) {
        for record in records {
            if let Record::Aaaa(ip) = record {
                addresses.push(SocketAddr::new(IpAddr::V6(ip), port));
            }
        }
    }
    if !addresses.is_empty() {
        return Ok(addresses);
    }
    (host, port).to_socket_addrs().map(Iterator::collect)
}

/// Parse one BEP 34 TXT record into tracker preferences.
///
/// The record is a case-sensitive, space-separated word list that must start
/// with `BITTORRENT`. `UDP:<port>` and `TCP:<port>` words name trackers in
/// order of preference; unrecognised words are ignored for future
/// expansion. Returns `None` when the record does not start with
/// `BITTORRENT`, since it then says nothing about the host's trackers. An
/// empty list (as in `BITTORRENT` or `BITTORRENT DENY ALL`) means the host
/// runs no trackers.
pub fn parse_preferences(record: &[u8]) -> Option<Vec<TrackerService>> {
    let text = String::from_utf8_lossy(record);
    let mut words = text.split_ascii_whitespace();
    if words.next()? != "BITTORRENT" {
        return None;
    }
    Some(words.filter_map(parse_service_word).collect())
}

/// Parse one `UDP:<port>` or `TCP:<port>` word.
fn parse_service_word(word: &str) -> Option<TrackerService> {
    let (transport, port) = if let Some(port) = word.strip_prefix("UDP:") {
        (TrackerTransport::Udp, port)
    } else {
        (TrackerTransport::Tcp, word.strip_prefix("TCP:")?)
    };
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    Some(TrackerService { transport, port })
}

/// The tracker preferences from a TXT answer set.
///
/// Records that do not start with `BITTORRENT` are ignored. The first
/// matching record wins, because it fully describes the host's trackers;
/// its character strings are concatenated first, as they are fragments of
/// one logical text value.
pub fn preferences_from_records(records: &[Record]) -> Option<Vec<TrackerService>> {
    records.iter().find_map(|record| match record {
        Record::Txt(strings) => {
            let joined: Vec<u8> = strings.iter().flatten().copied().collect();
            parse_preferences(&joined)
        }
        _ => None,
    })
}

/// Look up a host's BEP 34 tracker preferences.
///
/// Returns `None` when the lookup fails or the host has no `BITTORRENT`
/// TXT record; an empty list means the host declares no trackers.
pub fn tracker_preferences(host: &str) -> Option<Vec<TrackerService>> {
    tracker_preferences_with(&Resolver::system(), host)
}

fn tracker_preferences_with(resolver: &Resolver, host: &str) -> Option<Vec<TrackerService>> {
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let records = resolver.query(host, TYPE_TXT).ok()?;
    preferences_from_records(&records)
}

/// Rewrite a tracker URL to one of a host's BEP 34 preferred trackers.
///
/// `services` lists the host's trackers in preference order. When the URL
/// already targets one of them (same transport and port, explicit or
/// default) it is left alone and `None` is returned. Otherwise the first
/// preferred tracker is substituted, keeping the path, query and any user
/// info. `None` is also returned when there is nothing to switch to or the
/// scheme is not one this client can announce to.
pub fn adjust_url(url: &str, services: &[TrackerService]) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let (current, default_port) = match scheme_lower.as_str() {
        "http" => (TrackerTransport::Tcp, 80),
        "https" => (TrackerTransport::Tcp, 443),
        "udp" => (TrackerTransport::Udp, 6969),
        _ => return None,
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = super::split_host_port(authority, default_port).ok()?;
    if services
        .iter()
        .any(|service| service.transport == current && service.port == port)
    {
        return None;
    }
    let service = services.first()?;
    let scheme = match service.transport {
        TrackerTransport::Udp => "udp",
        TrackerTransport::Tcp if scheme_lower == "https" => "https",
        TrackerTransport::Tcp => "http",
    };
    let userinfo = authority
        .rsplit_once('@')
        .map(|(userinfo, _)| format!("{userinfo}@"))
        .unwrap_or_default();
    // Brackets are part of a URL authority but not of the host itself.
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let path = &rest[authority.len()..];
    Some(format!(
        "{scheme}://{userinfo}{host}:{}{path}",
        service.port
    ))
}

/// What BEP 34 says about a tracker URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preference {
    /// No usable TXT record: announce to the URL as given.
    Keep,
    /// The host advertises trackers: announce to this URL instead.
    Use(String),
    /// The host's record says it runs no trackers at all.
    NoTracker,
}

/// Apply BEP 34 to a tracker URL using the host's TXT record.
///
/// Lookup failures (offline, no resolver) are not errors; the original URL
/// keeps working, which is reported as [`Preference::Keep`].
pub fn preferred_tracker_url(url: &str) -> Preference {
    preferred_tracker_url_with(&Resolver::system(), url)
}

fn preferred_tracker_url_with(resolver: &Resolver, url: &str) -> Preference {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Preference::Keep;
    };
    // Only tracker schemes we can announce to are worth a lookup.
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "udp"
    ) {
        return Preference::Keep;
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    let Ok((host, _)) = super::split_host_port(authority, 0) else {
        return Preference::Keep;
    };
    let Some(services) = tracker_preferences_with(resolver, &host) else {
        return Preference::Keep;
    };
    if services.is_empty() {
        return Preference::NoTracker;
    }
    match adjust_url(url, &services) {
        Some(url) => Preference::Use(url),
        None => Preference::Keep,
    }
}
