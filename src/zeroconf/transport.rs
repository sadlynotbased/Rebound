//! The mDNS transport: a multicast socket that advertises services,
//! answers browse queries and discovers peers.

use super::message::{Message, Record, TYPE_ANY, TYPE_PTR};
use super::name::Name;
use super::peer::{dedupe_peers, parse_peers, Peer};
use super::service::{
    host_name, info_hash_from_subtype, instance_name, service_name, subtype_name,
};
use crate::util;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

/// The IPv4 mDNS multicast group.
pub const MDNS_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// The IPv6 mDNS multicast group.
pub const MDNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

/// The port shared by mDNS queries and responses.
pub const MDNS_PORT: u16 = 5353;

/// TTL for advertised records, in seconds (75 minutes, per RFC 6762).
pub const RECORD_TTL: u32 = 4500;

/// A short receive timeout so callers can poll without blocking forever.
const READ_TIMEOUT: Duration = Duration::from_millis(250);

/// Upper bound on a single mDNS datagram.
const MAX_MESSAGE: usize = 9000;

/// Longest a discovery call may listen.
const MAX_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(60);

/// Most response messages a discovery call may process.
const MAX_DISCOVERY_MESSAGES: usize = 64;

/// A joined mDNS socket that can advertise and discover BitTorrent peers.
pub struct Zeroconf {
    socket: UdpSocket,
    multicast: SocketAddr,
    peer_id: [u8; 20],
    host: Name,
    addresses: Vec<IpAddr>,
    services: HashMap<[u8; 20], u16>,
    /// Peers parsed from received datagrams but not returned yet.
    pending: VecDeque<Peer>,
}

impl Zeroconf {
    /// Bind `0.0.0.0:5353` and join the IPv4 mDNS group on the default
    /// interface.
    pub fn bind() -> io::Result<Self> {
        Self::bind_on(Ipv4Addr::UNSPECIFIED)
    }

    /// Bind and join the IPv4 mDNS group on a specific interface address.
    ///
    /// Use `0.0.0.0` to let the operating system pick the default interface.
    /// Fails when port 5353 is taken (typically by a system mDNS daemon); the
    /// caller should then treat zeroconf as unavailable.
    pub fn bind_on(interface: Ipv4Addr) -> io::Result<Self> {
        Self::bind_ipv4(interface, MDNS_PORT)
    }

    /// Bind `[::]:5353` and join the IPv6 mDNS group on the default interface.
    pub fn bind_ipv6() -> io::Result<Self> {
        Self::bind_ipv6_on(0)
    }

    /// Bind and join the IPv6 mDNS group on an interface index.
    pub fn bind_ipv6_on(interface: u32) -> io::Result<Self> {
        Self::bind_ipv6_port(interface, MDNS_PORT)
    }

    /// Bind the IPv4 socket on a given port.
    ///
    /// Tests pass port 0 to get a free port even when a system mDNS daemon
    /// owns 5353; multicast is then sent to that port.
    pub(crate) fn bind_ipv4(interface: Ipv4Addr, port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))?;
        configure(&socket)?;
        let _ = socket.set_multicast_loop_v4(true);
        let _ = socket.set_multicast_ttl_v4(255);
        socket.join_multicast_v4(&MDNS_IPV4, &interface)?;
        let port = socket.local_addr()?.port();
        let addresses = local_addresses(IpAddr::V4(interface));
        Ok(Self::new(
            socket,
            SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4, port)),
            addresses,
        ))
    }

    /// Bind the IPv6 socket on a given port.
    fn bind_ipv6_port(interface: u32, port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))?;
        configure(&socket)?;
        let _ = socket.set_multicast_loop_v6(true);
        socket.join_multicast_v6(&MDNS_IPV6, interface)?;
        let port = socket.local_addr()?.port();
        Ok(Self::new(
            socket,
            SocketAddr::V6(SocketAddrV6::new(MDNS_IPV6, port, 0, interface)),
            Vec::new(),
        ))
    }

    /// Finish construction with a fresh random peer id.
    fn new(socket: UdpSocket, multicast: SocketAddr, addresses: Vec<IpAddr>) -> Self {
        let peer_id = util::random_bytes(20).try_into().unwrap_or([0u8; 20]);
        Self {
            socket,
            multicast,
            host: host_name(&peer_id),
            peer_id,
            addresses,
            services: HashMap::new(),
            pending: VecDeque::new(),
        }
    }

    /// This session's peer id.
    pub fn peer_id(&self) -> [u8; 20] {
        self.peer_id
    }

    /// Replace the random peer id (and the announced host name).
    pub fn set_peer_id(&mut self, peer_id: [u8; 20]) {
        self.peer_id = peer_id;
        self.host = host_name(&peer_id);
    }

    /// The addresses announced in A/AAAA records.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Set the addresses announced in A/AAAA records.
    pub fn set_addresses(&mut self, addresses: Vec<IpAddr>) {
        self.addresses = addresses;
    }

    /// The local UDP address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Multicast an announcement for `info_hash` on `port`.
    ///
    /// The announcement is remembered so incoming browse queries for the same
    /// torrent can be answered by [`Zeroconf::recv`].
    pub fn advertise(&mut self, info_hash: &[u8; 20], port: u16) -> io::Result<()> {
        self.services.insert(*info_hash, port);
        self.send(&self.announcement(info_hash, port, RECORD_TTL))
    }

    /// Send a goodbye announcement (TTL zero) and stop answering queries.
    pub fn withdraw(&mut self, info_hash: &[u8; 20]) -> io::Result<()> {
        if let Some(port) = self.services.remove(info_hash) {
            self.send(&self.announcement(info_hash, port, 0))?;
        }
        Ok(())
    }

    /// Receive one datagram, answer browse queries we can serve and return a
    /// discovered peer.
    ///
    /// Returns `Ok(None)` on the short read timeout or when the datagram is
    /// not a usable response.
    pub fn recv(&mut self) -> io::Result<Option<Peer>> {
        if self.pending.is_empty() && !self.fill_pending()? {
            return Ok(None);
        }
        Ok(self.pending.pop_front())
    }

    /// Like [`Zeroconf::recv`], but only returns peers for `info_hash`.
    /// Peers for other torrents stay queued for a later call.
    pub fn recv_for(&mut self, info_hash: &[u8; 20]) -> io::Result<Option<Peer>> {
        loop {
            if let Some(index) = self
                .pending
                .iter()
                .position(|peer| peer.info_hash == *info_hash)
            {
                return Ok(self.pending.remove(index));
            }
            if !self.fill_pending()? {
                return Ok(None);
            }
        }
    }

    /// Receive one datagram and queue every peer it carries.
    fn fill_pending(&mut self) -> io::Result<bool> {
        let Some((message, from)) = self.recv_message()? else {
            return Ok(false);
        };
        self.answer_queries(&message)?;
        self.pending
            .extend(parse_peers(&message, None, Some(from.ip())));
        Ok(true)
    }

    /// Browse for peers of `info_hash` until `timeout` expires.
    ///
    /// Sends one PTR query for the torrent subtype and collects every
    /// matching peer. The timeout is capped at `MAX_DISCOVERY_TIMEOUT`.
    pub fn discover(&self, info_hash: &[u8; 20], timeout: Duration) -> io::Result<Vec<Peer>> {
        self.send(&Message::query(subtype_name(info_hash), TYPE_PTR))?;
        let timeout = timeout.min(MAX_DISCOVERY_TIMEOUT);
        let deadline = Instant::now().checked_add(timeout);
        let mut peers = Vec::new();
        let mut messages = 0;
        while messages < MAX_DISCOVERY_MESSAGES {
            let Some(remaining) =
                deadline.and_then(|end| end.checked_duration_since(Instant::now()))
            else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            self.socket
                .set_read_timeout(Some(remaining.min(READ_TIMEOUT)))?;
            match self.recv_message() {
                Ok(Some((message, from))) => {
                    messages += 1;
                    peers.extend(parse_peers(&message, Some(info_hash), Some(from.ip())));
                }
                Ok(None) => {}
                Err(error) if is_timeout(&error) => {}
                Err(error) => {
                    let _ = self.socket.set_read_timeout(Some(READ_TIMEOUT));
                    return Err(error);
                }
            }
        }
        let _ = self.socket.set_read_timeout(Some(READ_TIMEOUT));
        Ok(dedupe_peers(peers))
    }

    /// Send a message to the multicast group.
    fn send(&self, message: &Message) -> io::Result<()> {
        self.socket.send_to(&message.encode(), self.multicast)?;
        Ok(())
    }

    /// Receive one datagram and decode it.
    fn recv_message(&self) -> io::Result<Option<(Message, SocketAddr)>> {
        let mut buffer = [0u8; MAX_MESSAGE];
        let (size, from) = match self.socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error) if is_timeout(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Message::decode(&buffer[..size]).map(|message| (message, from)))
    }

    /// Answer PTR queries for torrents we advertise.
    fn answer_queries(&self, message: &Message) -> io::Result<()> {
        if message.is_response() {
            return Ok(());
        }
        for question in &message.questions {
            if question.qtype != TYPE_PTR && question.qtype != TYPE_ANY {
                continue;
            }
            let Some(info_hash) = info_hash_from_subtype(&question.name) else {
                continue;
            };
            if let Some(port) = self.services.get(&info_hash) {
                self.send(&self.announcement(&info_hash, *port, RECORD_TTL))?;
            }
        }
        Ok(())
    }

    /// The full announcement for one torrent.
    fn announcement(&self, info_hash: &[u8; 20], port: u16, ttl: u32) -> Message {
        announcement(
            &self.peer_id,
            info_hash,
            port,
            &self.host,
            &self.addresses,
            ttl,
        )
    }
}

/// Build the DNS-SD announcement records for one torrent.
///
/// This publishes the parent service instance plus the torrent subtype, as
/// BEP 26 describes. TXT carries only `txtvers=1`: BEP 26 defines no keys of
/// its own, but DNS-SD expects a TXT record to exist.
pub(crate) fn announcement(
    peer_id: &[u8; 20],
    info_hash: &[u8; 20],
    port: u16,
    host: &Name,
    addresses: &[IpAddr],
    ttl: u32,
) -> Message {
    let instance = instance_name(peer_id);
    let mut additionals = Vec::new();
    for address in addresses {
        additionals.push(match address {
            IpAddr::V4(address) => Record::a(host.clone(), *address, ttl).flushed(),
            IpAddr::V6(address) => Record::aaaa(host.clone(), *address, ttl).flushed(),
        });
    }
    Message {
        id: 0,
        flags: super::message::RESPONSE_FLAGS,
        questions: Vec::new(),
        answers: vec![
            Record::ptr(service_name(), instance.clone(), ttl),
            Record::ptr(subtype_name(info_hash), instance.clone(), ttl),
            Record::srv(instance.clone(), port, host.clone(), ttl).flushed(),
            Record::txt(instance, vec![b"txtvers=1".to_vec()], ttl).flushed(),
        ],
        authorities: Vec::new(),
        additionals,
    }
}

/// Apply the socket options every mDNS socket needs.
fn configure(socket: &UdpSocket) -> io::Result<()> {
    socket.set_read_timeout(Some(READ_TIMEOUT))
}

/// Addresses to announce for an interface.
fn local_addresses(interface: IpAddr) -> Vec<IpAddr> {
    if !interface.is_unspecified() {
        return vec![interface];
    }
    probe_local_address().into_iter().collect()
}

/// Pick the IPv4 address the routing table would use, without sending a
/// packet: a connected UDP socket only resolves a route.
fn probe_local_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_unspecified()).then_some(address)
}

/// Whether an error is just the receive timeout firing.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}
