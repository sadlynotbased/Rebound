//! mDNS transport and tracker discovery.

use super::{parse_trackers, service_name, Message, Tracker, TYPE_PTR};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

/// The IPv4 mDNS multicast group.
pub const MDNS_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// The IPv6 mDNS multicast group.
pub const MDNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

/// The port shared by mDNS queries and responses.
pub const MDNS_PORT: u16 = 5353;

/// A short receive timeout so callers can poll without blocking forever.
const READ_TIMEOUT: Duration = Duration::from_millis(250);

/// Upper bound on a single mDNS datagram.
const MAX_MESSAGE: usize = 9000;

/// Longest a discovery call may listen.
const MAX_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(60);

/// Most response messages a discovery call may process.
const MAX_DISCOVERY_MESSAGES: usize = 64;

/// A joined mDNS socket that can browse for local trackers.
pub struct LocalTracker {
    socket: UdpSocket,
    multicast: SocketAddr,
}

impl LocalTracker {
    /// Bind `0.0.0.0:5353` and join the IPv4 mDNS group on the default
    /// interface.
    pub fn bind() -> io::Result<Self> {
        Self::bind_on(Ipv4Addr::UNSPECIFIED)
    }

    /// Bind and join the IPv4 mDNS group on a specific interface address.
    ///
    /// Use `0.0.0.0` to let the operating system pick the default interface.
    /// Fails when port 5353 is taken (typically by a system mDNS daemon); the
    /// caller should then treat local tracker discovery as unavailable.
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
    pub(super) fn bind_ipv4(interface: Ipv4Addr, port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))?;
        socket.set_read_timeout(Some(READ_TIMEOUT))?;
        let _ = socket.set_multicast_loop_v4(true);
        let _ = socket.set_multicast_ttl_v4(255);
        socket.join_multicast_v4(&MDNS_IPV4, &interface)?;
        let port = socket.local_addr()?.port();
        Ok(Self {
            socket,
            multicast: SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4, port)),
        })
    }

    /// Bind the IPv6 socket on a given port.
    fn bind_ipv6_port(interface: u32, port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))?;
        socket.set_read_timeout(Some(READ_TIMEOUT))?;
        let _ = socket.set_multicast_loop_v6(true);
        socket.join_multicast_v6(&MDNS_IPV6, interface)?;
        let port = socket.local_addr()?.port();
        Ok(Self {
            socket,
            multicast: SocketAddr::V6(SocketAddrV6::new(MDNS_IPV6, port, 0, interface)),
        })
    }

    /// The local UDP address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send one PTR query for the local tracker service.
    pub fn query(&self) -> io::Result<()> {
        self.send(&Message::query(service_name(), TYPE_PTR))
    }

    /// Browse for local trackers until `timeout` expires.
    ///
    /// Sends one PTR query for the service type and collects every tracker in
    /// the responses. The timeout is capped at [`MAX_DISCOVERY_TIMEOUT`] and
    /// the number of processed messages at [`MAX_DISCOVERY_MESSAGES`].
    pub fn discover(&self, timeout: Duration) -> io::Result<Vec<Tracker>> {
        self.query()?;
        let timeout = timeout.min(MAX_DISCOVERY_TIMEOUT);
        let deadline = Instant::now().checked_add(timeout);
        let mut trackers = Vec::new();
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
                    for tracker in parse_trackers(&message, Some(from.ip())) {
                        if !trackers.contains(&tracker) {
                            trackers.push(tracker);
                        }
                    }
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
        Ok(trackers)
    }

    /// Send a message to the multicast group.
    pub(super) fn send(&self, message: &Message) -> io::Result<()> {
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
}

/// Whether an error is just the receive timeout firing.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}
