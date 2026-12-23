//! Datagram transport for a connection: a private socket or the listener's.

use super::POLL;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};

/// Connection id to inbound datagram queue for one accepted connection.
pub(super) type Registry = Arc<Mutex<HashMap<u16, SyncSender<Vec<u8>>>>>;

/// Where a driver reads datagrams from and sends them to.
pub(super) enum Transport {
    /// An outgoing connection owns a connected UDP socket.
    Connected(UdpSocket),
    /// An accepted connection shares the listener's socket. The
    /// demultiplexer forwards this connection's datagrams over `inbound`.
    Shared {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        inbound: Receiver<Vec<u8>>,
        registry: Registry,
    },
}

impl Transport {
    /// Read one datagram, from the connected socket or the demultiplexer.
    pub(super) fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Connected(socket) => socket.recv(buffer),
            Transport::Shared { inbound, .. } => match inbound.recv_timeout(POLL) {
                Ok(datagram) => {
                    let length = datagram.len().min(buffer.len());
                    buffer[..length].copy_from_slice(&datagram[..length]);
                    Ok(length)
                }
                Err(RecvTimeoutError::Timeout) => {
                    Err(io::Error::new(io::ErrorKind::WouldBlock, "no datagram"))
                }
                Err(RecvTimeoutError::Disconnected) => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "listener stopped",
                )),
            },
        }
    }

    /// Send one datagram, through the connected socket or the shared one.
    pub(super) fn send(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Transport::Connected(socket) => socket.send(bytes).map(|_| ()),
            Transport::Shared { socket, peer, .. } => socket.send_to(bytes, *peer).map(|_| ()),
        }
    }

    /// Send one datagram to an arbitrary endpoint from this connection's own
    /// socket, keeping the local port (and therefore the NAT mapping) intact.
    ///
    /// Holepunch probes need exactly this: the endpoint advertised to the
    /// peer is the one mapped for this socket, so a fresh socket would punch
    /// a different mapping than the one the peer is told about.
    pub(super) fn send_to(&self, bytes: &[u8], target: SocketAddr) -> io::Result<()> {
        match self {
            Transport::Connected(socket) => socket.send_to(bytes, target).map(|_| ()),
            Transport::Shared { socket, .. } => socket.send_to(bytes, target).map(|_| ()),
        }
    }

    /// Drop this connection from the listener's routing table.
    pub(super) fn unregister(&self, recv_id: u16) {
        if let Transport::Shared { registry, .. } = self {
            if let Ok(mut registry) = registry.lock() {
                registry.remove(&recv_id);
            }
        }
    }
}
