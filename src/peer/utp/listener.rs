//! UDP listener: accepts uTP connections and demultiplexes their datagrams.

use super::driver::Driver;
use super::packet::{Packet, PacketType};
use super::stream::UtpStream;
use super::transport::Registry;
use super::{micros, COMMAND_QUEUE, OUTGOING_QUEUE, POLL, RECEIVE_WINDOW};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;

/// Datagrams buffered per connection between the demultiplexer and its driver.
const INBOUND_QUEUE: usize = 64;
/// Connections a listener serves at once.
const MAX_CONNECTIONS: usize = 256;
/// Accepted streams waiting for the application to pick them up.
const ACCEPT_QUEUE: usize = 64;

/// Accepts incoming uTP connections on a single UDP port.
///
/// All accepted connections share the listener's socket; a demultiplexing
/// thread routes datagrams to them by connection id.
pub struct UtpListener {
    shutdown: Arc<AtomicBool>,
    accept: Receiver<UtpStream>,
    thread: Option<thread::JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl UtpListener {
    /// Bind a UDP socket and start accepting uTP connections on it.
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(address)?);
        socket.set_read_timeout(Some(POLL))?;
        let local_addr = socket.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let registry: Registry = Arc::new(Mutex::new(HashMap::new()));
        let (accept_tx, accept_rx) = mpsc::sync_channel(ACCEPT_QUEUE);
        let thread = {
            let socket = Arc::clone(&socket);
            let shutdown = Arc::clone(&shutdown);
            let registry = Arc::clone(&registry);
            thread::spawn(move || demultiplex(socket, registry, accept_tx, shutdown))
        };
        Ok(Self {
            shutdown,
            accept: accept_rx,
            thread: Some(thread),
            local_addr,
        })
    }

    /// Local address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Wait for the next incoming connection.
    pub fn accept(&self) -> io::Result<UtpStream> {
        self.accept
            .recv()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "uTP listener stopped"))
    }
}

impl Drop for UtpListener {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Own the listener socket and route datagrams to per-connection drivers.
fn demultiplex(
    socket: Arc<UdpSocket>,
    registry: Registry,
    accept: SyncSender<UtpStream>,
    shutdown: Arc<AtomicBool>,
) {
    let mut buffer = [0u8; 65536];
    while !shutdown.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) => {
                let datagram = &buffer[..size];
                let Some(packet) = Packet::decode(datagram) else {
                    continue;
                };
                if packet.kind == PacketType::Syn {
                    accept_syn(&socket, &registry, &accept, &packet, from);
                } else {
                    dispatch(&registry, &packet, datagram);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    // Dropping every inbound sender makes the remaining drivers stop.
    if let Ok(mut registry) = registry.lock() {
        registry.clear();
    }
}

/// Hand an already-established connection its datagram.
fn dispatch(registry: &Registry, packet: &Packet, datagram: &[u8]) {
    let Ok(registry) = registry.lock() else {
        return;
    };
    let Some(inbound) = registry.get(&packet.connection_id) else {
        return;
    };
    // A full queue means the driver is behind: drop the datagram and let uTP
    // retransmit it rather than blocking the whole listener.
    let _ = inbound.try_send(datagram.to_vec());
}

/// Complete the handshake for an incoming SYN and start its driver.
///
/// The initiating side puts its receive id in the SYN and expects our packets
/// to carry that same id, so we send with `syn.connection_id` and receive on
/// the next id (matching [`UtpStream::connect`]).
fn accept_syn(
    socket: &Arc<UdpSocket>,
    registry: &Registry,
    accept: &SyncSender<UtpStream>,
    syn: &Packet,
    from: SocketAddr,
) {
    let send_id = syn.connection_id;
    let recv_id = send_id.wrapping_add(1);

    {
        let Ok(registry) = registry.lock() else {
            return;
        };
        if registry.contains_key(&recv_id) {
            // Duplicate SYN for a live connection: repeat the handshake reply.
            drop(registry);
            let _ = send_state(socket, from, send_id, syn.seq, 1);
            return;
        }
        if registry.len() >= MAX_CONNECTIONS {
            return;
        }
    }

    let (inbound_tx, inbound_rx) = mpsc::sync_channel(INBOUND_QUEUE);
    {
        let Ok(mut registry) = registry.lock() else {
            return;
        };
        // Only the demultiplexing thread inserts, but check again so a
        // connection id can never be shared.
        if registry.len() >= MAX_CONNECTIONS || registry.contains_key(&recv_id) {
            return;
        }
        registry.insert(recv_id, inbound_tx);
    }

    // Reply before the driver exists: datagrams from the peer queue up in the
    // socket and are dispatched once the registry entry is in place.
    let _ = send_state(socket, from, send_id, syn.seq, 1);

    let (outgoing_tx, outgoing_rx) = mpsc::sync_channel(OUTGOING_QUEUE);
    let (commands_tx, commands_rx) = mpsc::sync_channel(COMMAND_QUEUE);
    let (delivery_tx, delivery_rx) = mpsc::channel();
    let delivered = Arc::new(AtomicUsize::new(0));
    let local_addr = socket.local_addr().unwrap_or(from);
    let driver = Driver::shared(
        Arc::clone(socket),
        from,
        inbound_rx,
        Arc::clone(registry),
        send_id,
        recv_id,
        syn.seq,
        syn.window,
        outgoing_rx,
        commands_rx,
        delivery_tx,
        Arc::clone(&delivered),
    );
    let shutdown = driver.shutdown();
    let abort = driver.abort_handle();
    let handle = thread::spawn(move || driver.run());
    let stream = UtpStream::new(
        delivery_rx,
        outgoing_tx,
        commands_tx,
        delivered,
        shutdown,
        abort,
        handle,
        from,
        local_addr,
    );
    // Dropping a stream nobody accepted stops its driver and frees the slot.
    let _ = accept.try_send(stream);
}

/// Send the handshake reply (ST_STATE) for a SYN.
fn send_state(
    socket: &UdpSocket,
    to: SocketAddr,
    connection_id: u16,
    ack: u16,
    seq: u16,
) -> io::Result<()> {
    let packet = Packet {
        kind: PacketType::State,
        connection_id,
        timestamp: micros(),
        timestamp_difference: 0,
        window: RECEIVE_WINDOW,
        seq,
        ack,
        sack: None,
        payload: Vec::new(),
    };
    socket.send_to(&packet.encode(), to).map(|_| ())
}
