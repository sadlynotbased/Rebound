//! Outgoing uTP connection exposed as a byte stream.

use super::driver::{Driver, Incoming};
use super::packet::{Packet, PacketType};
use super::{
    micros, Command, COMMAND_QUEUE, MAX_PUNCH_PROBES, OUTGOING_QUEUE, POLL, PUNCH_TIMEOUT,
    RECEIVE_WINDOW,
};
use crate::util;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Coordinates the stream's writes with writes from cloned [`UtpWriter`]s.
///
/// The reader marks itself idle while it waits for incoming data. A cloned
/// writer may then put a whole message on the outgoing queue without
/// interleaving it with a message the stream is half-way through writing.
struct WriteGate {
    mutex: Mutex<()>,
    idle: AtomicBool,
}

impl WriteGate {
    fn new() -> Self {
        Self {
            mutex: Mutex::new(()),
            idle: AtomicBool::new(false),
        }
    }

    /// Take the write lock, recovering from a poisoned mutex.
    fn lock(&self) -> MutexGuard<'_, ()> {
        self.mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A uTP connection usable as a byte stream.
pub struct UtpStream {
    incoming: Receiver<Incoming>,
    outgoing: SyncSender<Vec<u8>>,
    commands: SyncSender<Command>,
    pending: Vec<u8>,
    pending_offset: usize,
    /// Bytes delivered by the driver but not yet read here, shared with the
    /// driver so they keep counting against the advertised receive window.
    delivered: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    abort: Arc<AtomicBool>,
    driver: Option<thread::JoinHandle<()>>,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    gate: Arc<WriteGate>,
    read_timeout: Mutex<Option<Duration>>,
}

/// A cloneable write half of a uTP connection.
///
/// Unlike the stream itself it can be used while the stream's reader is
/// blocked, so a message produced by another thread reaches the driver
/// promptly instead of waiting for the next inbound packet.
#[derive(Clone)]
pub struct UtpWriter {
    outgoing: SyncSender<Vec<u8>>,
    commands: SyncSender<Command>,
    gate: Arc<WriteGate>,
}

impl UtpWriter {
    /// Send bounded uTP SYN punch probes from the connection's own socket.
    ///
    /// Returns how many probes were sent. This is the holepunching primitive:
    /// the probes must leave from the local port the NAT has already mapped
    /// for this connection, so binding a fresh socket would punch a different
    /// mapping than the endpoint the peer was told about. `probes` is capped
    /// at 8; an unusable target sends nothing.
    pub fn punch(&self, target: SocketAddr, probes: u32) -> io::Result<u32> {
        punch(&self.commands, target, probes)
    }

    /// Whether the connection's reader is currently waiting for data.
    ///
    /// This is the same state [`write_if_idle`](Self::write_if_idle) checks,
    /// exposed so a caller can tell when a direct write has a chance to land.
    pub fn is_idle(&self) -> bool {
        self.gate.idle.load(Ordering::Relaxed)
    }

    /// Write a whole message if the connection's reader is idle.
    ///
    /// Returns `Ok(false)` without writing when the reader is busy or the
    /// driver's queue is full, letting the caller fall back to a queued path.
    /// Waiting for an idle reader keeps this write from interleaving with a
    /// message the stream is in the middle of writing.
    pub fn write_if_idle(&self, buffer: &[u8]) -> io::Result<bool> {
        if buffer.is_empty() {
            return Ok(true);
        }
        let _guard = self.gate.lock();
        if !self.gate.idle.load(Ordering::Relaxed) {
            return Ok(false);
        }
        match self.outgoing.try_send(buffer.to_vec()) {
            Ok(()) => Ok(true),
            Err(TrySendError::Full(_)) => Ok(false),
            Err(TrySendError::Disconnected(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "uTP connection closed",
            )),
        }
    }
}

impl Write for UtpWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let _guard = self.gate.lock();
        self.outgoing
            .send(buffer.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "uTP connection closed"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl UtpStream {
    /// Assemble a stream around a running driver.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        incoming: Receiver<Incoming>,
        outgoing: SyncSender<Vec<u8>>,
        commands: SyncSender<Command>,
        delivered: Arc<AtomicUsize>,
        shutdown: Arc<AtomicBool>,
        abort: Arc<AtomicBool>,
        driver: thread::JoinHandle<()>,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> Self {
        Self {
            incoming,
            outgoing,
            commands,
            pending: Vec::new(),
            pending_offset: 0,
            delivered,
            shutdown,
            abort,
            driver: Some(driver),
            peer_addr,
            local_addr,
            gate: Arc::new(WriteGate::new()),
            read_timeout: Mutex::new(None),
        }
    }

    /// Connect to a peer's uTP endpoint.
    pub fn connect(peer: SocketAddr, timeout: Duration) -> io::Result<Self> {
        let bind: SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(peer)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        let local_addr = socket.local_addr()?;

        let recv_id = util::random_u32() as u16;
        let send_id = recv_id.wrapping_add(1);
        let syn = Packet {
            kind: PacketType::Syn,
            connection_id: recv_id,
            timestamp: micros(),
            timestamp_difference: 0,
            window: RECEIVE_WINDOW,
            seq: 1,
            ack: 0,
            sack: None,
            payload: Vec::new(),
        };
        socket.send(&syn.encode())?;

        let mut buffer = [0u8; 2048];
        let deadline = Instant::now() + timeout;
        let peer_window = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "uTP handshake timed out",
                ));
            }
            socket.set_read_timeout(Some(remaining))?;
            let size = socket.recv(&mut buffer)?;
            let Some(packet) = Packet::decode(&buffer[..size]) else {
                continue;
            };
            if packet.connection_id == recv_id && packet.kind == PacketType::State {
                break (packet.seq, packet.window);
            }
        };
        let (peer_seq, peer_window) = peer_window;
        socket.set_read_timeout(Some(POLL))?;

        let (outgoing_tx, outgoing_rx) = mpsc::sync_channel(OUTGOING_QUEUE);
        let (commands_tx, commands_rx) = mpsc::sync_channel(COMMAND_QUEUE);
        let (incoming_tx, incoming_rx) = mpsc::channel();
        let delivered = Arc::new(AtomicUsize::new(0));
        let driver = Driver::connected(
            socket,
            send_id,
            recv_id,
            peer_seq,
            peer_window,
            outgoing_rx,
            commands_rx,
            incoming_tx,
            Arc::clone(&delivered),
        );
        let shutdown = driver.shutdown();
        let abort = driver.abort_handle();
        let handle = thread::spawn(move || driver.run());

        Ok(UtpStream::new(
            incoming_rx,
            outgoing_tx,
            commands_tx,
            delivered,
            shutdown,
            abort,
            handle,
            peer,
            local_addr,
        ))
    }

    /// Address of the peer at the other end.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Local address of the socket carrying this connection.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Send bounded uTP SYN punch probes from this connection's own socket.
    ///
    /// See [`UtpWriter::punch`].
    pub fn punch(&self, target: SocketAddr, probes: u32) -> io::Result<u32> {
        punch(&self.commands, target, probes)
    }

    /// A cloneable write half that works while this stream is reading.
    pub fn writer(&self) -> UtpWriter {
        UtpWriter {
            outgoing: self.outgoing.clone(),
            commands: self.commands.clone(),
            gate: Arc::clone(&self.gate),
        }
    }

    /// Set how long a blocking read waits before returning `WouldBlock`.
    ///
    /// The driver keeps running in the background; only the reader is woken,
    /// so a caller can periodically service work queued for this connection.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self
            .read_timeout
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = timeout;
        Ok(())
    }

    /// Close the connection without waiting for queued writes to drain.
    ///
    /// Normal drop semantics keep sending and retransmitting until the peer
    /// acknowledges everything, which can hold the socket and the driver
    /// thread for the idle timeout. A connection that is being discarded
    /// anyway — a raced connect attempt that lost, or a handshake that never
    /// completed — does not need that delivery guarantee, so [`Self::abort`]
    /// makes the next driver tick send a FIN and stop immediately.
    pub fn abort(&self) {
        self.abort.store(true, Ordering::Relaxed);
    }

    /// Current read timeout, copied out so the lock is not held while waiting.
    fn read_timeout(&self) -> Option<Duration> {
        *self
            .read_timeout
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Wait for the next incoming chunk, honouring the read timeout.
    ///
    /// The gate marks the reader idle for exactly as long as it waits, which
    /// is what makes a direct [`UtpWriter`] write safe.
    fn receive(&mut self) -> io::Result<Option<Incoming>> {
        let timeout = self.read_timeout();
        self.gate.idle.store(true, Ordering::Relaxed);
        let result = match timeout {
            Some(timeout) => match self.incoming.recv_timeout(timeout) {
                Ok(incoming) => Ok(Some(incoming)),
                Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "uTP read timed out",
                )),
                Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
            },
            None => Ok(self.incoming.recv().ok()),
        };
        self.gate.idle.store(false, Ordering::Relaxed);
        result
    }
}

impl Read for UtpStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pending_offset < self.pending.len() {
                let available = &self.pending[self.pending_offset..];
                let count = available.len().min(buffer.len());
                buffer[..count].copy_from_slice(&available[..count]);
                self.pending_offset += count;
                // The driver counts these bytes against the receive window
                // until they are consumed here.
                self.delivered.fetch_sub(count, Ordering::Relaxed);
                return Ok(count);
            }
            match self.receive()? {
                Some(Incoming::Data(data)) => {
                    self.pending = data;
                    self.pending_offset = 0;
                }
                Some(Incoming::Closed) | None => return Ok(0),
            }
        }
    }
}

impl Write for UtpStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let _guard = self.gate.lock();
        self.outgoing
            .send(buffer.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "uTP connection closed"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Ask a driver to punch towards `target`, bounded in probe count and wait.
fn punch(commands: &SyncSender<Command>, target: SocketAddr, probes: u32) -> io::Result<u32> {
    let probes = probes.min(MAX_PUNCH_PROBES);
    if probes == 0 || target.port() == 0 || target.ip().is_unspecified() {
        return Ok(0);
    }
    let (reply, answer) = mpsc::sync_channel(1);
    commands
        .send(Command::Punch {
            target,
            probes,
            reply,
        })
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "uTP connection closed"))?;
    // The driver polls every POLL, so this is bounded even if it is busy.
    answer
        .recv_timeout(PUNCH_TIMEOUT)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "uTP driver did not service punch"))
}

/// Dropping the stream asks its driver to stop.
///
/// Already-written data is not abandoned: the driver keeps sending and
/// retransmitting queued and unacknowledged packets until the peer has
/// acknowledged them, and only then sends FIN. The wait is bounded by the
/// connection's idle timeout, so an unresponsive peer cannot block `drop`
/// forever. Because this joins the driver thread, the stream must not be
/// dropped from a thread the driver is waiting on.
impl Drop for UtpStream {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.driver.take() {
            let _ = handle.join();
        }
    }
}
