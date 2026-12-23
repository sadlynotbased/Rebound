//! Per-connection driver: handshake state, reliability and congestion control.

use super::congestion::Congestion;
use super::packet::{Packet, PacketType, MTU};
use super::seq::seq_before;
use super::transport::{Registry, Transport};
use super::{micros, Command, MAX_PUNCH_PROBES, OUTGOING_QUEUE, RECEIVE_WINDOW};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Maximum time without any packet before the connection is abandoned.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum out-of-order sequence numbers kept per connection.
const MAX_REORDERED: usize = 1024;

pub(super) enum Incoming {
    Data(Vec<u8>),
    Closed,
}

struct Unacked {
    data: Vec<u8>,
    sent_at: Instant,
    retransmits: u32,
}

pub(super) struct Driver {
    transport: Transport,
    send_id: u16,
    recv_id: u16,
    seq: u16,
    ack: u16,
    in_order: Option<u16>,
    last_ack: u16,
    last_ack_sent: u16,
    duplicate_acks: u32,
    unacked: BTreeMap<u16, Unacked>,
    cur_window: u32,
    peer_window: u32,
    congestion: Congestion,
    srtt: f64,
    rtt_var: f64,
    timeout_ms: f64,
    has_rtt: bool,
    reply_micro: u32,
    queue: VecDeque<Vec<u8>>,
    current: Vec<u8>,
    outgoing: Receiver<Vec<u8>>,
    commands: Receiver<Command>,
    incoming: SyncSender<Incoming>,
    received: BTreeMap<u16, Vec<u8>>,
    buffered: usize,
    last_packet: Instant,
    shutdown: Arc<AtomicBool>,
    eof: bool,
}

impl Driver {
    /// Driver for an outgoing connection over its own connected socket.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn connected(
        socket: UdpSocket,
        send_id: u16,
        recv_id: u16,
        peer_seq: u16,
        peer_window: u32,
        outgoing: Receiver<Vec<u8>>,
        commands: Receiver<Command>,
        incoming: SyncSender<Incoming>,
    ) -> Self {
        let mut driver = Self::new(
            Transport::Connected(socket),
            send_id,
            recv_id,
            // A pure STATE does not consume a sequence number, so the peer's
            // last confirmed sequence is one before it. Verified against
            // libtorrent.
            peer_seq.wrapping_sub(1),
            peer_window,
            outgoing,
            commands,
            incoming,
        );
        // The first data packet is the baseline for this direction: since a
        // STATE does not consume a sequence number, it may reuse the STATE's
        // sequence number.
        driver.in_order = None;
        driver
    }

    /// Driver for an accepted connection sharing the listener's socket.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn shared(
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        inbound: Receiver<Vec<u8>>,
        registry: Registry,
        send_id: u16,
        recv_id: u16,
        peer_seq: u16,
        peer_window: u32,
        outgoing: Receiver<Vec<u8>>,
        commands: Receiver<Command>,
        incoming: SyncSender<Incoming>,
    ) -> Self {
        Self::new(
            Transport::Shared {
                socket,
                peer,
                inbound,
                registry,
            },
            send_id,
            recv_id,
            peer_seq,
            peer_window,
            outgoing,
            commands,
            incoming,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        transport: Transport,
        send_id: u16,
        recv_id: u16,
        initial_ack: u16,
        peer_window: u32,
        outgoing: Receiver<Vec<u8>>,
        commands: Receiver<Command>,
        incoming: SyncSender<Incoming>,
    ) -> Self {
        Driver {
            transport,
            send_id,
            recv_id,
            seq: 2,
            ack: initial_ack,
            // The peer's first data packet follows the sequence it has
            // already consumed. Treating the first packet seen as in order
            // would accept a gap after a lost packet and ack past it.
            in_order: Some(initial_ack.wrapping_add(1)),
            last_ack: initial_ack,
            last_ack_sent: initial_ack,
            duplicate_acks: 0,
            unacked: BTreeMap::new(),
            cur_window: 0,
            peer_window,
            congestion: Congestion::new(),
            srtt: 0.0,
            rtt_var: 0.0,
            timeout_ms: 1000.0,
            has_rtt: false,
            reply_micro: 0,
            queue: VecDeque::new(),
            current: Vec::new(),
            outgoing,
            commands,
            incoming,
            received: BTreeMap::new(),
            buffered: 0,
            last_packet: Instant::now(),
            shutdown: Arc::new(AtomicBool::new(false)),
            eof: false,
        }
    }

    /// Handle the stream uses to ask the driver to stop.
    pub(super) fn shutdown(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub(super) fn run(mut self) {
        let mut buffer = [0u8; 65536];
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                let _ = self.send_packet(PacketType::Fin, &[], true);
                break;
            }
            match self.transport.recv(&mut buffer) {
                Ok(size) => {
                    if let Some(packet) = Packet::decode(&buffer[..size]) {
                        if packet.connection_id == self.recv_id {
                            self.handle(packet);
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => break,
            }

            self.service_commands();
            self.pull_outgoing();
            self.send_pending();
            self.check_timeouts();

            if self.eof || self.last_packet.elapsed() > IDLE_TIMEOUT {
                break;
            }
        }
        self.transport.unregister(self.recv_id);
        let _ = self.incoming.try_send(Incoming::Closed);
    }

    /// Run requests queued by the stream or writer, never blocking the loop.
    fn service_commands(&mut self) {
        while let Ok(command) = self.commands.try_recv() {
            match command {
                Command::Punch {
                    target,
                    probes,
                    reply,
                } => {
                    let sent = self.send_punch_probes(target, probes);
                    let _ = reply.try_send(sent);
                }
            }
        }
    }

    /// Send uTP SYN probes to `target` from this connection's own socket.
    ///
    /// A SYN makes a uTP endpoint answer with STATE, which opens the NAT
    /// mapping on both sides. The probes use a fresh connection id, so the
    /// peer treats them as a new connection attempt, and the count is capped
    /// here as well as in the stream API.
    ///
    /// Replies from `target` are not observed: an outgoing connection's
    /// socket is connected to its peer, so the kernel drops datagrams from
    /// anyone else. That is fine for punching, which only needs the mapping
    /// opened, not a confirmed round trip.
    fn send_punch_probes(&self, target: SocketAddr, probes: u32) -> u32 {
        if target.port() == 0 || target.ip().is_unspecified() {
            return 0;
        }
        let probe = Packet {
            kind: PacketType::Syn,
            connection_id: crate::util::random_u32() as u16,
            timestamp: micros(),
            timestamp_difference: 0,
            window: 0,
            seq: 1,
            ack: 0,
            sack: None,
            payload: Vec::new(),
        }
        .encode();
        let mut sent = 0;
        for _ in 0..probes.min(MAX_PUNCH_PROBES) {
            if self.transport.send_to(&probe, target).is_err() {
                break;
            }
            sent += 1;
        }
        sent
    }

    fn pull_outgoing(&mut self) {
        while self.queue.len() < OUTGOING_QUEUE {
            match self.outgoing.try_recv() {
                Ok(chunk) => {
                    if !chunk.is_empty() {
                        self.queue.push_back(chunk);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.shutdown.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    }

    fn receive_window(&self) -> u32 {
        (RECEIVE_WINDOW as usize).saturating_sub(self.buffered) as u32
    }

    fn send_packet(&mut self, kind: PacketType, payload: &[u8], advance: bool) -> io::Result<()> {
        let packet = Packet {
            kind,
            connection_id: self.send_id,
            timestamp: micros(),
            timestamp_difference: self.reply_micro,
            window: self.receive_window(),
            seq: self.seq,
            ack: self.ack,
            sack: None,
            payload: payload.to_vec(),
        };
        self.transport.send(&packet.encode())?;
        if advance {
            self.seq = self.seq.wrapping_add(1);
        }
        self.last_ack_sent = self.ack;
        self.last_packet = Instant::now();
        Ok(())
    }

    fn send_data(&mut self, seq: u16, payload: &[u8]) -> io::Result<()> {
        let packet = Packet {
            kind: PacketType::Data,
            connection_id: self.send_id,
            timestamp: micros(),
            timestamp_difference: self.reply_micro,
            window: self.receive_window(),
            seq,
            ack: self.ack,
            sack: None,
            payload: payload.to_vec(),
        };
        self.transport.send(&packet.encode())?;
        self.last_ack_sent = self.ack;
        self.last_packet = Instant::now();
        Ok(())
    }

    fn send_pending(&mut self) {
        loop {
            if self.current.is_empty() {
                match self.queue.pop_front() {
                    Some(chunk) => self.current = chunk,
                    None => break,
                }
            }
            let window = self.congestion.cwnd().min(self.peer_window).max(MTU as u32);
            let allowed = window.saturating_sub(self.cur_window);
            if (allowed as usize) < 150 {
                break;
            }
            let size = self.current.len().min(MTU).min(allowed as usize);
            if size == 0 {
                break;
            }
            let payload: Vec<u8> = self.current.drain(..size).collect();
            let seq = self.seq;
            if self.send_data(seq, &payload).is_err() {
                break;
            }
            self.seq = self.seq.wrapping_add(1);
            self.unacked.insert(
                seq,
                Unacked {
                    data: payload,
                    sent_at: Instant::now(),
                    retransmits: 0,
                },
            );
            self.cur_window += size as u32;
        }
    }

    fn handle(&mut self, packet: Packet) {
        let now = Instant::now();
        self.last_packet = now;

        // One-way delay sample, fed back to the peer in our timestamps and
        // used to steer the congestion window.
        let delay = micros().wrapping_sub(packet.timestamp);
        self.reply_micro = delay;
        self.congestion.observe_delay(now, delay);
        if packet.window > 0 {
            self.peer_window = packet.window;
        }

        let mut duplicate = false;
        match packet.kind {
            PacketType::State => self.handle_ack(packet.ack),
            PacketType::Data => {
                self.handle_ack(packet.ack);
                duplicate = self.handle_payload(packet.seq, packet.payload);
            }
            PacketType::Fin => {
                self.handle_ack(packet.ack);
                duplicate = self.handle_payload(packet.seq, Vec::new());
            }
            PacketType::Reset => self.eof = true,
            PacketType::Syn => {}
        }

        if duplicate || self.ack != self.last_ack_sent {
            let _ = self.send_packet(PacketType::State, &[], false);
        }
    }

    /// Queue data for the reader without ever blocking the driver.
    fn deliver(&mut self, message: Incoming) {
        if self.incoming.try_send(message).is_err() {
            // The reader is gone or too slow: close instead of buffering
            // without bound or deadlocking on a full channel.
            self.eof = true;
        }
    }

    /// Returns true when the packet was a duplicate or arrived out of order
    /// (the peer wants a duplicate ACK for loss detection).
    fn handle_payload(&mut self, seq: u16, payload: Vec<u8>) -> bool {
        let next = match self.in_order {
            Some(expected) => {
                if seq_before(seq, expected) {
                    return true;
                }
                expected
            }
            None => seq,
        };
        // Never buffer beyond the advertised window or the reorder limit.
        if self.received.contains_key(&seq)
            || self.received.len() >= MAX_REORDERED
            || self.buffered + payload.len() > RECEIVE_WINDOW as usize
        {
            return true;
        }
        let out_of_order = seq != next;
        self.buffered += payload.len();
        self.received.insert(seq, payload);

        let mut cursor = next;
        while let Some(data) = self.received.remove(&cursor) {
            self.buffered = self.buffered.saturating_sub(data.len());
            self.ack = cursor;
            cursor = cursor.wrapping_add(1);
            if data.is_empty() {
                self.deliver(Incoming::Closed);
                self.eof = true;
            } else {
                self.deliver(Incoming::Data(data));
            }
        }
        self.in_order = Some(cursor);
        out_of_order
    }

    fn handle_ack(&mut self, ack: u16) {
        if ack == self.last_ack {
            self.duplicate_acks += 1;
            if self.duplicate_acks == 3 {
                self.retransmit_oldest();
            }
            return;
        }
        self.last_ack = ack;
        self.duplicate_acks = 0;
        while let Some((&seq, _)) = self.unacked.first_key_value() {
            if seq_before(ack, seq) {
                break;
            }
            let packet = self.unacked.remove(&seq).unwrap();
            self.cur_window = self.cur_window.saturating_sub(packet.data.len() as u32);
            self.on_packet_acked(&packet);
        }
    }

    fn on_packet_acked(&mut self, packet: &Unacked) {
        let rtt = packet.sent_at.elapsed().as_secs_f64() * 1000.0;
        if packet.retransmits == 0 {
            if !self.has_rtt {
                self.srtt = rtt;
                self.rtt_var = rtt / 2.0;
                self.has_rtt = true;
            } else {
                let delta = self.srtt - rtt;
                self.rtt_var += (delta.abs() - self.rtt_var) / 4.0;
                self.srtt += (rtt - self.srtt) / 8.0;
            }
            self.timeout_ms = (self.srtt + self.rtt_var * 4.0).max(500.0);
        }

        // Delay-based window adjustment (LEDBAT).
        self.congestion
            .on_ack(packet.data.len() as u32, self.cur_window);
    }

    fn retransmit_oldest(&mut self) {
        let Some((&seq, packet)) = self.unacked.iter().next() else {
            return;
        };
        if packet.retransmits >= 8 {
            self.eof = true;
            return;
        }
        let data = packet.data.clone();
        if self.send_data(seq, &data).is_ok() {
            if let Some(packet) = self.unacked.get_mut(&seq) {
                packet.sent_at = Instant::now();
                packet.retransmits += 1;
            }
        }
        self.congestion.on_loss();
    }

    fn check_timeouts(&mut self) {
        let Some((&seq, packet)) = self.unacked.iter().next() else {
            return;
        };
        if packet.sent_at.elapsed().as_secs_f64() * 1000.0 < self.timeout_ms {
            return;
        }
        if packet.retransmits >= 8 {
            self.eof = true;
            return;
        }
        let data = packet.data.clone();
        if self.send_data(seq, &data).is_ok() {
            if let Some(packet) = self.unacked.get_mut(&seq) {
                packet.sent_at = Instant::now();
                packet.retransmits += 1;
            }
        }
        self.timeout_ms = (self.timeout_ms * 2.0).min(60_000.0);
        self.congestion.on_loss();
    }
}
