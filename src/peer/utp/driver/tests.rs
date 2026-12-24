//! Driver-level regression tests.
//!
//! This is a child module of `driver`, so it may inspect the private
//! reliability, window and handshake state directly.

use super::*;
use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::Mutex;
use std::thread;

/// A driver over a socket connected to itself, so sent packets can be read
/// back without any peer.
fn connected_driver(
    peer_seq: u16,
) -> (
    Driver,
    UdpSocket,
    mpsc::Receiver<Incoming>,
    Arc<AtomicUsize>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(socket.local_addr().unwrap()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let reader = socket.try_clone().unwrap();
    let (_out_tx, out_rx) = mpsc::sync_channel(16);
    let (_cmd_tx, cmd_rx) = mpsc::sync_channel(4);
    let (inc_tx, inc_rx) = mpsc::channel();
    let delivered = Arc::new(AtomicUsize::new(0));
    let driver = Driver::connected(
        socket,
        10,
        20,
        peer_seq,
        RECEIVE_WINDOW,
        out_rx,
        cmd_rx,
        inc_tx,
        Arc::clone(&delivered),
    );
    (driver, reader, inc_rx, delivered)
}

fn shared_driver() -> Driver {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let (_in_tx, in_rx) = mpsc::sync_channel(8);
    let registry: Registry = Arc::new(Mutex::new(HashMap::new()));
    let (_out_tx, out_rx) = mpsc::sync_channel(8);
    let (_cmd_tx, cmd_rx) = mpsc::sync_channel(4);
    let (inc_tx, _inc_rx) = mpsc::channel();
    Driver::shared(
        socket,
        "127.0.0.1:9".parse().unwrap(),
        in_rx,
        registry,
        10,
        20,
        1,
        RECEIVE_WINDOW,
        out_rx,
        cmd_rx,
        inc_tx,
        Arc::new(AtomicUsize::new(0)),
    )
}

fn state(window: u32, ack: u16) -> Packet {
    Packet {
        kind: PacketType::State,
        connection_id: 20,
        timestamp: micros(),
        timestamp_difference: 0,
        window,
        seq: 100,
        ack,
        sack: None,
        payload: Vec::new(),
    }
}

/// The handshake STATE does not consume a sequence number, so the accepted
/// side's first DATA must reuse the STATE's sequence (1).
#[test]
fn accepted_side_starts_data_at_the_handshake_state_sequence() {
    let driver = shared_driver();
    assert_eq!(driver.seq, 1);
    // The SYN consumed sequence 1, so the peer's first DATA is 2.
    assert_eq!(driver.in_order, Some(2));
}

/// The connecting side knows the peer's first DATA is at the STATE's
/// sequence; it must not accept an arbitrary first packet as the baseline.
#[test]
fn connecting_side_expects_first_data_at_the_state_sequence() {
    let (mut driver, _, incoming, _) = connected_driver(100);
    assert_eq!(driver.in_order, Some(100));

    // A later packet arriving first is a gap, not a new baseline.
    assert!(driver.handle_payload(101, vec![0xbb]));
    assert_eq!(driver.ack, 99);
    assert!(incoming.try_recv().is_err());

    // The missing packet restores order and releases the buffered one.
    assert!(!driver.handle_payload(100, vec![0xaa]));
    assert_eq!(driver.ack, 101);
    assert_eq!(incoming.try_recv().unwrap().data(), &[0xaa][..]);
    assert_eq!(incoming.try_recv().unwrap().data(), &[0xbb][..]);
}

impl Incoming {
    fn data(&self) -> &[u8] {
        match self {
            Incoming::Data(data) => data,
            Incoming::Closed => &[],
        }
    }
}

/// `unacked` is kept in send order, so a cumulative ACK after the 16-bit
/// wrap retires the packets that were actually sent first.
#[test]
fn ack_after_sequence_wrap_retires_in_send_order() {
    let (mut driver, _, _, _) = connected_driver(100);
    for seq in [65534u16, 65535, 0, 1] {
        driver.unacked.push_back(Unacked {
            seq,
            data: vec![0u8; 10],
            sent_at: Instant::now(),
            retransmits: 0,
        });
    }
    // The ACK immediately after the wrap, with the previous ACK at the end.
    driver.last_ack = 65535;
    driver.handle_ack(0);
    let remaining: Vec<u16> = driver.unacked.iter().map(|packet| packet.seq).collect();
    assert_eq!(remaining, vec![1]);
}

/// Retransmission after the wrap targets the oldest outstanding packet, not
/// the numerically smallest sequence number.
#[test]
fn retransmit_after_sequence_wrap_targets_the_oldest_packet() {
    let (mut driver, reader, _, _) = connected_driver(100);
    for seq in [65534u16, 65535, 0, 1] {
        driver.unacked.push_back(Unacked {
            seq,
            data: vec![0u8; 10],
            sent_at: Instant::now(),
            retransmits: 0,
        });
    }
    driver.retransmit_oldest();
    let mut buffer = [0u8; 2048];
    let size = reader.recv(&mut buffer).unwrap();
    let packet = Packet::decode(&buffer[..size]).unwrap();
    assert_eq!(packet.seq, 65534);
}

/// A zero receive window from the peer is a real value: no new data may be
/// sent until the peer reopens it, regardless of our congestion window.
#[test]
fn zero_peer_window_stops_sending() {
    let (mut driver, _, _, _) = connected_driver(100);
    driver.queue.push_back(vec![0xab; 2 * MTU]);

    driver.handle(state(0, 99));
    assert_eq!(driver.peer_window, 0);
    driver.send_pending();
    assert!(driver.unacked.is_empty());

    driver.handle(state(RECEIVE_WINDOW, 99));
    driver.send_pending();
    assert!(!driver.unacked.is_empty());
}

/// Data queued to a slow application still occupies the receive window, and
/// filling it applies backpressure instead of closing the connection.
#[test]
fn delivered_but_unread_data_counts_against_the_receive_window() {
    let (mut driver, _, _incoming, delivered) = connected_driver(100);
    let mut seq = driver.in_order.unwrap();
    let mut queued = 0usize;
    while queued + MTU <= RECEIVE_WINDOW as usize {
        assert!(!driver.handle_payload(seq, vec![0u8; MTU]));
        seq = seq.wrapping_add(1);
        queued += MTU;
    }
    assert!(
        !driver.eof,
        "a full delivery path must not close the connection"
    );
    assert_eq!(
        driver.receive_window(),
        (RECEIVE_WINDOW as usize - queued) as u32
    );

    // The window is full: further data is refused, not fatal.
    assert!(driver.handle_payload(seq, vec![0u8; MTU]));
    assert!(!driver.eof);

    // Reading from the application side frees the window again.
    delivered.fetch_sub(MTU, Ordering::Relaxed);
    assert_eq!(
        driver.receive_window(),
        (RECEIVE_WINDOW as usize - queued + MTU) as u32
    );
    assert!(!driver.handle_payload(seq, vec![0u8; MTU]));
}

/// Dropping the owner must deliver queued and unacknowledged data before the
/// FIN, not abandon it.
#[test]
fn shutdown_drains_queued_and_unacked_data_before_fin() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer.local_addr().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let local = UdpSocket::bind("127.0.0.1:0").unwrap();
    local.connect(peer_addr).unwrap();
    local
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();

    let (_out_tx, out_rx) = mpsc::sync_channel(4);
    let (_cmd_tx, cmd_rx) = mpsc::sync_channel(4);
    let (inc_tx, _inc_rx) = mpsc::channel();
    let mut driver = Driver::connected(
        local,
        10,
        20,
        100,
        64 * 1024,
        out_rx,
        cmd_rx,
        inc_tx,
        Arc::new(AtomicUsize::new(0)),
    );
    let total = 8 * MTU;
    driver.queue.push_back(vec![0x5a; total]);
    let shutdown = driver.shutdown();
    let handle = thread::spawn(move || driver.run());

    let peer = thread::spawn(move || {
        let mut buffer = [0u8; 2048];
        let mut received = Vec::new();
        let mut fin = false;
        while let Ok((size, from)) = peer.recv_from(&mut buffer) {
            let packet = Packet::decode(&buffer[..size]).unwrap();
            match packet.kind {
                PacketType::Data => {
                    received.extend_from_slice(&packet.payload);
                    // Keep it unacknowledged briefly so the drop happens
                    // while data is still in flight.
                    thread::sleep(Duration::from_millis(20));
                    let ack = Packet {
                        kind: PacketType::State,
                        connection_id: 20,
                        timestamp: micros(),
                        timestamp_difference: 0,
                        window: 64 * 1024,
                        seq: 100,
                        ack: packet.seq,
                        sack: None,
                        payload: Vec::new(),
                    };
                    peer.send_to(&ack.encode(), from).unwrap();
                }
                PacketType::Fin => {
                    fin = true;
                    break;
                }
                _ => {}
            }
        }
        (received, fin)
    });

    thread::sleep(Duration::from_millis(50));
    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    let (received, fin) = peer.join().unwrap();
    assert_eq!(received.len(), total, "data was abandoned on drop");
    assert!(fin, "FIN must follow the drained data");
}
