use super::*;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

#[test]
fn peer_ids_are_twenty_bytes_and_random() {
    let first = generate_peer_id();
    let second = generate_peer_id();
    assert_eq!(first.len(), 20);
    assert_eq!(&first[..8], b"-RB0100-");
    assert_ne!(first, second);
    assert!(first[8..].iter().all(|byte| byte.is_ascii_alphanumeric()));
}

#[test]
fn v2_handshake_roundtrips_through_a_fake_peer() {
    use std::net::TcpListener;
    use std::thread;

    let full = [0x5au8; 32];
    let truncated = handshake::truncate_sha256(&full);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        // The client tries MSE first; drop those connections and answer
        // the first plaintext BitTorrent handshake.
        loop {
            let (mut socket, _) = listener.accept().unwrap();
            let mut header = [0u8; 20];
            let mut read = 0;
            while read < header.len() {
                match socket.peek(&mut header[read..]) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => read += count,
                }
            }
            if read == header.len() && header[0] == 19 && &header[1..] == handshake::PROTOCOL {
                let received = handshake::read_v2(&mut socket, &full).unwrap();
                assert_eq!(received.info_hash, truncated);
                assert!(received.supports_v2());
                handshake::write_v2(&mut socket, &full, &[b'S'; 20], true, false).unwrap();
                return;
            }
        }
    });
    let (_, received) =
        connect_with_handshake_v2(address, &full, &[b'C'; 20], Duration::from_secs(5)).unwrap();
    assert_eq!(received.peer_id, [b'S'; 20]);
    assert!(received.supports_v2());
    assert!(received.matches_v2(&full));
    server.join().unwrap();
}

/// A fake attempt result: a plain stream plus a handshake with `peer_id`.
fn fake_pair(address: SocketAddr, peer_id: [u8; 20]) -> (PeerStream, handshake::Handshake) {
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    (
        PeerStream::Plain(stream),
        handshake::Handshake {
            reserved: [0u8; 8],
            info_hash: [0u8; 20],
            peer_id,
        },
    )
}

/// A fast attempt must win the race while the slow attempt is still running,
/// and the loser's connection must be closed rather than left half-open.
#[test]
fn race_prefers_the_fast_attempt() {
    use std::io::Read as _;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        // The fast attempt connects first, the slow one after its delay.
        let (_fast, _) = listener.accept().unwrap();
        let (mut slow, _) = listener.accept().unwrap();
        slow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            slow.read(&mut byte).unwrap(),
            0,
            "the losing attempt's connection must be closed"
        );
    });

    let attempts: Vec<(&'static str, Attempt)> = vec![
        (
            "slow",
            Box::new(move || {
                thread::sleep(Duration::from_millis(600));
                Ok(fake_pair(address, [2u8; 20]))
            }),
        ),
        ("fast", Box::new(move || Ok(fake_pair(address, [1u8; 20])))),
    ];
    let started = Instant::now();
    let result = race_attempts(started + Duration::from_secs(5), attempts);
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "the winner must not wait for the slow attempt"
    );
    assert_eq!(result.unwrap().unwrap().1.peer_id, [1u8; 20]);
    server.join().unwrap();
}

/// When every attempt fails the race reports an error instead of hanging
/// until the deadline.
#[test]
fn race_reports_an_error_when_every_attempt_fails() {
    let attempts: Vec<(&'static str, Attempt)> = vec![
        (
            "one",
            Box::new(|| {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "first attempt failed",
                ))
            }),
        ),
        (
            "two",
            Box::new(|| {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "second attempt failed",
                ))
            }),
        ),
    ];
    let started = Instant::now();
    let result = race_attempts(started + Duration::from_secs(5), attempts);
    assert!(matches!(result, Some(Err(_))));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a failed race must end with the attempts, not with the deadline"
    );
}

/// An already-expired deadline fails the race without waiting for attempts.
#[test]
fn race_fails_at_once_when_the_deadline_has_passed() {
    let attempts: Vec<(&'static str, Attempt)> = vec![(
        "stalled",
        Box::new(|| {
            thread::sleep(Duration::from_millis(200));
            Err(io::Error::new(io::ErrorKind::TimedOut, "stalled"))
        }),
    )];
    let result = race_attempts(Instant::now() - Duration::from_secs(1), attempts);
    let Some(Err(error)) = result else {
        panic!("an expired deadline must fail the race");
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// A minimal uTP endpoint for loopback tests.
///
/// It answers a SYN with STATE, acknowledges every DATA packet and, if
/// `payload` is given, delivers it once as a DATA packet before going
/// quiet. It stops on a FIN or when `stop` is set.
fn fake_utp_peer(
    payload: Option<Vec<u8>>,
    stop: Arc<AtomicBool>,
) -> (SocketAddr, thread::JoinHandle<()>) {
    use crate::peer::utp::{Packet, PacketType};

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
        let mut buffer = [0u8; 2048];
        let mut payload = payload;
        while !stop.load(Ordering::Relaxed) {
            let Ok((size, from)) = socket.recv_from(&mut buffer) else {
                continue;
            };
            let Some(packet) = Packet::decode(&buffer[..size]) else {
                continue;
            };
            match packet.kind {
                PacketType::Syn => {
                    let state = Packet {
                        kind: PacketType::State,
                        connection_id: packet.connection_id,
                        timestamp: 0,
                        timestamp_difference: 0,
                        window: 64 * 1024,
                        seq: 7,
                        ack: packet.seq,
                        sack: None,
                        payload: Vec::new(),
                    };
                    let _ = socket.send_to(&state.encode(), from);
                }
                PacketType::Data => {
                    // Replies carry the connection id the SYN announced.
                    let id = packet.connection_id.wrapping_sub(1);
                    let ack = Packet {
                        kind: PacketType::State,
                        connection_id: id,
                        timestamp: 0,
                        timestamp_difference: 0,
                        window: 64 * 1024,
                        seq: 7,
                        ack: packet.seq,
                        sack: None,
                        payload: Vec::new(),
                    };
                    let _ = socket.send_to(&ack.encode(), from);
                    if let Some(bytes) = payload.take() {
                        let data = Packet {
                            kind: PacketType::Data,
                            connection_id: id,
                            timestamp: 0,
                            timestamp_difference: 0,
                            window: 64 * 1024,
                            seq: 7,
                            ack: packet.seq,
                            sack: None,
                            payload: bytes,
                        };
                        let _ = socket.send_to(&data.encode(), from);
                    }
                }
                PacketType::Fin => break,
                _ => {}
            }
        }
    });
    (address, handle)
}

/// The handshake exchange after the uTP SYN must be bounded by the attempt
/// budget: a peer that connects but never completes the handshake cannot
/// hold the attempt (and its socket) until the driver's idle timeout.
#[test]
fn utp_handshake_exchange_is_bounded_by_the_attempt_budget() {
    let stop = Arc::new(AtomicBool::new(false));
    let (address, peer) = fake_utp_peer(None, Arc::clone(&stop));
    let started = Instant::now();
    let result = connect_utp(
        address,
        &[0u8; 20],
        None,
        &[b'C'; 20],
        Duration::from_secs(1),
    );
    assert!(result.is_err(), "a silent peer must fail the handshake");
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("a silent peer must fail the handshake"),
    };
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
        "the failure must be a timeout, not a hang"
    );
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "the uTP attempt must end within its budget"
    );
    stop.store(true, Ordering::Relaxed);
    peer.join().unwrap();
}

/// A read timeout set on a [`PeerStream`] reaches a uTP stream too, so the
/// exchange timeouts callers apply also protect uTP-only peers.
#[test]
fn peer_stream_read_timeout_reaches_utp() {
    use std::io::Read as _;

    let info_hash = [4u8; 20];
    let mut reply = Vec::new();
    handshake::write(&mut reply, &info_hash, &[b'S'; 20], true, false).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (address, peer) = fake_utp_peer(Some(reply), Arc::clone(&stop));

    let (mut stream, received) = connect_utp(
        address,
        &info_hash,
        None,
        &[b'C'; 20],
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(received.peer_id, [b'S'; 20]);

    // The fake peer goes quiet after its handshake: the timeout set through
    // PeerStream must apply to the uTP read instead of blocking forever.
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let started = Instant::now();
    let error = stream.read(&mut [0u8; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(started.elapsed() < Duration::from_secs(2));
    stop.store(true, Ordering::Relaxed);
    peer.join().unwrap();
}
