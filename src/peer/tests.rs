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

