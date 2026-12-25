use super::*;

#[test]
fn crc32c_matches_the_reference_check_value() {
    // The standard CRC-32C check value for "123456789".
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0);
}

fn socket(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().expect("valid test address"), port)
}

#[test]
fn peer_priority_matches_the_bep_40_examples() {
    // The spec's first example hashes 624C14007BD50000 to ec2d7224.
    assert_eq!(
        peer_priority(socket("123.213.32.10", 6881), socket("98.76.54.32", 6882)),
        0xec2d_7224
    );
    // The second example hashes 7BD5200A7BD520EA to 99568189.
    assert_eq!(
        peer_priority(
            socket("123.213.32.10", 6881),
            socket("123.213.32.234", 6882)
        ),
        0x9956_8189
    );
}

#[test]
fn peer_priority_is_symmetric() {
    for (a, b) in [
        (socket("123.213.32.10", 1), socket("98.76.54.32", 2)),
        (socket("10.1.2.3", 3), socket("10.1.2.4", 4)),
        (socket("2001:db8:1:2::1", 5), socket("2001:db8:1:2::2", 6)),
        (socket("2001:db8:1:2::1", 5), socket("2001:db8:9:2::2", 6)),
        // Identical IPs fall back to the ports, which are also ordered.
        (socket("10.0.0.1", 1000), socket("10.0.0.1", 2000)),
    ] {
        assert_eq!(peer_priority(a, b), peer_priority(b, a), "{a} vs {b}");
    }
    // Distinct ports on the same IP produce distinct priorities.
    let one = peer_priority(socket("10.0.0.1", 1000), socket("10.0.0.1", 2000));
    let other = peer_priority(socket("10.0.0.1", 1000), socket("10.0.0.1", 3000));
    assert_ne!(one, other);
}

#[test]
fn duplicate_guard_keeps_the_higher_priority_connection() {
    let guard = DuplicateGuard::new();
    let peer = [7u8; 20];

    let first = guard.register(peer, 10).expect("first connection wins");
    assert!(first.is_active());
    // Equal or lower priority is rejected without touching the winner.
    assert!(guard.register(peer, 10).is_none());
    assert!(guard.register(peer, 5).is_none());
    assert!(first.is_active());

    let better = guard.register(peer, 20).expect("better connection wins");
    assert!(better.is_active());
    assert!(!first.is_active());

    // A superseded connection must not free the winner when it exits.
    guard.unregister(&first);
    assert!(better.is_active());
    assert!(guard.register(peer, 15).is_none());

    guard.unregister(&better);
    assert!(guard.register(peer, 15).is_some());
}

#[test]
fn duplicate_guard_tracks_peers_independently() {
    let guard = DuplicateGuard::new();
    let one = guard.register([1u8; 20], 1).expect("first peer");
    let two = guard.register([2u8; 20], 1).expect("second peer");
    assert!(one.is_active());
    assert!(two.is_active());
}

#[test]
fn rendezvous_plans_connect_messages() {
    use extension::HolepunchMessage;

    let initiator = socket("10.0.0.1", 6881);
    let target = socket("10.0.0.2", 51413);
    let (to_initiator, to_target) = plan_rendezvous(
        target,
        initiator,
        None,
        HolepunchTarget::Connected {
            supports_holepunch: true,
        },
    )
    .expect("a connected target is introduced");
    assert_eq!(to_initiator, HolepunchMessage::Connect { address: target });
    assert_eq!(to_target, HolepunchMessage::Connect { address: initiator });
}

#[test]
fn rendezvous_reports_spec_errors() {
    use extension::HolepunchError;

    let initiator = socket("10.0.0.1", 6881);
    let target = socket("10.0.0.2", 51413);
    assert_eq!(
        plan_rendezvous(target, initiator, None, HolepunchTarget::NotConnected),
        Err((target, HolepunchError::NotConnected))
    );
    assert_eq!(
        plan_rendezvous(
            target,
            initiator,
            None,
            HolepunchTarget::Connected {
                supports_holepunch: false
            }
        ),
        Err((target, HolepunchError::NoSupport))
    );
    assert_eq!(
        plan_rendezvous(
            target,
            initiator,
            Some(target),
            HolepunchTarget::Connected {
                supports_holepunch: true
            }
        ),
        Err((target, HolepunchError::NoSelf))
    );
    let invalid = socket("0.0.0.0", 0);
    assert_eq!(
        plan_rendezvous(invalid, initiator, None, HolepunchTarget::NotConnected),
        Err((invalid, HolepunchError::NoSuchPeer))
    );
}

/// Dialing is unthrottled: every entry whose retry backoff has expired is
/// handed out in one pass, so a burst of dials at start (and after a fresh
/// announce) shortens the time to full speed. Entries still backing off are
/// not handed out early.
#[test]
fn take_ready_hands_out_every_due_entry_for_the_dial_burst() {
    let mut state = PoolState {
        pending: Vec::new(),
        seen: BTreeSet::new(),
        connected: BTreeMap::new(),
        active: 0,
    };
    for index in 0..5u16 {
        PeerPool::push(&mut state, socket("10.0.0.1", 1000 + index));
    }
    let pool = PeerPool::new(&[], Duration::from_secs(10));
    let mut dialled = Vec::new();
    while let Some(entry) = pool.take_ready(&mut state) {
        dialled.push(entry.address);
    }
    // All five were ready (retry_at is due on arrival): a full burst.
    assert_eq!(dialled.len(), 5);
    // A failed dial goes back with an exponentially growing backoff, and the
    // supervisor waits exactly for it instead of polling.
    pool.worker_finished(socket("10.0.0.1", 1000), 1, false);
    let state = pool.state.lock().unwrap();
    let retry = state
        .pending
        .iter()
        .find(|entry| entry.address == socket("10.0.0.1", 1000))
        .unwrap();
    assert!(retry.retry_at > Instant::now());
    // The supervisor's wait ends when the backoff does: attempts = 2 at
    // base 10 s is a 40 s delay, and the wait is that minus clock skew only.
    let wait = pool.next_retry_in(&state).unwrap();
    assert!(wait > Duration::from_secs(39) && wait <= Duration::from_secs(40));
}

#[test]
fn udp_holepunch_detects_a_reply() {
    let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = responder.local_addr().unwrap();
    responder
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let handle = thread::spawn(move || {
        let mut buffer = [0u8; 64];
        let (_, from) = responder.recv_from(&mut buffer).unwrap();
        responder.send_to(b"pong", from).unwrap();
    });
    assert!(punch_udp(address, 2, Duration::from_millis(200)));
    handle.join().unwrap();
}

#[test]
fn udp_holepunch_gives_up_without_a_reply() {
    // Bind then drop the socket, so the address has no listener.
    let address = {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
    };
    assert!(!punch_udp(address, 1, Duration::from_millis(50)));
}

/// A uTP connection punches from its own socket, so the probes carry the
/// port the peer was told about instead of a fresh ephemeral one.
#[test]
fn utp_holepunch_probes_come_from_the_connection_socket() {
    let listener = utp::UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let client = utp::UtpStream::connect(listener.local_addr(), Duration::from_secs(5)).unwrap();
    let server = listener.accept().unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    target
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let target_addr = target.local_addr().unwrap();
    let local = client.local_addr();

    let pool = PeerPool::new(&[], Duration::from_millis(10));
    let stream = PeerStream::Utp(client);
    assert!(try_holepunch(target_addr, &pool, &stream));

    let mut buffer = [0u8; 2048];
    let (_, from) = target.recv_from(&mut buffer).unwrap();
    assert_eq!(from, local, "probe left from a different socket");
    assert!(pool.punched.lock().unwrap().contains(&target_addr));

    drop(server);
    drop(stream);
}

#[test]
fn holepunch_queue_reaches_a_registered_connection() {
    use extension::HolepunchMessage;

    let pool = PeerPool::new(&[], Duration::from_millis(10));
    let address = socket("10.0.0.1", 6881);
    let message = HolepunchMessage::Connect { address };
    assert_eq!(
        pool.holepunch_target(address),
        HolepunchTarget::NotConnected
    );
    assert!(!pool.queue_holepunch(address, message));

    let (sender, receiver) = std::sync::mpsc::channel();
    let token = pool.register_holepunch(address, sender);
    assert_eq!(
        pool.holepunch_target(address),
        HolepunchTarget::Connected {
            supports_holepunch: false
        }
    );
    pool.mark_holepunch_support(address, token);
    assert_eq!(
        pool.holepunch_target(address),
        HolepunchTarget::Connected {
            supports_holepunch: true
        }
    );
    assert!(pool.queue_holepunch(address, message));
    assert_eq!(receiver.try_recv().unwrap(), message);

    assert!(pool.note_punched(address));
    assert!(!pool.note_punched(address));
    let punched: Vec<SocketAddr> = pool.punched.lock().unwrap().iter().copied().collect();
    assert_eq!(punched, vec![address]);

    pool.unregister_holepunch(address, token);
    assert_eq!(
        pool.holepunch_target(address),
        HolepunchTarget::NotConnected
    );
}
