use super::*;

/// A complete single-piece torrent shared by an idle peer session.
fn idle_shared() -> (Arc<Shared>, PathBuf) {
    idle_shared_for([1; 20])
}

/// A rendezvous from A for B must reach B's idle session within a bound far
/// below the peer read timeout.
#[test]
fn rendezvous_reaches_an_idle_target_promptly() {
    let (shared, directory) = idle_shared();
    let pool = Arc::new(PeerPool::new(&[], Duration::from_millis(10)));
    let choke = Arc::new(ChokeManager::new());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();

    let shared_server = Arc::clone(&shared);
    let pool_server = Arc::clone(&pool);
    let choke_server = Arc::clone(&choke);
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        handshake::read(&mut socket, &[1; 20]).unwrap();
        handshake::write(&mut socket, &[1; 20], &[2; 20], true, true).unwrap();
        let mut stream = PeerStream::Plain(socket);
        let mut peer_has = None;
        choke_server.register(1);
        let _ = run_peer(
            &mut stream,
            &shared_server,
            &pool_server,
            &choke_server,
            1,
            target,
            &mut peer_has,
            true,
            true,
            true,
            None,
        );
    });

    let mut socket = std::net::TcpStream::connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();
    handshake::write(&mut socket, &[1; 20], &[3; 20], true, false).unwrap();
    handshake::read(&mut socket, &[1; 20]).unwrap();

    // Wait for the session's extension handshake, then advertise our own
    // ut_holepunch id so the session knows how to reach us.
    loop {
        if let wire::Message::Extended { id: 0, .. } =
            wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap()
        {
            break;
        }
    }
    let payload = bencode::encode_to_vec(&Value::dict([(
        "m",
        Value::dict([("ut_holepunch", Value::int(7))]),
    )]));
    wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while !matches!(
        pool.holepunch_target(target),
        HolepunchTarget::Connected {
            supports_holepunch: true
        }
    ) {
        assert!(Instant::now() < deadline, "peer never advertised holepunch");
        thread::sleep(Duration::from_millis(10));
    }

    // Peer A asks the session to introduce it to B; the session queues a
    // Connect for B's connection.
    let initiator = SocketAddr::from(([127, 0, 0, 1], 40_000));
    let (_, to_target) = plan_rendezvous(target, initiator, None, pool.holepunch_target(target))
        .expect("target is connected and supports holepunch");
    let queued_at = Instant::now();
    assert!(pool.queue_holepunch(target, to_target));

    // B's session is otherwise idle: it only wakes because of the queue.
    let mut delivered = None;
    while delivered.is_none() {
        if let wire::Message::Extended { id: 7, payload } =
            wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap()
        {
            if extension::decode_holepunch(&payload).ok()
                == Some(extension::HolepunchMessage::Connect { address: initiator })
            {
                delivered = Some(Instant::now());
            }
        }
    }
    let elapsed = delivered.unwrap().duration_since(queued_at);
    assert!(
        elapsed < Duration::from_secs(1),
        "Connect took {elapsed:?} to reach the target"
    );

    drop(socket);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(directory);
}

/// A rendezvous must reach an idle uTP target through its direct write half,
/// without waiting for the target's blocked read to return.
#[test]
fn rendezvous_reaches_an_idle_utp_target_promptly() {
    let pool = Arc::new(PeerPool::new(&[], Duration::from_millis(10)));

    let listener = utp::UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let target = listener.local_addr();
    let mut client = utp::UtpStream::connect(target, Duration::from_secs(5)).unwrap();
    let server = listener.accept().unwrap();
    let writer = server.writer();
    let probe = writer.clone();

    // The target connection is idle: it only waits for data.
    let server = thread::spawn(move || {
        let mut server = server;
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = [0u8; 64];
        let _ = server.read(&mut buffer);
    });

    let (holepunch_tx, _holepunch_rx) = mpsc::channel();
    let token = pool.register_holepunch(target, holepunch_tx);
    pool.mark_holepunch_support(target, token);
    register_holepunch_writer(&pool, target, token, writer);
    set_holepunch_writer_id(&pool, target, token, 7);

    // Wait until the target's reader is blocked, so the direct path applies.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !probe.is_idle() {
        assert!(Instant::now() < deadline, "target never started reading");
        thread::sleep(Duration::from_millis(1));
    }

    let initiator = SocketAddr::from(([127, 0, 0, 1], 40_000));
    let (_, to_target) = plan_rendezvous(target, initiator, None, pool.holepunch_target(target))
        .expect("target is connected and supports holepunch");
    let sent_at = Instant::now();
    assert!(deliver_holepunch(&pool, target, to_target));

    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let message = wire::read_message(&mut client).unwrap().unwrap();
    let elapsed = sent_at.elapsed();
    match message {
        wire::Message::Extended { id: 7, payload } => assert_eq!(
            extension::decode_holepunch(&payload).unwrap(),
            extension::HolepunchMessage::Connect { address: initiator }
        ),
        other => panic!("unexpected message: {other:?}"),
    }
    assert!(
        elapsed < Duration::from_millis(150),
        "Connect took {elapsed:?} to reach the uTP target"
    );

    unregister_holepunch_writer(&pool, target, token);
    pool.unregister_holepunch(target, token);
    drop(client);
    server.join().unwrap();
}
