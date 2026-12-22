use super::*;

/// Accept incoming peer connections and serve them.
pub(super) fn spawn_listener(
    port: u16,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    listener.set_nonblocking(true)?;
    {
        let shared = Arc::clone(&shared);
        let pool = Arc::clone(&pool);
        let choke = Arc::clone(&choke);
        let duplicates = Arc::clone(&duplicates);
        thread::spawn(move || loop {
            match listener.accept() {
                Ok((stream, address)) => {
                    let shared = Arc::clone(&shared);
                    let pool = Arc::clone(&pool);
                    let choke = Arc::clone(&choke);
                    let duplicates = Arc::clone(&duplicates);
                    thread::spawn(move || {
                        let _ = handle_incoming(
                            stream, address, shared, pool, choke, peer_id, duplicates,
                        );
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(_) => break,
            }
        });
    }

    // uTP runs over UDP, so it can use the same port number as the TCP
    // listener. Failing to bind it only disables incoming uTP peers.
    match utp::UtpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))) {
        Ok(listener) => {
            thread::spawn(move || loop {
                match listener.accept() {
                    Ok(stream) => {
                        let address = stream.peer_addr();
                        let local = stream.local_addr();
                        let shared = Arc::clone(&shared);
                        let pool = Arc::clone(&pool);
                        let choke = Arc::clone(&choke);
                        let duplicates = Arc::clone(&duplicates);
                        thread::spawn(move || {
                            let _ = handle_incoming_utp(
                                stream, address, local, shared, pool, choke, peer_id, duplicates,
                            );
                        });
                    }
                    Err(_) => break,
                }
            });
        }
        Err(error) => {
            eprintln!("  could not listen for uTP peers on UDP port {port}: {error}");
        }
    }
    Ok(())
}

pub(super) fn handle_incoming(
    stream: std::net::TcpStream,
    address: SocketAddr,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let local = stream.local_addr()?;
    serve_incoming(
        PeerStream::Plain(stream),
        address,
        Some(local),
        shared,
        pool,
        choke,
        peer_id,
        duplicates,
    )
}

/// Serve an incoming connection accepted over uTP.
///
/// uTP is not encrypted, so the BitTorrent handshake runs directly on the
/// stream (there is no MSE step).
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_incoming_utp(
    stream: utp::UtpStream,
    address: SocketAddr,
    local: SocketAddr,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    serve_incoming(
        PeerStream::Utp(stream),
        address,
        Some(local),
        shared,
        pool,
        choke,
        peer_id,
        duplicates,
    )
}

/// Exchange handshakes on an accepted stream and run its peer session.
#[allow(clippy::too_many_arguments)]
pub(super) fn serve_incoming(
    mut stream: PeerStream,
    address: SocketAddr,
    local: Option<SocketAddr>,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    let handshake = match shared.info_hash_v2 {
        Some(hash) if shared.v2_only => handshake::read_v2(&mut stream, &hash)?,
        _ => handshake::read(&mut stream, &shared.info_hash)?,
    };
    match shared.info_hash_v2 {
        Some(hash) if shared.v2_only => {
            handshake::write_v2(&mut stream, &hash, &peer_id, true, false)?
        }
        _ => handshake::write(&mut stream, &shared.info_hash, &peer_id, true, false)?,
    }
    let peer_fast = handshake.reserved[handshake::FAST_BIT.0] & handshake::FAST_BIT.1 != 0;

    // Resolve duplicate connections to the same peer, keeping the one with
    // the higher canonical priority (BEP 40).
    let priority = local
        .map(|local| peer_priority(local, address))
        .unwrap_or(0);
    let Some(slot) = duplicates.register(handshake.peer_id, priority) else {
        return Ok(());
    };

    let connection = next_connection_id();
    choke.register(connection);
    pool.note_connected(address);
    let mut peer_has: Option<Bitfield> = None;
    let result = run_peer(
        &mut stream,
        &shared,
        &pool,
        &choke,
        connection,
        address,
        &mut peer_has,
        true,
        peer_fast,
        Some(&slot),
    );
    pool.note_disconnected(address);
    choke.unregister(connection);
    duplicates.unregister(&slot);
    result
}
