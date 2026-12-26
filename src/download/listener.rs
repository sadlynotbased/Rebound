use super::*;

/// Bind `port` on all interfaces for incoming peer connections.
///
/// `SO_REUSEADDR` is set first (via the same libc that the standard
/// library already links): a listener that just served connections holds
/// TIME_WAIT sockets on its own port for up to a minute, and a plain
/// bind would fail with "address already in use" until they expire —
/// restarting a seeder right after its connections close would
/// otherwise leave it unreachable for a minute.
#[cfg(unix)]
fn bind_listener(port: u16) -> io::Result<TcpListener> {
    use std::os::unix::io::FromRawFd;

    #[repr(C)]
    struct SockAddrIn {
        family: u16,
        port: u16,
        address: u32,
        zero: [u8; 8],
    }
    use std::ffi::{c_int, c_void};
    extern "C" {
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn setsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *const c_void,
            length: u32,
        ) -> c_int;
        fn bind(fd: c_int, address: *const c_void, length: u32) -> c_int;
        fn listen(fd: c_int, backlog: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
    }
    const AF_INET: c_int = 2;
    const SOCK_STREAM: c_int = 1;
    const SOL_SOCKET: c_int = 1;
    const SO_REUSEADDR: c_int = 2;

    let fd = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: c_int = 1;
    let reuse_ok = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &one as *const c_int as *const c_void,
            4,
        )
    } == 0;
    let address = SockAddrIn {
        family: AF_INET as u16,
        port: port.to_be(),
        address: 0, // INADDR_ANY: all interfaces.
        zero: [0; 8],
    };
    let bound = unsafe { bind(fd, &address as *const SockAddrIn as *const c_void, 16) } == 0;
    let listened = unsafe { listen(fd, 128) } == 0;
    if !(bound && listened && reuse_ok) {
        let error = io::Error::last_os_error();
        unsafe { close(fd) };
        return Err(error);
    }
    // SAFETY: `fd` is a listening TCP socket we just created and own.
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

/// Plain bind for platforms without the unix socket API path.
#[cfg(not(unix))]
fn bind_listener(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(("0.0.0.0", port))
}

/// Accept incoming peer connections and serve them.
pub(super) fn spawn_listener(
    port: u16,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    let listener = bind_listener(port)?;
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
            thread::spawn(move || {
                while let Ok(stream) = listener.accept() {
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
            });
        }
        Err(error) => {
            ui::message(&format!(
                "  could not listen for uTP peers on UDP port {port}: {error}"
            ));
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
    serve_tcp(
        stream,
        address,
        Some(local),
        shared,
        pool,
        choke,
        peer_id,
        duplicates,
    )
}

/// Serve a TCP connection: detect whether the peer dialled in plaintext
/// (first byte = protocol length 19) or with an MSE obfuscated handshake
/// (first byte of its DH public key), establish that handshake, and hand
/// the established session to the common peer loop.
#[allow(clippy::too_many_arguments)]
fn serve_tcp(
    stream: std::net::TcpStream,
    address: SocketAddr,
    local: Option<SocketAddr>,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.peek(&mut first)?;
    let plaintext = first[0] as usize == handshake::PROTOCOL.len();
    let (stream, handshake) = if plaintext {
        let mut stream = stream;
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
        (PeerStream::Plain(stream), handshake)
    } else {
        let (mut stream, initial_payload) = mse::accept(stream, &shared.info_hash)?;
        // The initial payload, when present, is the peer's handshake.
        let handshake = if initial_payload.len() >= 68 {
            match shared.info_hash_v2 {
                Some(hash) if shared.v2_only => {
                    handshake::read_v2(&mut initial_payload.as_slice(), &hash)?
                }
                _ => handshake::read(&mut initial_payload.as_slice(), &shared.info_hash)?,
            }
        } else {
            match shared.info_hash_v2 {
                Some(hash) if shared.v2_only => handshake::read_v2(&mut stream, &hash)?,
                _ => handshake::read(&mut stream, &shared.info_hash)?,
            }
        };
        match shared.info_hash_v2 {
            Some(hash) if shared.v2_only => {
                handshake::write_v2(&mut stream, &hash, &peer_id, true, false)?
            }
            _ => handshake::write(&mut stream, &shared.info_hash, &peer_id, true, false)?,
        }
        (PeerStream::Encrypted(Box::new(stream)), handshake)
    };
    serve_established(
        stream, handshake, address, local, shared, pool, choke, peer_id, duplicates,
    )
}

/// The common peer loop for a handshake that is already established.
#[allow(clippy::too_many_arguments)]
pub(super) fn serve_established(
    mut stream: PeerStream,
    handshake: handshake::Handshake,
    address: SocketAddr,
    local: Option<SocketAddr>,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    _peer_id: [u8; 20],
    duplicates: Arc<DuplicateGuard>,
) -> io::Result<()> {
    let peer_fast = handshake.reserved[handshake::FAST_BIT.0] & handshake::FAST_BIT.1 != 0;
    let peer_extensions = crate::peer::supports_extension(&handshake.reserved);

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
        peer_extensions,
        Some(&slot),
    );
    pool.note_disconnected(address);
    choke.unregister(connection);
    duplicates.unregister(&slot);
    result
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

/// Exchange handshakes on an accepted uTP stream and run its peer session.
///
/// uTP is not encrypted, so the BitTorrent handshake runs directly on the
/// stream (there is no MSE step) — this is the uTP counterpart of
/// [`serve_tcp`], sharing its tail via [`serve_established`].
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
    serve_established(
        stream, handshake, address, local, shared, pool, choke, peer_id, duplicates,
    )
}
