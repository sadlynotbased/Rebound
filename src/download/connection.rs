use super::*;
use std::sync::OnceLock;

/// CRC-32C (Castagnoli), the checksum BEP 40 hashes the address pair with.
pub(super) fn crc32c(data: &[u8]) -> u32 {
    // Reflected form of the Castagnoli polynomial 0x1EDC6F41.
    const POLYNOMIAL: u32 = 0x82F6_3B78;
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLYNOMIAL & mask);
        }
    }
    !crc
}

/// Byte representations used for the priority hash.
///
/// Both addresses normally share a family. When they do not (an unusual
/// socket), the IPv4 address is widened to its IPv4-mapped IPv6 form so the
/// two are still comparable.
pub(super) fn canonical_address_bytes(first: IpAddr, second: IpAddr) -> (Vec<u8>, Vec<u8>) {
    match (first, second) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.octets().to_vec(), b.octets().to_vec()),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.octets().to_vec(), b.octets().to_vec()),
        (IpAddr::V4(a), IpAddr::V6(b)) => {
            (a.to_ipv6_mapped().octets().to_vec(), b.octets().to_vec())
        }
        (IpAddr::V6(a), IpAddr::V4(b)) => {
            (a.octets().to_vec(), b.to_ipv6_mapped().octets().to_vec())
        }
    }
}

/// BEP 40 canonical peer priority for a connection between two endpoints.
///
/// The addresses are masked according to how much of their prefix they share,
/// sorted, concatenated and hashed with CRC-32C. Identical IPs fall back to the
/// sorted port numbers, as the spec requires.
pub(super) fn peer_priority(first: SocketAddr, second: SocketAddr) -> u32 {
    if first.ip() == second.ip() {
        let (low, high) = if first.port() <= second.port() {
            (first.port(), second.port())
        } else {
            (second.port(), first.port())
        };
        let mut data = [0u8; 4];
        data[..2].copy_from_slice(&low.to_be_bytes());
        data[2..].copy_from_slice(&high.to_be_bytes());
        return crc32c(&data);
    }

    let (first_bytes, second_bytes) = canonical_address_bytes(first.ip(), second.ip());
    // IPv4 keeps two prefix bytes by default, IPv6 six (a /16 and a /48).
    let base = if first_bytes.len() == 4 { 2 } else { 6 };
    let common = first_bytes
        .iter()
        .zip(&second_bytes)
        .take_while(|(a, b)| a == b)
        .count();
    // The shared prefix is kept in full plus one byte of slack, then the
    // spec's alternating 0x55 mask applies to the rest.
    let full = (common + 1).max(base).min(first_bytes.len());
    let mask = |bytes: &[u8]| -> Vec<u8> {
        bytes
            .iter()
            .enumerate()
            .map(|(index, &byte)| if index < full { byte } else { byte & 0x55 })
            .collect()
    };
    let first_masked = mask(&first_bytes);
    let second_masked = mask(&second_bytes);
    let (low, high) = if first_masked <= second_masked {
        (first_masked, second_masked)
    } else {
        (second_masked, first_masked)
    };
    let mut data = low;
    data.extend_from_slice(&high);
    crc32c(&data)
}

/// Local address of an outgoing connection, when the stream can expose it.
///
/// Encrypted and uTP streams keep their socket private, so for those the OS is
/// asked which address it would use to reach the peer instead.
pub(super) fn local_address(stream: &PeerStream, remote: SocketAddr) -> Option<SocketAddr> {
    match stream {
        PeerStream::Plain(tcp) => tcp.local_addr().ok(),
        _ => route_local_address(remote),
    }
}

/// Ask the routing table for the local address used towards `remote`.
pub(super) fn route_local_address(remote: SocketAddr) -> Option<SocketAddr> {
    let bind: SocketAddr = if remote.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(remote).ok()?;
    socket.local_addr().ok()
}

/// One connection that has claimed a remote peer id.
pub(super) struct ConnectionSlot {
    pub(super) peer_id: [u8; 20],
    pub(super) active: Arc<AtomicBool>,
}

impl ConnectionSlot {
    /// Whether this connection is still the preferred one for its peer.
    pub(super) fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

pub(super) struct GuardEntry {
    pub(super) priority: u32,
    pub(super) active: Arc<AtomicBool>,
}

/// Keeps at most one connection per remote peer id, preferring the one with
/// the higher BEP 40 priority.
pub(super) struct DuplicateGuard {
    pub(super) peers: Mutex<BTreeMap<[u8; 20], GuardEntry>>,
}

impl DuplicateGuard {
    pub(super) fn new() -> Self {
        Self {
            peers: Mutex::new(BTreeMap::new()),
        }
    }

    /// Claim `peer_id` for a connection with the given priority.
    ///
    /// Returns `None` when an equal or better connection is already active.
    /// Otherwise the returned slot is the new preferred connection, and any
    /// previous one is deactivated.
    pub(super) fn register(&self, peer_id: [u8; 20], priority: u32) -> Option<ConnectionSlot> {
        let active = Arc::new(AtomicBool::new(true));
        let mut peers = self.peers.lock().unwrap();
        if let Some(existing) = peers.get(&peer_id) {
            if existing.priority >= priority {
                return None;
            }
            existing.active.store(false, Ordering::Relaxed);
        }
        peers.insert(
            peer_id,
            GuardEntry {
                priority,
                active: Arc::clone(&active),
            },
        );
        Some(ConnectionSlot { peer_id, active })
    }

    /// Release a slot, unless it has already been superseded.
    pub(super) fn unregister(&self, slot: &ConnectionSlot) {
        let mut peers = self.peers.lock().unwrap();
        let ours = peers
            .get(&slot.peer_id)
            .map(|entry| Arc::ptr_eq(&entry.active, &slot.active))
            .unwrap_or(false);
        if ours {
            peers.remove(&slot.peer_id);
        }
    }
}

pub(super) fn peer_worker(
    address: SocketAddr,
    peer_id: [u8; 20],
    timeout: Duration,
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    duplicates: Arc<DuplicateGuard>,
) {
    // A short connect timeout keeps dead peers from wasting a worker.
    let connect_timeout = timeout.min(Duration::from_secs(15));
    let connection = match shared.info_hash_v2 {
        Some(hash) if shared.v2_only => {
            peer::connect_with_handshake_v2(address, &hash, &peer_id, connect_timeout)
        }
        _ => peer::connect_with_handshake(address, &shared.info_hash, &peer_id, connect_timeout),
    };
    let Ok((mut stream, handshake)) = connection else {
        return;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let peer_fast = handshake.reserved[handshake::FAST_BIT.0] & handshake::FAST_BIT.1 != 0;
    let peer_extensions = crate::peer::supports_extension(&handshake.reserved);

    // Resolve duplicate connections to the same peer, keeping the one with
    // the higher canonical priority (BEP 40).
    let priority = local_address(&stream, address)
        .map(|local| peer_priority(local, address))
        .unwrap_or(0);
    let Some(slot) = duplicates.register(handshake.peer_id, priority) else {
        return;
    };

    let connection = next_connection_id();
    choke.register(connection);
    diagnostics::note_connection(connection, address);
    let mut peer_has: Option<Bitfield> = None;
    let _ = run_peer(
        &mut stream,
        &shared,
        &pool,
        &choke,
        connection,
        address,
        &mut peer_has,
        false,
        peer_fast,
        peer_extensions,
        Some(&slot),
    );
    choke.unregister(connection);
    diagnostics::forget_connection(connection);
    duplicates.unregister(&slot);
}

/// Unique id for a connection, used by the choke manager.
pub(super) fn next_connection_id() -> u64 {
    static CONNECTION_IDS: AtomicU64 = AtomicU64::new(1);
    CONNECTION_IDS.fetch_add(1, Ordering::Relaxed)
}

/// A direct write handle for one holepunch-capable uTP connection.
struct HolepunchWriter {
    token: u64,
    /// Extended message id the peer expects for `ut_holepunch`.
    id: Option<u8>,
    writer: utp::UtpWriter,
}

/// Direct uTP writers, keyed by owning pool and peer address.
///
/// [`PeerPool`] already keeps a queued holepunch sender per connection. This
/// side table adds the cloneable uTP write half so a rendezvous handled on one
/// connection can write a `Connect` to an idle target immediately, instead of
/// waiting for the target's blocked read to return. The pool identity keeps
/// equal peer addresses in different downloads apart.
fn holepunch_writers() -> &'static Mutex<BTreeMap<(usize, SocketAddr), HolepunchWriter>> {
    static WRITERS: OnceLock<Mutex<BTreeMap<(usize, SocketAddr), HolepunchWriter>>> =
        OnceLock::new();
    WRITERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Lock the direct-writer table, recovering from a poisoned mutex.
fn lock_holepunch_writers(
) -> std::sync::MutexGuard<'static, BTreeMap<(usize, SocketAddr), HolepunchWriter>> {
    holepunch_writers()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Identity of a pool, used to scope the direct-writer table.
fn pool_key(pool: &PeerPool) -> usize {
    pool as *const PeerPool as usize
}

/// Publish the direct write half of a uTP connection's holepunch extension.
pub(super) fn register_holepunch_writer(
    pool: &PeerPool,
    address: SocketAddr,
    token: u64,
    writer: utp::UtpWriter,
) {
    lock_holepunch_writers().insert(
        (pool_key(pool), address),
        HolepunchWriter {
            token,
            id: None,
            writer,
        },
    );
}

/// Remember the extended id the peer uses for `ut_holepunch`.
pub(super) fn set_holepunch_writer_id(pool: &PeerPool, address: SocketAddr, token: u64, id: u8) {
    if let Some(entry) = lock_holepunch_writers().get_mut(&(pool_key(pool), address)) {
        if entry.token == token {
            entry.id = Some(id);
        }
    }
}

/// Remove a direct writer, but only if it still belongs to this connection.
pub(super) fn unregister_holepunch_writer(pool: &PeerPool, address: SocketAddr, token: u64) {
    remove_holepunch_writer(pool, address, token);
}

/// Drop a direct writer identified by its token.
fn remove_holepunch_writer(pool: &PeerPool, address: SocketAddr, token: u64) {
    let key = (pool_key(pool), address);
    let mut writers = lock_holepunch_writers();
    let ours = writers
        .get(&key)
        .map(|entry| entry.token == token)
        .unwrap_or(false);
    if ours {
        writers.remove(&key);
    }
}

/// Clone the direct writer and extension id registered for an address.
fn direct_holepunch_writer(
    pool: &PeerPool,
    address: SocketAddr,
) -> Option<(u64, utp::UtpWriter, u8)> {
    let writers = lock_holepunch_writers();
    let entry = writers.get(&(pool_key(pool), address))?;
    let id = entry.id?;
    Some((entry.token, entry.writer.clone(), id))
}

/// Send a holepunch message to a connection, directly when possible.
///
/// A uTP target with a direct writer and a known extension id receives the
/// encoded message immediately; everything else uses the queued sender that
/// [`PeerPool`] already tracks, so TCP and MSE behaviour is unchanged.
/// Returns whether some path accepted the message.
pub(super) fn deliver_holepunch(
    pool: &PeerPool,
    address: SocketAddr,
    message: extension::HolepunchMessage,
) -> bool {
    if let Some((token, writer, id)) = direct_holepunch_writer(pool, address) {
        let mut encoded = Vec::new();
        let encoded_ok = wire::write_message(
            &mut encoded,
            &wire::Message::Extended {
                id,
                payload: extension::encode_holepunch(message),
            },
        )
        .is_ok();
        if encoded_ok {
            match writer.write_if_idle(&encoded) {
                Ok(true) => return true,
                // Busy reader or full queue: fall back to the queued path.
                Ok(false) => {}
                // The driver is gone; forget the stale entry.
                Err(_) => remove_holepunch_writer(pool, address, token),
            }
        }
    }
    pool.queue_holepunch(address, message)
}
