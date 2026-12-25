//! The BitTorrent peer wire protocol.

pub mod extension;
pub mod handshake;
pub mod mse;
pub mod pex;
pub mod utp;
pub mod wire;

use crate::peer::handshake::{DHT_BIT, EXTENSION_BIT};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// A peer connection, optionally MSE-encrypted or carried over uTP.
// The uTP stream is much larger than the other variants, but it owns a whole
// connection state; boxing it would add indirection to every read and write
// and change the type callers match on.
#[allow(clippy::large_enum_variant)]
pub enum PeerStream {
    Plain(TcpStream),
    Encrypted(Box<mse::EncryptedStream>),
    Utp(utp::UtpStream),
}

impl Read for PeerStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            PeerStream::Plain(stream) => stream.read(buffer),
            PeerStream::Encrypted(stream) => stream.read(buffer),
            PeerStream::Utp(stream) => stream.read(buffer),
        }
    }
}

impl Write for PeerStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            PeerStream::Plain(stream) => stream.write(buffer),
            PeerStream::Encrypted(stream) => stream.write(buffer),
            PeerStream::Utp(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            PeerStream::Plain(stream) => stream.flush(),
            PeerStream::Encrypted(stream) => stream.flush(),
            PeerStream::Utp(stream) => stream.flush(),
        }
    }
}

impl PeerStream {
    /// Apply a read timeout to the underlying transport.
    ///
    /// For uTP this bounds each wait for the next chunk of application data
    /// (the driver owns the transport, so a plain socket timeout cannot reach
    /// it), which is how caller exchange timeouts apply to uTP-only peers.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            PeerStream::Plain(stream) => stream.set_read_timeout(timeout),
            PeerStream::Encrypted(stream) => stream.set_read_timeout(timeout),
            PeerStream::Utp(stream) => stream.set_read_timeout(timeout),
        }
    }
}

fn open(address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// Connect to a peer and exchange handshakes.
///
/// We advertise the extension protocol (needed to fetch metadata for magnet
/// links) and, optionally, DHT support.
pub fn connect(
    address: SocketAddr,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<PeerStream> {
    connect_with_handshake(address, info_hash, peer_id, timeout).map(|(stream, _)| stream)
}

/// Like [`connect`], but also returns the peer's handshake so callers can
/// check the reserved bits (for example whether the peer supports extensions).
pub fn connect_with_handshake(
    address: SocketAddr,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    connect_inner(address, info_hash, None, peer_id, timeout)
}

/// Connect using the BEP 52 v2 handshake for a full SHA-256 info hash.
///
/// The wire field carries the truncated hash and the v2 reserved bit is set.
/// Use this for pure v2 torrents; hybrid torrents keep the v1 handshake so
/// they can join the SHA-1 swarm.
pub fn connect_with_handshake_v2(
    address: SocketAddr,
    info_hash_v2: &[u8; 32],
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    connect_inner(
        address,
        &handshake::truncate_sha256(info_hash_v2),
        Some(info_hash_v2),
        peer_id,
        timeout,
    )
}

fn connect_inner(
    address: SocketAddr,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    // The transports are raced, not tried in series: a peer that only speaks
    // uTP would otherwise pay the full plain and MSE timeouts before a single
    // byte of metadata or piece data could flow. The race keeps the three
    // transports of the old serial order (MSE, plain, uTP), so a
    // require-encryption peer is not stalled behind a plaintext attempt and
    // vice versa. `race_attempts` returns `None` when it cannot start the
    // threads, in which case we fall back to the serial order.
    let deadline = Instant::now() + timeout;
    let attempts: Vec<(&'static str, Attempt)> = vec![
        (
            "mse",
            Box::new({
                let info_hash = *info_hash;
                let info_hash_v2 = info_hash_v2.copied();
                let peer_id = *peer_id;
                move || {
                    // The MSE cap is a bound, not the budget: a short caller
                    // budget shortens the attempt with it.
                    connect_encrypted(
                        address,
                        &info_hash,
                        info_hash_v2.as_ref(),
                        &peer_id,
                        timeout.min(MSE_TIMEOUT_CAP),
                    )
                }
            }),
        ),
        (
            "plain",
            Box::new({
                let info_hash = *info_hash;
                let info_hash_v2 = info_hash_v2.copied();
                let peer_id = *peer_id;
                move || {
                    connect_plain(
                        address,
                        &info_hash,
                        info_hash_v2.as_ref(),
                        &peer_id,
                        timeout,
                    )
                }
            }),
        ),
        (
            "utp",
            Box::new({
                let info_hash = *info_hash;
                let info_hash_v2 = info_hash_v2.copied();
                let peer_id = *peer_id;
                move || {
                    connect_utp(
                        address,
                        &info_hash,
                        info_hash_v2.as_ref(),
                        &peer_id,
                        timeout.min(UTP_TIMEOUT_CAP),
                    )
                }
            }),
        ),
    ];
    match race_attempts(deadline, attempts) {
        Some(result) => result,
        None => connect_serial(address, info_hash, info_hash_v2, peer_id, timeout),
    }
}

/// Upper bound on one MSE attempt inside the race.
///
/// A peer that does not answer the encryption handshake should not dominate
/// the race, but the cap never extends the caller's budget: the attempt gets
/// the smaller of the two.
const MSE_TIMEOUT_CAP: Duration = Duration::from_secs(8);

/// Upper bound on one uTP attempt inside the race, for the same reason as
/// [`MSE_TIMEOUT_CAP`].
const UTP_TIMEOUT_CAP: Duration = Duration::from_secs(10);

/// One raced transport attempt: connect, exchange handshakes, return the
/// stream or the error that stopped it.
type Attempt = Box<dyn FnOnce() -> io::Result<(PeerStream, handshake::Handshake)> + Send>;

/// Staggered starts inside the connect race.
///
/// Plain TCP is tried first: it is what fast transfers want to end up on
/// (uTP's LEDBAT deliberately throttles below TCP, and MSE only matters
/// for peers that refuse plaintext). An MSE probe starts after a short
/// grace, and uTP only after plain has had a fair chance to fail — a peer
/// that speaks neither will simply not answer plain in time, which is
/// exactly when the fallback matters.
fn attempt_start_delay(name: &str) -> Duration {
    match name {
        "plain" => Duration::ZERO,
        "mse" => Duration::from_millis(750),
        "utp" => Duration::from_secs(2),
        _ => Duration::ZERO,
    }
}

/// Run `attempts` concurrently and keep the first successful handshake.
///
/// Every attempt runs on its own thread after [`attempt_start_delay`] for
/// its transport, so each transport gets its whole budget at the same time
/// instead of serialising three timeouts. The race is
/// bounded to the transports listed here — at most two TCP sockets and one
/// UDP socket per address — and each attempt ends within its own budget: its
/// socket read timeouts expire, its uTP handshake read deadline fires (see
/// [`connect_utp`]), and a losing stream is closed without a drain wait (see
/// [`utp::UtpStream::abort`]). Losing threads are detached, so a winner
/// returns immediately while slower attempts finish in the background.
///
/// Returns `Ok` as soon as one attempt completes a handshake, `Err` when the
/// deadline passes or every attempt fails (the last error is reported), and
/// `None` only when no attempt thread could be spawned at all, which lets the
/// caller fall back to the serial path.
fn race_attempts(
    deadline: Instant,
    attempts: Vec<(&'static str, Attempt)>,
) -> Option<io::Result<(PeerStream, handshake::Handshake)>> {
    let (sender, receiver) =
        mpsc::channel::<(&'static str, io::Result<(PeerStream, handshake::Handshake)>)>();
    let mut spawned = 0usize;
    for (name, attempt) in attempts {
        let sender = sender.clone();
        let delay = attempt_start_delay(name);
        let spawned_attempt = thread::Builder::new()
            .name(format!("peer-connect-{name}"))
            .spawn(move || {
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                // A panic inside an attempt must not just unwind away: it
                // would leave the race waiting on a transport that silently
                // vanished. Report it as the attempt's error instead.
                let attempt = std::panic::AssertUnwindSafe(attempt);
                let result = std::panic::catch_unwind(attempt).unwrap_or_else(|panic| {
                    let message = panic
                        .downcast_ref::<&str>()
                        .map(|message| message.to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".to_string());
                    Err(io::Error::other(format!(
                        "transport attempt panicked: {message}"
                    )))
                });
                match result {
                    Ok(pair) => {
                        if let Err(send_error) = sender.send((name, Ok(pair))) {
                            // The race is already decided: close the leftover
                            // connection instead of keeping it half-alive. The
                            // message comes back in the error.
                            if let Ok(pair) = send_error.0 .1 {
                                discard(pair.0);
                            }
                        }
                    }
                    Err(error) => {
                        let _ = sender.send((name, Err(error)));
                    }
                }
            });
        if let Ok(handle) = spawned_attempt {
            // Losers are not waited for: they end within their own budget,
            // and the winner must not pay for them.
            drop(handle);
            spawned += 1;
        }
        // A failed spawn drops the closure with its sender clone, so the
        // channel still closes once every surviving attempt is done.
    }
    drop(sender);
    if spawned == 0 {
        return None;
    }

    let mut failure: Option<io::Error> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Some(Err(deadline_error()));
        }
        match receiver.recv_timeout(remaining) {
            Ok((name, Ok(pair))) => {
                if debug_enabled() {
                    crate::ui::message(&format!(
                        "  reb debug: connect won by {name} with {:.3} s left in the budget",
                        remaining.as_secs_f64()
                    ));
                }
                return Some(Ok(pair));
            }
            Ok((name, Err(error))) => {
                if debug_enabled() {
                    crate::ui::message(&format!(
                        "  reb debug: {name} attempt failed: {error}"
                    ));
                }
                failure = Some(error)
            }
            Err(RecvTimeoutError::Timeout) => return Some(Err(deadline_error())),
            // Every attempt has finished without a winner.
            Err(RecvTimeoutError::Disconnected) => {
                return Some(Err(failure.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "peer connect: no transport answered",
                    )
                })));
            }
        }
    }
}

/// The error a race reports when its deadline passes without a handshake.
fn deadline_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "peer connect raced past its deadline",
    )
}

/// Whether `REB_DEBUG` is set: connect-path diagnostics stay silent unless
/// the user asks for them.
fn debug_enabled() -> bool {
    std::env::var_os("REB_DEBUG").is_some()
}

/// Close a losing attempt's stream.
///
/// uTP streams are told to skip their graceful drain: a handshake that never
/// completed has no data worth delivering, so the driver sends its FIN on the
/// next tick instead of waiting for the idle timeout.
fn discard(stream: PeerStream) {
    if let PeerStream::Utp(stream) = &stream {
        stream.abort();
    }
    drop(stream);
}

/// The original serial order, kept as the fallback when racing cannot start.
fn connect_serial(
    address: SocketAddr,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    // Try MSE first: peers that do not support it drop the connection
    // quickly, while peers that require encryption would stall a plaintext
    // attempt until its timeout.
    if let Ok(pair) = connect_encrypted(
        address,
        info_hash,
        info_hash_v2,
        peer_id,
        timeout.min(MSE_TIMEOUT_CAP),
    ) {
        return Ok(pair);
    }
    if let Ok(pair) = connect_plain(address, info_hash, info_hash_v2, peer_id, timeout) {
        return Ok(pair);
    }
    // Some peers only speak uTP.
    connect_utp(
        address,
        info_hash,
        info_hash_v2,
        peer_id,
        timeout.min(UTP_TIMEOUT_CAP),
    )
}

/// Send the handshake, choosing the v2 form when a full hash is known.
fn write_handshake<W: Write>(
    stream: &mut W,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
) -> io::Result<()> {
    match info_hash_v2 {
        Some(hash) => handshake::write_v2(stream, hash, peer_id, true, false),
        None => handshake::write(stream, info_hash, peer_id, true, false),
    }
}

/// Read and validate the handshake, choosing the v2 form when expected.
fn read_handshake<R: Read>(
    stream: &mut R,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
) -> io::Result<handshake::Handshake> {
    match info_hash_v2 {
        Some(hash) => handshake::read_v2(stream, hash),
        None => handshake::read(stream, info_hash),
    }
}

fn connect_utp(
    address: SocketAddr,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    let started = Instant::now();
    let mut stream = utp::UtpStream::connect(address, timeout)?;
    // The driver owns the transport, so the handshake exchange after the SYN
    // needs its own bound: give it whatever budget is left, and take it back
    // before returning so the caller chooses the read timeout it wants.
    let deadline = started + timeout;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        stream.abort();
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "uTP handshake timed out",
        ));
    }
    stream.set_read_timeout(Some(remaining))?;
    let exchanged = write_handshake(&mut stream, info_hash, info_hash_v2, peer_id)
        .and_then(|()| read_handshake(&mut stream, info_hash, info_hash_v2));
    if let Err(error) = exchanged {
        // The handshake never completed, so the connection has no data worth
        // draining: skip the graceful wait and free the socket now.
        stream.abort();
        return Err(error);
    }
    let _ = stream.set_read_timeout(None);
    Ok((PeerStream::Utp(stream), exchanged.unwrap()))
}

fn connect_plain(
    address: SocketAddr,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    let mut stream = open(address, timeout)?;
    write_handshake(&mut stream, info_hash, info_hash_v2, peer_id)?;
    let handshake = read_handshake(&mut stream, info_hash, info_hash_v2)?;
    Ok((PeerStream::Plain(stream), handshake))
}

fn connect_encrypted(
    address: SocketAddr,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
    timeout: Duration,
) -> io::Result<(PeerStream, handshake::Handshake)> {
    let stream = open(address, timeout)?;
    let mut stream = mse::connect(stream, info_hash)?;
    write_handshake(&mut stream, info_hash, info_hash_v2, peer_id)?;
    let handshake = read_handshake(&mut stream, info_hash, info_hash_v2)?;
    Ok((PeerStream::Encrypted(Box::new(stream)), handshake))
}

/// Build a 20-byte peer id: client prefix plus random alphanumerics.
pub fn generate_peer_id() -> [u8; 20] {
    const PREFIX: &[u8; 8] = b"-RB0100-";
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut id = [0u8; 20];
    id[..8].copy_from_slice(PREFIX);
    for (index, byte) in crate::util::random_bytes(12).iter().enumerate() {
        id[8 + index] = ALPHABET[*byte as usize % ALPHABET.len()];
    }
    id
}

/// Reserved-bit helpers shared by tests and callers.
pub fn supports_extension(reserved: &[u8; 8]) -> bool {
    reserved[EXTENSION_BIT.0] & EXTENSION_BIT.1 != 0
}

pub fn supports_dht(reserved: &[u8; 8]) -> bool {
    reserved[DHT_BIT.0] & DHT_BIT.1 != 0
}

#[cfg(test)]
mod tests;
