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
use std::time::Duration;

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
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            PeerStream::Plain(stream) => stream.set_read_timeout(timeout),
            PeerStream::Encrypted(stream) => stream.set_read_timeout(timeout),
            // The uTP driver enforces its own idle timeout.
            PeerStream::Utp(_) => Ok(()),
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
    // Try MSE first: peers that do not support it drop the connection
    // quickly, while peers that require encryption would stall a plaintext
    // attempt until its timeout.
    let mse_timeout = timeout.min(Duration::from_secs(8));
    if let Ok(pair) = connect_encrypted(address, info_hash, info_hash_v2, peer_id, mse_timeout) {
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
        timeout.min(Duration::from_secs(10)),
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
    let mut stream = utp::UtpStream::connect(address, timeout)?;
    write_handshake(&mut stream, info_hash, info_hash_v2, peer_id)?;
    let handshake = read_handshake(&mut stream, info_hash, info_hash_v2)?;
    Ok((PeerStream::Utp(stream), handshake))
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
