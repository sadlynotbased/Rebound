//! The fixed 68-byte BitTorrent handshake.

use std::io::{self, Read, Write};

pub const PROTOCOL: &[u8; 19] = b"BitTorrent protocol";

/// Reserved byte/bit for the extension protocol (BEP 10).
pub const EXTENSION_BIT: (usize, u8) = (5, 0x10);
/// Reserved byte/bit for DHT support (BEP 5).
pub const DHT_BIT: (usize, u8) = (7, 0x01);
/// Reserved byte/bit for the Fast Extension (BEP 6).
pub const FAST_BIT: (usize, u8) = (7, 0x04);
/// Reserved byte/bit for BitTorrent v2 (BEP 52).
///
/// BEP 52 calls this the 4th most significant bit of the last reserved byte.
/// A peer that sets it understands the v2 format; on a hybrid torrent the
/// initiator may send the SHA-1 hash with this bit set and the responder may
/// answer with the truncated SHA-256 hash to upgrade the connection.
pub const V2_BIT: (usize, u8) = (7, 0x10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    pub reserved: [u8; 8],
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
}

impl Handshake {
    /// Whether the peer advertised BitTorrent v2 support.
    pub fn supports_v2(&self) -> bool {
        supports_v2(&self.reserved)
    }

    /// Whether the 20-byte field is the truncation of `info_hash`.
    pub fn matches_v2(&self, info_hash: &[u8; 32]) -> bool {
        self.info_hash == truncate_sha256(info_hash)
    }
}

/// Whether reserved bits advertise BitTorrent v2 support.
pub fn supports_v2(reserved: &[u8; 8]) -> bool {
    reserved[V2_BIT.0] & V2_BIT.1 != 0
}

/// Truncate a SHA-256 info hash to the 20-byte handshake field.
pub fn truncate_sha256(hash: &[u8; 32]) -> [u8; 20] {
    let mut truncated = [0u8; 20];
    truncated.copy_from_slice(&hash[..20]);
    truncated
}

/// Send a handshake, advertising the extension protocol and DHT support.
pub fn write<W: Write>(
    writer: &mut W,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    extension: bool,
    dht: bool,
) -> io::Result<()> {
    write_inner(writer, info_hash, peer_id, extension, dht, false)
}

/// Send a v2 handshake for a full SHA-256 info hash.
///
/// The 20-byte field carries the truncated hash and the v2 reserved bit is
/// set. BEP 52 defines no separate full-hash exchange in the handshake; the
/// full hash comes from the magnet link or the `.torrent` file.
pub fn write_v2<W: Write>(
    writer: &mut W,
    info_hash_v2: &[u8; 32],
    peer_id: &[u8; 20],
    extension: bool,
    dht: bool,
) -> io::Result<()> {
    write_inner(
        writer,
        &truncate_sha256(info_hash_v2),
        peer_id,
        extension,
        dht,
        true,
    )
}

fn write_inner<W: Write>(
    writer: &mut W,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    extension: bool,
    dht: bool,
    v2: bool,
) -> io::Result<()> {
    let mut buffer = Vec::with_capacity(68);
    buffer.push(PROTOCOL.len() as u8);
    buffer.extend_from_slice(PROTOCOL);
    let mut reserved = [0u8; 8];
    if extension {
        reserved[EXTENSION_BIT.0] |= EXTENSION_BIT.1;
    }
    if dht {
        reserved[DHT_BIT.0] |= DHT_BIT.1;
    }
    if v2 {
        reserved[V2_BIT.0] |= V2_BIT.1;
    }
    // We always understand the Fast Extension messages.
    reserved[FAST_BIT.0] |= FAST_BIT.1;
    buffer.extend_from_slice(&reserved);
    buffer.extend_from_slice(info_hash);
    buffer.extend_from_slice(peer_id);
    writer.write_all(&buffer)
}

/// Read and validate a handshake against the info hash we asked for.
pub fn read<R: Read>(reader: &mut R, expected_info_hash: &[u8; 20]) -> io::Result<Handshake> {
    read_expected(reader, expected_info_hash)
}

/// Read and validate a v2 handshake against a full SHA-256 info hash.
pub fn read_v2<R: Read>(reader: &mut R, expected_info_hash_v2: &[u8; 32]) -> io::Result<Handshake> {
    read_expected(reader, &truncate_sha256(expected_info_hash_v2))
}

fn read_expected<R: Read>(reader: &mut R, expected_info_hash: &[u8; 20]) -> io::Result<Handshake> {
    let mut length = [0u8; 1];
    reader.read_exact(&mut length)?;
    if length[0] as usize != PROTOCOL.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad protocol length",
        ));
    }
    let mut protocol = [0u8; 19];
    reader.read_exact(&mut protocol)?;
    if &protocol != PROTOCOL {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad protocol string",
        ));
    }
    let mut reserved = [0u8; 8];
    reader.read_exact(&mut reserved)?;
    let mut info_hash = [0u8; 20];
    reader.read_exact(&mut info_hash)?;
    if &info_hash != expected_info_hash {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "info hash mismatch",
        ));
    }
    let mut peer_id = [0u8; 20];
    reader.read_exact(&mut peer_id)?;
    Ok(Handshake {
        reserved,
        info_hash,
        peer_id,
    })
}

#[cfg(test)]
mod tests;
