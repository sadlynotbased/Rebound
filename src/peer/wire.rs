//! Peer messages: length-prefixed framing and the standard message set.

use std::io::{self, Read, Write};

/// Largest message we accept from a peer. Blocks are 16 KiB, metadata pieces
/// are 16 KiB, so this is generous while still bounding memory use.
pub const MAX_MESSAGE_SIZE: u32 = 4 * 1024 * 1024;
/// Standard block size used for piece requests.
pub const BLOCK_SIZE: u32 = 16 * 1024;

pub const CHOKE: u8 = 0;
pub const UNCHOKE: u8 = 1;
pub const INTERESTED: u8 = 2;
pub const NOT_INTERESTED: u8 = 3;
pub const HAVE: u8 = 4;
pub const BITFIELD: u8 = 5;
pub const REQUEST: u8 = 6;
pub const PIECE: u8 = 7;
pub const CANCEL: u8 = 8;
pub const PORT: u8 = 9;
pub const EXTENDED: u8 = 20;
// Fast Extension (BEP 6).
pub const SUGGEST_PIECE: u8 = 13;
pub const HAVE_ALL: u8 = 14;
pub const HAVE_NONE: u8 = 15;
pub const REJECT_REQUEST: u8 = 16;
pub const ALLOWED_FAST: u8 = 17;
// Hash exchange (BEP 52).
pub const HASH_REQUEST: u8 = 21;
pub const HASHES: u8 = 22;
pub const HASH_REJECT: u8 = 23;

/// Header shared by the BEP 52 hash exchange messages.
///
/// A hash request asks for `length` hashes starting at `index` in the layer
/// `base_layer` above the leaves of the Merkle tree with root `pieces_root`,
/// plus `proof_layers` uncle hashes towards the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashRequestHeader {
    /// Root hash of the file's Merkle tree.
    pub pieces_root: [u8; 32],
    /// Lowest requested layer, counted from the leaf layer (zero = leaves).
    pub base_layer: u32,
    /// Offset of the first requested hash in the base layer.
    pub index: u32,
    /// Number of hashes requested; a power of two, at most 512.
    pub length: u32,
    /// Number of ancestor layers whose uncle hashes are included.
    pub proof_layers: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        data: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    Extended {
        id: u8,
        payload: Vec<u8>,
    },
    Unknown {
        id: u8,
        payload: Vec<u8>,
    },
    // Fast Extension (BEP 6).
    SuggestPiece(u32),
    HaveAll,
    HaveNone,
    RejectRequest {
        index: u32,
        begin: u32,
        length: u32,
    },
    AllowedFast(u32),
    // Hash exchange (BEP 52), used by the download session to fetch a Merkle
    // proof for a piece when the torrent has no piece layers.
    HashRequest(HashRequestHeader),
    Hashes {
        header: HashRequestHeader,
        hashes: Vec<[u8; 32]>,
    },
    HashReject(HashRequestHeader),
}

/// Read one message; `Ok(None)` means the peer closed the connection cleanly.
pub fn read_message<R: Read>(reader: &mut R) -> io::Result<Option<Message>> {
    let mut length_buffer = [0u8; 4];
    match reader.read_exact(&mut length_buffer) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u32::from_be_bytes(length_buffer);
    if length == 0 {
        return Ok(Some(Message::KeepAlive));
    }
    if length > MAX_MESSAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer message too large",
        ));
    }
    let mut payload = vec![0u8; length as usize];
    reader.read_exact(&mut payload)?;

    let id = payload[0];
    let body = &payload[1..];
    let message = match id {
        CHOKE => Message::Choke,
        UNCHOKE => Message::Unchoke,
        INTERESTED => Message::Interested,
        NOT_INTERESTED => Message::NotInterested,
        HAVE => {
            if body.len() != 4 {
                return Err(invalid("have message"));
            }
            Message::Have(u32::from_be_bytes(body.try_into().unwrap()))
        }
        BITFIELD => Message::Bitfield(body.to_vec()),
        REQUEST => {
            let (index, begin, length) = parse_triplet(body)?;
            Message::Request {
                index,
                begin,
                length,
            }
        }
        PIECE => {
            if body.len() < 8 {
                return Err(invalid("piece message"));
            }
            let index = u32::from_be_bytes(body[0..4].try_into().unwrap());
            let begin = u32::from_be_bytes(body[4..8].try_into().unwrap());
            Message::Piece {
                index,
                begin,
                data: body[8..].to_vec(),
            }
        }
        CANCEL => {
            let (index, begin, length) = parse_triplet(body)?;
            Message::Cancel {
                index,
                begin,
                length,
            }
        }
        PORT => {
            if body.len() != 2 {
                return Err(invalid("port message"));
            }
            Message::Port(u16::from_be_bytes(body.try_into().unwrap()))
        }
        EXTENDED => {
            if body.is_empty() {
                return Err(invalid("extended message"));
            }
            Message::Extended {
                id: body[0],
                payload: body[1..].to_vec(),
            }
        }
        SUGGEST_PIECE => {
            if body.len() != 4 {
                return Err(invalid("suggest piece message"));
            }
            Message::SuggestPiece(u32::from_be_bytes(body.try_into().unwrap()))
        }
        HAVE_ALL => Message::HaveAll,
        HAVE_NONE => Message::HaveNone,
        REJECT_REQUEST => {
            let (index, begin, length) = parse_triplet(body)?;
            Message::RejectRequest {
                index,
                begin,
                length,
            }
        }
        ALLOWED_FAST => {
            if body.len() != 4 {
                return Err(invalid("allowed fast message"));
            }
            Message::AllowedFast(u32::from_be_bytes(body.try_into().unwrap()))
        }
        HASH_REQUEST => Message::HashRequest(parse_hash_request(body)?),
        HASHES => {
            let header = parse_hash_header(body)?;
            let hashes = &body[HASH_EXCHANGE_HEADER_SIZE..];
            if hashes.len() % 32 != 0 {
                return Err(invalid("hashes message"));
            }
            Message::Hashes {
                header,
                hashes: hashes
                    .chunks_exact(32)
                    .map(|chunk| chunk.try_into().unwrap())
                    .collect(),
            }
        }
        HASH_REJECT => Message::HashReject(parse_hash_request(body)?),
        other => Message::Unknown {
            id: other,
            payload: body.to_vec(),
        },
    };
    Ok(Some(message))
}

fn parse_triplet(body: &[u8]) -> io::Result<(u32, u32, u32)> {
    if body.len() != 12 {
        return Err(invalid("request/cancel message"));
    }
    Ok((
        u32::from_be_bytes(body[0..4].try_into().unwrap()),
        u32::from_be_bytes(body[4..8].try_into().unwrap()),
        u32::from_be_bytes(body[8..12].try_into().unwrap()),
    ))
}

/// Byte length of the header shared by the hash exchange messages: a 32-byte
/// Merkle root followed by four 32-bit integers.
const HASH_EXCHANGE_HEADER_SIZE: usize = 32 + 4 * 4;

/// Parse the header shared by `hash request`, `hashes` and `hash reject`.
///
/// Only checks that the body is long enough; callers that expect a fixed size
/// check the exact length themselves.
fn parse_hash_header(body: &[u8]) -> io::Result<HashRequestHeader> {
    if body.len() < HASH_EXCHANGE_HEADER_SIZE {
        return Err(invalid("hash exchange message"));
    }
    Ok(HashRequestHeader {
        pieces_root: body[0..32].try_into().unwrap(),
        base_layer: u32::from_be_bytes(body[32..36].try_into().unwrap()),
        index: u32::from_be_bytes(body[36..40].try_into().unwrap()),
        length: u32::from_be_bytes(body[40..44].try_into().unwrap()),
        proof_layers: u32::from_be_bytes(body[44..48].try_into().unwrap()),
    })
}

/// Parse a fixed-size `hash request` or `hash reject` body.
fn parse_hash_request(body: &[u8]) -> io::Result<HashRequestHeader> {
    if body.len() != HASH_EXCHANGE_HEADER_SIZE {
        return Err(invalid("hash request message"));
    }
    parse_hash_header(body)
}

/// Append a hash exchange header to a message payload.
fn write_hash_header(payload: &mut Vec<u8>, header: &HashRequestHeader) {
    payload.extend_from_slice(&header.pieces_root);
    payload.extend_from_slice(&header.base_layer.to_be_bytes());
    payload.extend_from_slice(&header.index.to_be_bytes());
    payload.extend_from_slice(&header.length.to_be_bytes());
    payload.extend_from_slice(&header.proof_layers.to_be_bytes());
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("invalid {what}"))
}

/// Write a message with its length prefix.
pub fn write_message<W: Write>(writer: &mut W, message: &Message) -> io::Result<()> {
    let mut payload = Vec::new();
    match message {
        Message::KeepAlive => {
            writer.write_all(&[0, 0, 0, 0])?;
            return Ok(());
        }
        Message::Choke => payload.push(CHOKE),
        Message::Unchoke => payload.push(UNCHOKE),
        Message::Interested => payload.push(INTERESTED),
        Message::NotInterested => payload.push(NOT_INTERESTED),
        Message::Have(index) => {
            payload.push(HAVE);
            payload.extend_from_slice(&index.to_be_bytes());
        }
        Message::Bitfield(bytes) => {
            payload.push(BITFIELD);
            payload.extend_from_slice(bytes);
        }
        Message::Request {
            index,
            begin,
            length,
        } => {
            payload.push(REQUEST);
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&begin.to_be_bytes());
            payload.extend_from_slice(&length.to_be_bytes());
        }
        Message::Piece { index, begin, data } => {
            payload.push(PIECE);
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&begin.to_be_bytes());
            payload.extend_from_slice(data);
        }
        Message::Cancel {
            index,
            begin,
            length,
        } => {
            payload.push(CANCEL);
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&begin.to_be_bytes());
            payload.extend_from_slice(&length.to_be_bytes());
        }
        Message::Port(port) => {
            payload.push(PORT);
            payload.extend_from_slice(&port.to_be_bytes());
        }
        Message::Extended { id, payload: body } => {
            payload.push(EXTENDED);
            payload.push(*id);
            payload.extend_from_slice(body);
        }
        Message::Unknown { id, payload: body } => {
            payload.push(*id);
            payload.extend_from_slice(body);
        }
        Message::SuggestPiece(index) => {
            payload.push(SUGGEST_PIECE);
            payload.extend_from_slice(&index.to_be_bytes());
        }
        Message::HaveAll => payload.push(HAVE_ALL),
        Message::HaveNone => payload.push(HAVE_NONE),
        Message::RejectRequest {
            index,
            begin,
            length,
        } => {
            payload.push(REJECT_REQUEST);
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&begin.to_be_bytes());
            payload.extend_from_slice(&length.to_be_bytes());
        }
        Message::AllowedFast(index) => {
            payload.push(ALLOWED_FAST);
            payload.extend_from_slice(&index.to_be_bytes());
        }
        Message::HashRequest(header) => {
            payload.push(HASH_REQUEST);
            write_hash_header(&mut payload, header);
        }
        Message::Hashes { header, hashes } => {
            payload.push(HASHES);
            write_hash_header(&mut payload, header);
            for hash in hashes {
                payload.extend_from_slice(hash);
            }
        }
        Message::HashReject(header) => {
            payload.push(HASH_REJECT);
            write_hash_header(&mut payload, header);
        }
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(&payload)
}

#[cfg(test)]
mod tests;
