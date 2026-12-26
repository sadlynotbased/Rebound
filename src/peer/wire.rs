//! Peer messages: length-prefixed framing and the standard message set.

use std::cell::RefCell;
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

/// Largest message payload copied out of the per-connection read buffer by
/// value. Anything bigger is also copied out, but kept as an owned buffer so
/// bulk fields can be moved out without another copy.
const INLINE_MAX: usize = 1024;

thread_local! {
    /// Reusable frame buffer for outbound messages (length prefix included).
    static WRITE_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Read one message; `Ok(None)` means the peer closed the connection cleanly.
///
/// This is a one-shot compatibility wrapper for callers that read a single
/// stream with no buffered carry-over. Hot paths that read many messages from
/// the same connection should use [`read_message_buf`] to reuse bytes from a
/// single `read()` across message boundaries.
pub fn read_message<R: Read>(reader: &mut R) -> io::Result<Option<Message>> {
    let mut leftover = Vec::new();
    read_message_buf(reader, &mut leftover)
}

/// Read one length-prefixed peer message, buffering bytes that arrive past the
/// end of the current message in `leftover` for the next call.
///
/// `leftover` must be the same buffer passed to every read on the same stream.
/// A single `read()` often returns several pipelined messages; keeping the
/// surplus avoids an extra syscall per message on fast links.
///
/// Returns `Ok(None)` on a clean EOF before a new message starts. If EOF
/// arrives mid-message, returns `UnexpectedEof`.
pub fn read_message_buf<R: Read>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
) -> io::Result<Option<Message>> {
    loop {
        if leftover.len() >= 4 {
            let length = u32::from_be_bytes(leftover[0..4].try_into().unwrap());
            if length == 0 {
                leftover.drain(..4);
                return Ok(Some(Message::KeepAlive));
            }
            if length > MAX_MESSAGE_SIZE {
                leftover.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer message too large",
                ));
            }
            let total = 4 + length as usize;
            if leftover.len() >= total {
                let payload = leftover[4..total].to_vec();
                leftover.drain(..total);
                let message = if payload.len() <= INLINE_MAX {
                    // Small control messages: parse from the borrowed slice;
                    // their owned fields are tiny.
                    parse_payload(&payload)?
                } else {
                    parse_owned_payload(payload)?
                };
                return Ok(Some(message));
            }
        }

        let mut chunk = [0u8; 64 * 1024];
        match reader.read(&mut chunk) {
            Ok(0) => {
                if leftover.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer message truncated by EOF",
                ));
            }
            Ok(n) => leftover.extend_from_slice(&chunk[..n]),
            Err(error) => return Err(error),
        }
    }
}

/// Parse a message from a borrowed payload (the id byte included).
///
/// Used for messages read into the scratch buffer: every field the message
/// owns is bounded by [`INLINE_MAX`], so copying them out is cheap.
fn parse_payload(payload: &[u8]) -> io::Result<Message> {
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
            if !hashes.len().is_multiple_of(32) {
                return Err(invalid("hashes message"));
            }
            Message::Hashes {
                header,
                hashes: hashes.as_chunks::<32>().0.to_vec(),
            }
        }
        HASH_REJECT => Message::HashReject(parse_hash_request(body)?),
        other => Message::Unknown {
            id: other,
            payload: body.to_vec(),
        },
    };
    Ok(message)
}

/// Parse a message from a payload buffer the reader owns.
///
/// The bulk fields take over parts of `payload` with `split_off`, so a
/// received block is copied zero times before the session places it into the
/// piece buffer it belongs to. Fixed-size messages fall back to
/// [`parse_payload`], which they only need for validation anyway.
fn parse_owned_payload(mut payload: Vec<u8>) -> io::Result<Message> {
    let id = payload[0];
    match id {
        PIECE => {
            if payload.len() < 9 {
                return Err(invalid("piece message"));
            }
            let index = u32::from_be_bytes(payload[1..5].try_into().unwrap());
            let begin = u32::from_be_bytes(payload[5..9].try_into().unwrap());
            let data = payload.split_off(9);
            Ok(Message::Piece { index, begin, data })
        }
        BITFIELD => Ok(Message::Bitfield(payload.split_off(1))),
        EXTENDED => {
            if payload.len() < 2 {
                return Err(invalid("extended message"));
            }
            let id = payload[1];
            let body = payload.split_off(2);
            Ok(Message::Extended { id, payload: body })
        }
        _ => parse_payload(&payload),
    }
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

/// Append the message payload (the id and body, without the length prefix)
/// to `payload`.
fn write_payload(payload: &mut Vec<u8>, message: &Message) {
    match message {
        // Handled by the caller: a keep-alive is just the zero length prefix.
        Message::KeepAlive => {}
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
            write_hash_header(payload, header);
        }
        Message::Hashes { header, hashes } => {
            payload.push(HASHES);
            write_hash_header(payload, header);
            for hash in hashes {
                payload.extend_from_slice(hash);
            }
        }
        Message::HashReject(header) => {
            payload.push(HASH_REJECT);
            write_hash_header(payload, header);
        }
    }
}

/// Write a message with its length prefix.
///
/// The length prefix and payload are assembled into one reusable per-thread
/// buffer and handed to the writer with a single `write_all`, so a small
/// message leaves in one syscall instead of two. Callers that batch several
/// messages into their own buffer before writing (the session's request and
/// cancel bursts) keep working unchanged: this function still produces
/// exactly the same framed byte stream, it only writes it in one piece.
pub fn write_message<W: Write>(writer: &mut W, message: &Message) -> io::Result<()> {
    if let Message::KeepAlive = message {
        return writer.write_all(&[0, 0, 0, 0]);
    }
    WRITE_SCRATCH.with(|scratch| {
        let mut frame = scratch.borrow_mut();
        frame.clear();
        // Placeholder for the length prefix, patched once the payload is in.
        frame.extend_from_slice(&[0, 0, 0, 0]);
        write_payload(&mut frame, message);
        let length = u32::try_from(frame.len() - 4)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "message too large to send"))?;
        frame[..4].copy_from_slice(&length.to_be_bytes());
        writer.write_all(&frame)
    })
}

#[cfg(test)]
mod tests;
