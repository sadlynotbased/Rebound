//! Extension protocol messages (BEP 10) and metadata exchange (BEP 9).

use crate::bencode::{self, Value};
use crate::sha1;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Extended message id reserved for the extension handshake.
pub const HANDSHAKE_ID: u8 = 0;
/// Extension name used to exchange the torrent metadata.
pub const UT_METADATA: &str = "ut_metadata";
/// Extension name used for peer exchange (BEP 11).
pub const UT_PEX: &str = "ut_pex";
/// Extension name used when a peer no longer has a piece (BEP 54).
pub const LT_DONTHAVE: &str = "lt_donthave";
/// Extension name used for NAT holepunching (BEP 55).
pub const UT_HOLEPUNCH: &str = "ut_holepunch";
/// Extension name used for Merkle hash pieces (BEP 30).
pub const TR_HASHPIECE: &str = "Tr_hashpiece";
/// Extension name used to exchange tracker lists (BEP 28).
pub const LT_TEX: &str = "lt_tex";

/// Extended message id we advertise for `ut_metadata`: messages *sent to us*
/// with this id are metadata messages. Ids we use when sending are taken from
/// the peer's handshake instead.
pub const OUR_METADATA_ID: u8 = 1;
/// Extended message id we advertise for `ut_pex`.
pub const OUR_PEX_ID: u8 = 2;
/// Extended message id we advertise for `lt_donthave`.
pub const OUR_DONTHAVE_ID: u8 = 3;
/// Extended message id we advertise for `ut_holepunch`.
pub const OUR_HOLEPUNCH_ID: u8 = 4;
/// Extended message id we advertise for `Tr_hashpiece`.
pub const OUR_HASHPIECE_ID: u8 = 5;
/// Extended message id we advertise for `lt_tex`.
pub const OUR_TEX_ID: u8 = 6;

#[derive(Debug)]
pub enum ExtensionError {
    Bencode(bencode::Error),
    MissingField(&'static str),
    UnknownMessage(i64),
    InvalidPayload(&'static str),
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtensionError::Bencode(error) => {
                write!(formatter, "invalid extension payload: {error}")
            }
            ExtensionError::MissingField(field) => {
                write!(formatter, "extension message lacks '{field}'")
            }
            ExtensionError::UnknownMessage(kind) => {
                write!(formatter, "unknown extension message {kind}")
            }
            ExtensionError::InvalidPayload(what) => {
                write!(formatter, "invalid extension payload: {what}")
            }
        }
    }
}

impl std::error::Error for ExtensionError {}

impl From<bencode::Error> for ExtensionError {
    fn from(error: bencode::Error) -> Self {
        ExtensionError::Bencode(error)
    }
}

/// A peer's extension handshake, reduced to what we need.
#[derive(Debug, Clone, Default)]
pub struct Handshake {
    pub metadata_size: Option<usize>,
    pub ut_metadata: Option<u8>,
    pub ut_pex: Option<u8>,
    pub ut_holepunch: Option<u8>,
    /// Id the peer uses for `Tr_hashpiece` messages (BEP 30).
    pub hashpiece: Option<u8>,
    /// Id the peer uses for `lt_tex` messages (BEP 28).
    pub tex: Option<u8>,
    /// SHA-1 of the peer's tracker list, from the BEP 28 `tr` field.
    pub tracker_hash: Option<[u8; 20]>,
    pub client: Option<String>,
}

/// Encode our extension handshake, advertising the extensions we implement.
pub fn encode_handshake(metadata_size: Option<usize>) -> Vec<u8> {
    let mut entries: Vec<(Vec<u8>, Value)> = Vec::new();
    entries.push((
        b"m".to_vec(),
        Value::dict([
            (UT_METADATA, Value::int(OUR_METADATA_ID as i64)),
            (UT_PEX, Value::int(OUR_PEX_ID as i64)),
            (LT_DONTHAVE, Value::int(OUR_DONTHAVE_ID as i64)),
            (UT_HOLEPUNCH, Value::int(OUR_HOLEPUNCH_ID as i64)),
            (TR_HASHPIECE, Value::int(OUR_HASHPIECE_ID as i64)),
            (LT_TEX, Value::int(OUR_TEX_ID as i64)),
        ]),
    ));
    if let Some(size) = metadata_size {
        entries.push((b"metadata_size".to_vec(), Value::int(size as i64)));
    }
    entries.push((b"v".to_vec(), Value::text("Rebound 0.1")));
    bencode::encode_to_vec(&Value::Dict(entries.into_iter().collect()))
}

/// Decode a peer's extension handshake.
pub fn decode_handshake(payload: &[u8]) -> Result<Handshake, ExtensionError> {
    let value = bencode::decode(payload)?;
    // BEP 10 reserves id 0 to mean "not supported", so a zero is never a
    // usable extension id.
    let metadata_size = value
        .get("metadata_size")
        .and_then(Value::as_int)
        .filter(|size| *size > 0)
        .map(|size| size as usize);
    let ut_metadata = value
        .get("m")
        .and_then(|map| map.get(UT_METADATA))
        .and_then(Value::as_int)
        .and_then(|id| u8::try_from(id).ok())
        .filter(|id| *id != 0);
    let ut_pex = value
        .get("m")
        .and_then(|map| map.get(UT_PEX))
        .and_then(Value::as_int)
        .and_then(|id| u8::try_from(id).ok())
        .filter(|id| *id != 0);
    let ut_holepunch = value
        .get("m")
        .and_then(|map| map.get(UT_HOLEPUNCH))
        .and_then(Value::as_int)
        .and_then(|id| u8::try_from(id).ok())
        .filter(|id| *id != 0);
    let hashpiece = value
        .get("m")
        .and_then(|map| map.get(TR_HASHPIECE))
        .and_then(Value::as_int)
        .and_then(|id| u8::try_from(id).ok())
        .filter(|id| *id != 0);
    let tex = value
        .get("m")
        .and_then(|map| map.get(LT_TEX))
        .and_then(Value::as_int)
        .and_then(|id| u8::try_from(id).ok())
        .filter(|id| *id != 0);
    let tracker_hash = value
        .get("tr")
        .and_then(Value::as_bytes)
        .and_then(|bytes| bytes.try_into().ok());
    let client = value.get("v").and_then(Value::as_str).map(str::to_string);
    Ok(Handshake {
        metadata_size,
        ut_metadata,
        ut_pex,
        ut_holepunch,
        hashpiece,
        tex,
        tracker_hash,
        client,
    })
}

/// Decode an `lt_donthave` message, which carries the piece the peer lost.
pub fn decode_donthave(payload: &[u8]) -> Result<u32, ExtensionError> {
    let value = bencode::decode(payload)?;
    value
        .get("piece")
        .and_then(Value::as_int)
        .and_then(|piece| u32::try_from(piece).ok())
        .ok_or(ExtensionError::MissingField("piece"))
}

/// One node of a BEP 30 hash list: a breadth-first tree offset and hash.
///
/// The offset numbers the nodes breadth-first, the root being zero, so the
/// children of node `i` are `2i + 1` and `2i + 2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashNode {
    /// Breadth-first node offset in the Merkle tree.
    pub offset: usize,
    /// The node's SHA-1 hash.
    pub hash: [u8; 20],
}

/// A BEP 30 `Tr_hashpiece` message: one subpiece of a piece.
///
/// The first subpiece (`begin == 0`) additionally carries the Merkle path
/// from the piece's own hash up to the torrent's root; later subpieces send
/// an empty hash list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashPiece {
    /// Index of the piece this subpiece belongs to.
    pub index: u32,
    /// Offset of the subpiece within the piece.
    pub begin: u32,
    /// Merkle path: the piece's own hash, its sibling and its uncles.
    pub hashes: Vec<HashNode>,
    /// The subpiece bytes.
    pub data: Vec<u8>,
}

/// Byte length of the fixed header of a `Tr_hashpiece` message.
const HASHPIECE_HEADER_SIZE: usize = 12;

/// Encode a BEP 30 `Tr_hashpiece` message.
///
/// The layout is a 4-byte piece index, a 4-byte begin offset, a 4-byte length
/// of the bencoded hash list, the hash list itself and finally the subpiece
/// bytes.
pub fn encode_hashpiece(message: &HashPiece) -> Vec<u8> {
    let hashlist = Value::list(
        message
            .hashes
            .iter()
            .map(|node| {
                Value::list(vec![
                    Value::int(i64::try_from(node.offset).unwrap_or(i64::MAX)),
                    Value::bytes(node.hash.to_vec()),
                ])
            })
            .collect(),
    );
    let encoded = bencode::encode_to_vec(&hashlist);
    let mut out = Vec::with_capacity(HASHPIECE_HEADER_SIZE + encoded.len() + message.data.len());
    out.extend_from_slice(&message.index.to_be_bytes());
    out.extend_from_slice(&message.begin.to_be_bytes());
    out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&message.data);
    out
}

/// Decode a BEP 30 `Tr_hashpiece` message, rejecting malformed payloads.
///
/// The hash list is bencoded and followed by raw bytes, and its declared
/// length bounds how far the bencode decoder may read.
pub fn decode_hashpiece(payload: &[u8]) -> Result<HashPiece, ExtensionError> {
    if payload.len() < HASHPIECE_HEADER_SIZE {
        return Err(ExtensionError::MissingField("hashpiece header"));
    }
    let index = u32::from_be_bytes(
        payload[0..4]
            .try_into()
            .map_err(|_| ExtensionError::MissingField("index"))?,
    );
    let begin = u32::from_be_bytes(
        payload[4..8]
            .try_into()
            .map_err(|_| ExtensionError::MissingField("begin"))?,
    );
    let list_len = u32::from_be_bytes(
        payload[8..12]
            .try_into()
            .map_err(|_| ExtensionError::MissingField("hashlist length"))?,
    ) as usize;
    let list_end = HASHPIECE_HEADER_SIZE
        .checked_add(list_len)
        .ok_or(ExtensionError::InvalidPayload("hashlist length"))?;
    let list_bytes = payload
        .get(HASHPIECE_HEADER_SIZE..list_end)
        .ok_or(ExtensionError::MissingField("hashlist"))?;
    let hashes = parse_hash_list(&bencode::decode(list_bytes)?)?;
    Ok(HashPiece {
        index,
        begin,
        hashes,
        data: payload[list_end..].to_vec(),
    })
}

/// Parse a bencoded hash list into tree nodes.
///
/// Every entry must be a two-element list of a non-negative offset and a
/// 20-byte hash.
fn parse_hash_list(value: &Value) -> Result<Vec<HashNode>, ExtensionError> {
    let items = value
        .as_list()
        .ok_or(ExtensionError::InvalidPayload("hashlist is not a list"))?;
    let mut nodes = Vec::with_capacity(items.len());
    for item in items {
        let pair = item
            .as_list()
            .ok_or(ExtensionError::InvalidPayload("hash node is not a list"))?;
        let [offset, hash] = pair else {
            return Err(ExtensionError::InvalidPayload("hash node is not a pair"));
        };
        let offset = offset
            .as_int()
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or(ExtensionError::InvalidPayload("hash node offset"))?;
        let hash: [u8; 20] = hash
            .as_bytes()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(ExtensionError::InvalidPayload("hash node hash"))?;
        nodes.push(HashNode { offset, hash });
    }
    Ok(nodes)
}

/// Message type bytes of the holepunch extension (BEP 55).
const HOLEPUNCH_RENDEZVOUS: u8 = 0;
const HOLEPUNCH_CONNECT: u8 = 1;
const HOLEPUNCH_ERROR: u8 = 2;

/// Address family bytes of the holepunch extension.
const HOLEPUNCH_ADDR_IPV4: u8 = 0;
const HOLEPUNCH_ADDR_IPV6: u8 = 1;

/// Error codes carried by a holepunch `error` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolepunchError {
    /// The target endpoint is invalid.
    NoSuchPeer,
    /// The relaying peer is not connected to the target peer.
    NotConnected,
    /// The target peer does not support the holepunch extension.
    NoSupport,
    /// The target endpoint belongs to the relaying peer.
    NoSelf,
    /// A code this implementation does not know.
    Unknown(u32),
}

impl HolepunchError {
    /// The big-endian code used on the wire.
    pub fn code(self) -> u32 {
        match self {
            HolepunchError::NoSuchPeer => 0x01,
            HolepunchError::NotConnected => 0x02,
            HolepunchError::NoSupport => 0x03,
            HolepunchError::NoSelf => 0x04,
            HolepunchError::Unknown(code) => code,
        }
    }

    /// Interpret a wire code, keeping unknown values intact.
    pub fn from_code(code: u32) -> Self {
        match code {
            0x01 => HolepunchError::NoSuchPeer,
            0x02 => HolepunchError::NotConnected,
            0x03 => HolepunchError::NoSupport,
            0x04 => HolepunchError::NoSelf,
            other => HolepunchError::Unknown(other),
        }
    }
}

impl fmt::Display for HolepunchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HolepunchError::NoSuchPeer => write!(formatter, "no such peer"),
            HolepunchError::NotConnected => write!(formatter, "not connected to target"),
            HolepunchError::NoSupport => write!(formatter, "target has no holepunch support"),
            HolepunchError::NoSelf => write!(formatter, "target is the relaying peer"),
            HolepunchError::Unknown(code) => write!(formatter, "unknown error {code:#x}"),
        }
    }
}

/// A `ut_holepunch` message (BEP 55).
///
/// The payload is binary, not bencoded: a type byte, an address family byte,
/// the address, a port and an error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolepunchMessage {
    /// Ask the relaying peer to introduce us to the target endpoint.
    Rendezvous { address: SocketAddr },
    /// Ask us to punch a hole towards the endpoint.
    Connect { address: SocketAddr },
    /// The rendezvous could not be completed.
    Error {
        address: SocketAddr,
        code: HolepunchError,
    },
}

/// Encode a holepunch message.
pub fn encode_holepunch(message: HolepunchMessage) -> Vec<u8> {
    let (kind, address, code) = match message {
        HolepunchMessage::Rendezvous { address } => (HOLEPUNCH_RENDEZVOUS, address, 0),
        HolepunchMessage::Connect { address } => (HOLEPUNCH_CONNECT, address, 0),
        HolepunchMessage::Error { address, code } => (HOLEPUNCH_ERROR, address, code.code()),
    };
    let mut out = Vec::with_capacity(20);
    out.push(kind);
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(HOLEPUNCH_ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(HOLEPUNCH_ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out
}

/// Read a fixed-size field, never panicking on a short slice.
fn holepunch_field<const N: usize>(
    bytes: &[u8],
    what: &'static str,
) -> Result<[u8; N], ExtensionError> {
    bytes
        .try_into()
        .map_err(|_| ExtensionError::MissingField(what))
}

/// Decode a holepunch message, rejecting malformed payloads.
pub fn decode_holepunch(payload: &[u8]) -> Result<HolepunchMessage, ExtensionError> {
    let (&kind, rest) = payload
        .split_first()
        .ok_or(ExtensionError::MissingField("msg_type"))?;
    if kind > HOLEPUNCH_ERROR {
        return Err(ExtensionError::UnknownMessage(kind as i64));
    }
    let (&addr_type, rest) = rest
        .split_first()
        .ok_or(ExtensionError::MissingField("addr_type"))?;
    let addr_len = match addr_type {
        HOLEPUNCH_ADDR_IPV4 => 4,
        HOLEPUNCH_ADDR_IPV6 => 16,
        _ => {
            return Err(ExtensionError::InvalidPayload(
                "unknown holepunch address type",
            ))
        }
    };
    if rest.len() < addr_len + 2 + 4 {
        return Err(ExtensionError::MissingField("holepunch address"));
    }
    let ip = match addr_type {
        HOLEPUNCH_ADDR_IPV4 => {
            IpAddr::V4(Ipv4Addr::from(holepunch_field::<4>(&rest[..4], "addr")?))
        }
        _ => IpAddr::V6(Ipv6Addr::from(holepunch_field::<16>(&rest[..16], "addr")?)),
    };
    let port = u16::from_be_bytes(holepunch_field::<2>(&rest[addr_len..addr_len + 2], "port")?);
    let code = u32::from_be_bytes(holepunch_field::<4>(
        &rest[addr_len + 2..addr_len + 6],
        "err_code",
    )?);
    let address = SocketAddr::new(ip, port);
    match kind {
        HOLEPUNCH_RENDEZVOUS => Ok(HolepunchMessage::Rendezvous { address }),
        HOLEPUNCH_CONNECT => Ok(HolepunchMessage::Connect { address }),
        _ => Ok(HolepunchMessage::Error {
            address,
            code: HolepunchError::from_code(code),
        }),
    }
}

/// Messages of the `ut_metadata` extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataMessage {
    Request {
        piece: u32,
    },
    Data {
        piece: u32,
        total_size: usize,
        data: Vec<u8>,
    },
    Reject {
        piece: u32,
    },
}

/// Encode a metadata piece request.
pub fn encode_metadata_request(piece: u32) -> Vec<u8> {
    bencode::encode_to_vec(&Value::dict([
        (b"msg_type".to_vec(), Value::int(0)),
        (b"piece".to_vec(), Value::int(piece as i64)),
    ]))
}

/// Decode a `ut_metadata` message. Data messages have raw bytes after the
/// bencoded header, which is why a prefix decoder is used.
pub fn decode_metadata_message(payload: &[u8]) -> Result<MetadataMessage, ExtensionError> {
    let (value, consumed) = bencode::decode_prefix(payload)?;
    let kind = value
        .get("msg_type")
        .and_then(Value::as_int)
        .ok_or(ExtensionError::MissingField("msg_type"))?;
    let piece = value
        .get("piece")
        .and_then(Value::as_int)
        .and_then(|piece| u32::try_from(piece).ok())
        .ok_or(ExtensionError::MissingField("piece"))?;
    match kind {
        0 => Ok(MetadataMessage::Request { piece }),
        1 => {
            let total_size = value
                .get("total_size")
                .and_then(Value::as_int)
                .and_then(|size| usize::try_from(size).ok())
                .ok_or(ExtensionError::MissingField("total_size"))?;
            Ok(MetadataMessage::Data {
                piece,
                total_size,
                data: payload[consumed..].to_vec(),
            })
        }
        2 => Ok(MetadataMessage::Reject { piece }),
        other => Err(ExtensionError::UnknownMessage(other)),
    }
}

/// A BEP 28 tracker exchange message.
///
/// The spec defines one field, `added`: tracker URLs the peer knows that it
/// had not shared with us before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrackerExchange {
    pub added: Vec<String>,
}

/// Encode a tracker exchange message.
pub fn encode_tracker_exchange(added: &[String]) -> Vec<u8> {
    bencode::encode_to_vec(&Value::dict([(
        b"added".to_vec(),
        Value::list(added.iter().map(|url| Value::text(url)).collect()),
    )]))
}

/// Decode a tracker exchange message, rejecting malformed payloads.
pub fn decode_tracker_exchange(payload: &[u8]) -> Result<TrackerExchange, ExtensionError> {
    let value = bencode::decode(payload)?;
    let items = value
        .get("added")
        .ok_or(ExtensionError::MissingField("added"))?
        .as_list()
        .ok_or(ExtensionError::InvalidPayload("added is not a list"))?;
    let mut added = Vec::with_capacity(items.len());
    for item in items {
        let url = item.as_str().ok_or(ExtensionError::InvalidPayload(
            "tracker url is not a string",
        ))?;
        added.push(url.to_string());
    }
    Ok(TrackerExchange { added })
}

/// SHA-1 of a tracker list, as carried by the BEP 28 `tr` handshake field.
///
/// Every URL is normalized (lower-case scheme and host, tidy percent escapes),
/// the list is sorted lexicographically and the concatenation is hashed, so two
/// peers with the same trackers agree on the hash regardless of order.
pub fn tracker_list_hash(trackers: &[String]) -> [u8; 20] {
    let mut urls: Vec<String> = trackers
        .iter()
        .map(|url| normalize_tracker_url(url))
        .collect();
    urls.sort();
    urls.dedup();
    sha1::sha1(urls.concat().as_bytes())
}

/// Add the BEP 28 `tr` tracker-list hash to an encoded handshake.
pub fn set_tracker_hash(payload: Vec<u8>, trackers: &[String]) -> Vec<u8> {
    let Ok(Value::Dict(mut fields)) = bencode::decode(&payload) else {
        return payload;
    };
    fields.insert(
        b"tr".to_vec(),
        Value::bytes(tracker_list_hash(trackers).to_vec()),
    );
    bencode::encode_to_vec(&Value::Dict(fields))
}

/// Normalize a tracker URL as BEP 28 describes for the list hash.
fn normalize_tracker_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let boundary = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(boundary);
    // Only the host is case-insensitive; keep any userinfo as it is.
    let authority = match authority.rsplit_once('@') {
        Some((userinfo, host)) => format!("{userinfo}@{}", host.to_ascii_lowercase()),
        None => authority.to_ascii_lowercase(),
    };
    format!(
        "{}://{authority}{}",
        scheme.to_ascii_lowercase(),
        normalize_percent(tail)
    )
}

/// Decode percent escapes of unreserved characters and lower-case the rest.
fn normalize_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
            {
                let decoded = (high << 4) | low;
                if is_unreserved(decoded) {
                    out.push(decoded);
                } else {
                    out.extend_from_slice(format!("%{decoded:02x}").as_bytes());
                }
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

/// RFC 2396 unreserved characters, which never need percent encoding.
fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
        )
}

/// Value of one hexadecimal digit.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
