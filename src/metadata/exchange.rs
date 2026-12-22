//! Metadata exchange with peers (BEP 9).

use super::merkle::sha256;
use super::types::MetadataError;
use crate::peer::{extension, wire};
use crate::sha1;
use std::io::{Read, Write};

/// Metadata is transferred in 16 KiB pieces.
pub const METADATA_PIECE_SIZE: usize = 16 * 1024;
/// Refuse absurd metadata sizes from peers.
pub const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;
/// How many metadata requests to keep in flight.
const REQUEST_WINDOW: usize = 4;

/// Fetch and verify a v1 info dictionary from a connected peer.
pub fn fetch(
    stream: &mut (impl Read + Write),
    info_hash: &[u8; 20],
) -> Result<Vec<u8>, MetadataError> {
    fetch_verified(stream, |metadata| sha1::sha1(metadata) == *info_hash)
}

/// Fetch and verify a BEP 52 info dictionary using its full SHA-256 hash.
///
/// The metadata exchange itself (BEP 9) is unchanged; only the verification
/// digest differs from [`fetch`].
pub fn fetch_v2(
    stream: &mut (impl Read + Write),
    info_hash: &[u8; 32],
) -> Result<Vec<u8>, MetadataError> {
    fetch_verified(stream, |metadata| sha256(metadata) == *info_hash)
}

fn fetch_verified(
    stream: &mut (impl Read + Write),
    verify: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, MetadataError> {
    let handshake = extension::encode_handshake(None);
    wire::write_message(
        stream,
        &wire::Message::Extended {
            id: extension::HANDSHAKE_ID,
            payload: handshake,
        },
    )?;

    let handshake = loop {
        match wire::read_message(stream)? {
            Some(wire::Message::Extended {
                id: extension::HANDSHAKE_ID,
                payload,
            }) => {
                break extension::decode_handshake(&payload)?;
            }
            Some(_) => {}
            None => return Err(MetadataError::Closed),
        }
    };

    let ut_metadata = handshake.ut_metadata.ok_or(MetadataError::NoUtMetadata)?;
    let size = handshake
        .metadata_size
        .ok_or(MetadataError::NoMetadataSize)?;
    if size == 0 || size > MAX_METADATA_SIZE {
        return Err(MetadataError::BadMetadataSize(size));
    }

    let piece_count = size.div_ceil(METADATA_PIECE_SIZE);
    let mut metadata = vec![0u8; size];
    let mut received = vec![false; piece_count];
    let mut next_piece = 0usize;
    let mut received_count = 0usize;

    while next_piece < piece_count && next_piece < REQUEST_WINDOW {
        request_piece(stream, ut_metadata, next_piece as u32)?;
        next_piece += 1;
    }

    while received_count < piece_count {
        match wire::read_message(stream)? {
            Some(wire::Message::Extended { id, payload }) if id == extension::OUR_METADATA_ID => {
                match extension::decode_metadata_message(&payload)? {
                    extension::MetadataMessage::Data {
                        piece,
                        total_size,
                        data,
                    } => {
                        if total_size != size {
                            return Err(MetadataError::InconsistentMetadata);
                        }
                        let index = piece as usize;
                        if index >= piece_count || received[index] {
                            continue;
                        }
                        let begin = index * METADATA_PIECE_SIZE;
                        let expected = (size - begin).min(METADATA_PIECE_SIZE);
                        if data.len() != expected {
                            return Err(MetadataError::MalformedPiece(piece));
                        }
                        metadata[begin..begin + expected].copy_from_slice(&data);
                        received[index] = true;
                        received_count += 1;
                        if next_piece < piece_count {
                            request_piece(stream, ut_metadata, next_piece as u32)?;
                            next_piece += 1;
                        }
                    }
                    extension::MetadataMessage::Reject { piece } => {
                        return Err(MetadataError::Rejected(piece))
                    }
                    extension::MetadataMessage::Request { .. } => {}
                }
            }
            Some(_) => {}
            None => return Err(MetadataError::Closed),
        }
    }

    if !verify(&metadata) {
        return Err(MetadataError::HashMismatch);
    }
    Ok(metadata)
}

fn request_piece(
    stream: &mut impl Write,
    ut_metadata: u8,
    piece: u32,
) -> Result<(), MetadataError> {
    let payload = extension::encode_metadata_request(piece);
    wire::write_message(
        stream,
        &wire::Message::Extended {
            id: ut_metadata,
            payload,
        },
    )?;
    Ok(())
}
