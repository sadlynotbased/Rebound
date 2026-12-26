//! Metadata exchange with peers (BEP 9).

use super::merkle::sha256;
use super::types::MetadataError;
use crate::peer::{extension, wire};
use crate::sha1;
use std::collections::VecDeque;
use std::io::{Read, Write};

/// Metadata is transferred in 16 KiB pieces.
pub const METADATA_PIECE_SIZE: usize = 16 * 1024;
/// Refuse absurd metadata sizes from peers.
pub const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;
/// How many metadata requests to keep in flight.
///
/// Large torrents carry info dictionaries of several megabytes (hundreds of
/// 16 KiB pieces), so a shallow window pays one round trip per few pieces and
/// stretches the fetch out to many seconds. A deep window keeps the peer's
/// pipe full; 32 outstanding pieces bound our own buffering at 512 KiB.
const REQUEST_WINDOW: usize = 32;
/// How many times one piece may be re-requested after a reject.
///
/// Peers reject requests they cannot answer right away (rate limiting, a busy
/// metadata queue); re-asking instead of dropping the connection recovers the
/// exchange, and the cap turns a peer that refuses a piece for good into a
/// normal failure.
const MAX_REJECTS_PER_PIECE: u8 = 3;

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
    let mut leftover = Vec::with_capacity(64 * 1024);
    let handshake = extension::encode_handshake(None);
    wire::write_message(
        stream,
        &wire::Message::Extended {
            id: extension::HANDSHAKE_ID,
            payload: handshake,
        },
    )?;

    let handshake = loop {
        match wire::read_message_buf(stream, &mut leftover)? {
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
    // Rejects per piece so far; a piece past the cap fails the exchange.
    let mut rejects = vec![0u8; piece_count];
    // The next piece never requested before (fresh pieces are preferred
    // over retries, because they make new progress).
    let mut next_piece = 0usize;
    // Pieces rejected once and waiting to be re-requested.
    let mut retry: VecDeque<u32> = VecDeque::new();
    let mut received_count = 0usize;
    let mut outstanding = 0usize;

    // Pipeline the fetch: fill the request window before waiting for any
    // answer, then keep it full as data arrives, so the round-trip count is
    // `piece_count / REQUEST_WINDOW` instead of `piece_count`.
    fill_window(
        stream,
        ut_metadata,
        piece_count,
        &mut next_piece,
        &mut retry,
        &mut outstanding,
    )?;

    while received_count < piece_count {
        match wire::read_message_buf(stream, &mut leftover)? {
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
                        outstanding = outstanding.saturating_sub(1);
                        fill_window(
                            stream,
                            ut_metadata,
                            piece_count,
                            &mut next_piece,
                            &mut retry,
                            &mut outstanding,
                        )?;
                    }
                    extension::MetadataMessage::Reject { piece } => {
                        let index = piece as usize;
                        if index < piece_count && !received[index] {
                            // Re-request the piece later, bounded: a peer
                            // that keeps refusing it fails the exchange
                            // instead of looping forever.
                            let count = &mut rejects[index];
                            *count = count.saturating_add(1);
                            if *count > MAX_REJECTS_PER_PIECE {
                                return Err(MetadataError::Rejected(piece));
                            }
                            retry.push_back(piece);
                        }
                        outstanding = outstanding.saturating_sub(1);
                        fill_window(
                            stream,
                            ut_metadata,
                            piece_count,
                            &mut next_piece,
                            &mut retry,
                            &mut outstanding,
                        )?;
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

/// Request metadata pieces until `REQUEST_WINDOW` are outstanding.
///
/// Fresh pieces are requested first; only when every piece has been asked
/// once do previously rejected ones get retried.
fn fill_window(
    stream: &mut impl Write,
    ut_metadata: u8,
    piece_count: usize,
    next_piece: &mut usize,
    retry: &mut VecDeque<u32>,
    outstanding: &mut usize,
) -> Result<(), MetadataError> {
    while *outstanding < REQUEST_WINDOW {
        let piece = if *next_piece < piece_count {
            let piece = *next_piece;
            *next_piece += 1;
            piece as u32
        } else if let Some(piece) = retry.pop_front() {
            piece
        } else {
            break;
        };
        request_piece(stream, ut_metadata, piece)?;
        *outstanding += 1;
    }
    Ok(())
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
