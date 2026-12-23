//! BEP 8 tracker peer obfuscation.
//!
//! A tracker that supports the extension is announced to with `sha_ih`
//! (the info hash with a second SHA-1 applied) instead of `info_hash`, and
//! with an obscured port. Its response carries an optional `iv`, optional
//! `i`/`n` optimisation values, and peer lists XORed with an RC4-drop768
//! pseudorandom string. The info hash (or `SHA-1(info hash || iv)`) is the
//! shared secret.
//!
//! The first 768 bytes of RC4 output are discarded. The next 8 bytes are
//! reserved for obscuring `i` and `n`; the peer mask starts after them and
//! wraps every `n` ip-port pairs.

use crate::sha1;

/// Bytes of RC4 output discarded before any mask byte is used.
const RC4_DROP: usize = 768;
/// Mask bytes reserved for the obscured `i` and `n` parameters.
const RESERVED: usize = 8;
/// Upper bound on one mask period, so a malformed `n` cannot request an
/// unbounded allocation or an unbounded amount of RC4 work.
const MAX_MASK: usize = 16 * 1024 * 1024;

/// Size of one compact IPv4 peer entry (4 address bytes and a 16-bit port).
pub const IPV4_PEER_SIZE: usize = 6;
/// Size of one compact IPv6 peer entry (16 address bytes and a 16-bit port).
pub const IPV6_PEER_SIZE: usize = 18;

/// The BEP 8 `sha_ih` value: the info hash with a second SHA-1 applied.
pub fn sha_ih(info_hash: &[u8; 20]) -> [u8; 20] {
    sha1::sha1(info_hash)
}

/// The RC4 key for a response.
///
/// Without an initialization vector the info hash itself is the key; with
/// one, the key is `SHA-1(info hash || iv)`.
pub fn key(info_hash: &[u8; 20], iv: Option<&[u8]>) -> [u8; 20] {
    match iv {
        Some(iv) => {
            let mut input = Vec::with_capacity(info_hash.len() + iv.len());
            input.extend_from_slice(info_hash);
            input.extend_from_slice(iv);
            sha1::sha1(&input)
        }
        None => *info_hash,
    }
}

/// `len` bytes of the RC4-drop768 pseudorandom string for `key`.
pub fn mask(key: &[u8], len: usize) -> Vec<u8> {
    let mut stream = rc4(key, RC4_DROP.saturating_add(len));
    stream.drain(..RC4_DROP.min(stream.len()));
    stream
}

/// The obscured 16-bit port sent in an announce that uses `sha_ih`.
///
/// The port is treated as a big-endian 16-bit integer and XORed with the first
/// two bytes of the RC4-drop768 string. An announce carries no `i`/`n`
/// optimisation values, so the 8 reserved response bytes are not skipped.
pub fn obscure_port(info_hash: &[u8; 20], port: u16) -> u16 {
    let stream = mask(info_hash, 2);
    match stream.get(..2) {
        Some(bytes) => port ^ u16::from_be_bytes([bytes[0], bytes[1]]),
        None => port,
    }
}

/// The obscured `i` and `n` values a tracker returns in a response.
///
/// `i` is the index of the first returned ip-port pair and `n` the length of
/// the mask in ip-port pairs.
pub fn obscure_params(info_hash: &[u8; 20], iv: Option<&[u8]>, i: u32, n: u32) -> (u32, u32) {
    let (x, y) = match reserved_values(info_hash, iv) {
        Some(values) => values,
        None => return (i, n),
    };
    (i ^ x, n ^ y)
}

/// XOR a peer list with the BEP 8 mask, as a tracker does before returning it.
///
/// `i` and `n` are the obscured parameter values that will accompany the
/// response; pass `None` for both when the whole tracker peer list is returned.
pub fn obfuscate_peers(
    plaintext: &[u8],
    info_hash: &[u8; 20],
    iv: Option<&[u8]>,
    i: Option<u32>,
    n: Option<u32>,
    entry_size: usize,
) -> Option<Vec<u8>> {
    apply_peer_mask(plaintext, info_hash, iv, i, n, entry_size)
}

/// Undo the BEP 8 mask on a returned peer list.
///
/// `entry_size` is 6 for compact IPv4 entries and 18 for compact IPv6 ones.
/// `i` and `n` are the values from the response, still obscured. Returns
/// `None` for malformed parameters (only one of `i`/`n`, `n = 0`, an
/// unreasonably large mask, or an unknown entry size).
pub fn deobfuscate_peers(
    obfuscated: &[u8],
    info_hash: &[u8; 20],
    iv: Option<&[u8]>,
    i: Option<u32>,
    n: Option<u32>,
    entry_size: usize,
) -> Option<Vec<u8>> {
    apply_peer_mask(obfuscated, info_hash, iv, i, n, entry_size)
}

/// The `x` and `y` values that obscure `i` and `n`.
fn reserved_values(info_hash: &[u8; 20], iv: Option<&[u8]>) -> Option<(u32, u32)> {
    let head = mask(&key(info_hash, iv), RESERVED);
    let x = u32::from_be_bytes(head.get(..4)?.try_into().ok()?);
    let y = u32::from_be_bytes(head.get(4..8)?.try_into().ok()?);
    Some((x, y))
}

fn apply_peer_mask(
    data: &[u8],
    info_hash: &[u8; 20],
    iv: Option<&[u8]>,
    i_param: Option<u32>,
    n_param: Option<u32>,
    entry_size: usize,
) -> Option<Vec<u8>> {
    if entry_size == 0 {
        return None;
    }
    if data.is_empty() {
        return Some(Vec::new());
    }

    let (i, n) = match (i_param, n_param) {
        (Some(i), Some(n)) => {
            let (x, y) = reserved_values(info_hash, iv)?;
            (i ^ x, n ^ y)
        }
        (None, None) => {
            // The tracker omitted i and n because the whole peer list is
            // returned. Round up so a non-compact (bencoded) peer list, whose
            // length is not a multiple of an entry, still gets a mask.
            let entries =
                data.len() / entry_size + usize::from(!data.len().is_multiple_of(entry_size));
            (0, u32::try_from(entries.max(1)).ok()?)
        }
        // i and n are only meaningful together.
        _ => return None,
    };

    let n = n as usize;
    if n == 0 {
        return None;
    }
    let period = n.checked_mul(entry_size)?;
    if period == 0 || period > MAX_MASK {
        return None;
    }
    let start = (i as usize).checked_mul(entry_size)? % period;
    let needed = start.saturating_add(data.len()).min(period);

    let stream = mask(&key(info_hash, iv), RESERVED.saturating_add(needed));
    let peer_mask = stream.get(RESERVED..)?;
    xor_with_mask(data, peer_mask, start)
}

/// XOR `data` with `mask`, starting at `offset` and wrapping at the end.
fn xor_with_mask(data: &[u8], mask: &[u8], offset: usize) -> Option<Vec<u8>> {
    if mask.is_empty() {
        return if data.is_empty() {
            Some(Vec::new())
        } else {
            None
        };
    }
    let mut out = Vec::with_capacity(data.len());
    for (index, byte) in data.iter().enumerate() {
        let mask_index = (offset + index) % mask.len();
        out.push(byte ^ *mask.get(mask_index)?);
    }
    Some(out)
}

/// RC4 (KSA + PRGA) producing `len` pseudorandom bytes.
fn rc4(key: &[u8], len: usize) -> Vec<u8> {
    let mut state = [0u8; 256];
    for (index, byte) in state.iter_mut().enumerate() {
        *byte = index as u8;
    }
    if key.is_empty() {
        return vec![0; len];
    }

    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xff;
        state.swap(i, j);
    }

    let mut out = Vec::with_capacity(len);
    let (mut i, mut j) = (0usize, 0usize);
    for _ in 0..len {
        i = (i + 1) & 0xff;
        j = (j + state[i] as usize) & 0xff;
        state.swap(i, j);
        out.push(state[(state[i] as usize + state[j] as usize) & 0xff]);
    }
    out
}

#[cfg(test)]
mod tests;
