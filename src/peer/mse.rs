//! MSE/PE encryption (Message Stream Encryption / Protocol Encryption).
//!
//! The handshake performs a Diffie-Hellman exchange over the 768-bit MODP
//! group, verifies both sides with SHA-1 synchronisation hashes, negotiates
//! RC4, and then encrypts the BitTorrent stream in both directions.

use crate::sha1;
use crate::util;
use std::io::{self, Read, Write};
use std::net::TcpStream;

/// Crypto mode bit for RC4.
const CRYPTO_RC4: u32 = 0x02;
/// Number of RC4 keystream bytes discarded after the handshake.
const RC4_DISCARD: usize = 1024;

// ---------------------------------------------------------------- big numbers

const LIMBS: usize = 24;
type Limbs = [u32; LIMBS];

/// The 768-bit MODP prime MSE uses, big-endian hex.
///
/// It is RFC 2409 group 1 with the MSE-specific tail: the standard group ends
/// `...a63a3620ffffffffffffffff`, while MSE peers agree on
/// `...a63a36210000000000090563`. Using the RFC prime makes every key
/// exchange with a standard client produce a different shared secret.
const PRIME_HEX: &str = concat!(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1",
    "29024e088a67cc74020bbea63b139b22514a08798e3404dd",
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245",
    "e485b576625e7ec6f44c42e9a63a36210000000000090563",
);

fn prime() -> Limbs {
    limbs_from_be(&util::hex_decode(PRIME_HEX).expect("valid prime"))
}

fn limbs_from_be(bytes: &[u8]) -> Limbs {
    assert!(bytes.len() <= LIMBS * 4);
    let mut limbs = [0u32; LIMBS];
    for (index, chunk) in bytes.rchunks(4).enumerate() {
        let mut word = [0u8; 4];
        word[4 - chunk.len()..].copy_from_slice(chunk);
        limbs[index] = u32::from_be_bytes(word);
    }
    limbs
}

fn limbs_to_be(limbs: &Limbs) -> [u8; 96] {
    let mut out = [0u8; 96];
    for (index, limb) in limbs.iter().enumerate() {
        let offset = 96 - (index + 1) * 4;
        out[offset..offset + 4].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn greater_or_equal(left: &Limbs, right: &Limbs) -> bool {
    for index in (0..LIMBS).rev() {
        if left[index] != right[index] {
            return left[index] > right[index];
        }
    }
    true
}

fn subtract_assign(left: &mut Limbs, right: &Limbs) {
    let mut borrow = false;
    for index in 0..LIMBS {
        let (difference, first) = left[index].overflowing_sub(right[index]);
        let (difference, second) = difference.overflowing_sub(borrow as u32);
        left[index] = difference;
        borrow = first || second;
    }
}

fn add_mod(left: &Limbs, right: &Limbs, modulus: &Limbs) -> Limbs {
    let mut out = [0u32; LIMBS];
    let mut carry = 0u64;
    for index in 0..LIMBS {
        let sum = left[index] as u64 + right[index] as u64 + carry;
        out[index] = sum as u32;
        carry = sum >> 32;
    }
    if carry != 0 || greater_or_equal(&out, modulus) {
        subtract_assign(&mut out, modulus);
    }
    out
}

fn double_mod(value: &Limbs, modulus: &Limbs, times: usize) -> Limbs {
    let mut out = *value;
    for _ in 0..times {
        out = add_mod(&out, &out, modulus);
    }
    out
}

fn reduce_once(value: &Limbs, modulus: &Limbs) -> Limbs {
    let mut out = *value;
    if greater_or_equal(&out, modulus) {
        subtract_assign(&mut out, modulus);
    }
    out
}

/// Schoolbook 24x24 limb product into 48 limbs.
fn multiply(left: &Limbs, right: &Limbs) -> [u32; 2 * LIMBS] {
    let mut out = [0u32; 2 * LIMBS];
    for (i, &left_limb) in left.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &right_limb) in right.iter().enumerate() {
            let index = i + j;
            let sum = out[index] as u64 + left_limb as u64 * right_limb as u64 + carry;
            out[index] = sum as u32;
            carry = sum >> 32;
        }
        out[i + LIMBS] = carry as u32;
    }
    out
}

/// `-modulus^-1 mod 2^32`, needed by Montgomery reduction.
fn neg_inverse(modulus: &Limbs) -> u32 {
    let mut inverse = 1u32;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(modulus[0].wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

/// Montgomery reduction: returns `product * R^-1 mod modulus`.
fn montgomery_reduce(product: &[u32; 2 * LIMBS], modulus: &Limbs, factor: u32) -> Limbs {
    let mut work = [0u32; 2 * LIMBS + 1];
    work[..2 * LIMBS].copy_from_slice(product);
    for i in 0..LIMBS {
        let multiplier = work[i].wrapping_mul(factor);
        let mut carry = 0u64;
        for (j, &modulus_limb) in modulus.iter().enumerate() {
            let index = i + j;
            let sum = work[index] as u64 + multiplier as u64 * modulus_limb as u64 + carry;
            work[index] = sum as u32;
            carry = sum >> 32;
        }
        let mut index = i + LIMBS;
        while carry != 0 && index < work.len() {
            let sum = work[index] as u64 + carry;
            work[index] = sum as u32;
            carry = sum >> 32;
            index += 1;
        }
    }

    let carry = work[2 * LIMBS];
    let mut out = [0u32; LIMBS];
    out.copy_from_slice(&work[LIMBS..2 * LIMBS]);
    // The result is < 2p, so it may need one more bit than p. A carried bit
    // means the value is >= R > p, so a wrapping subtraction is correct.
    if carry != 0 || greater_or_equal(&out, modulus) {
        subtract_assign(&mut out, modulus);
    }
    out
}

fn montgomery_mul(left: &Limbs, right: &Limbs, modulus: &Limbs, factor: u32) -> Limbs {
    montgomery_reduce(&multiply(left, right), modulus, factor)
}

/// Compute `base^exponent mod prime` for the 768-bit MODP group.
fn mod_pow(base: &[u8], exponent: &[u8; 20]) -> [u8; 96] {
    let modulus = prime();
    let factor = neg_inverse(&modulus);

    let mut one = [0u32; LIMBS];
    one[0] = 1;
    // R mod p, then R^2 mod p (R = 2^768).
    let r = double_mod(&one, &modulus, 768);
    let r2 = double_mod(&r, &modulus, 768);

    let base = reduce_once(&limbs_from_be(base), &modulus);
    let base_montgomery = montgomery_mul(&base, &r2, &modulus, factor);

    let mut result = r; // Montgomery form of 1.
    for byte in exponent.iter() {
        for bit in (0..8).rev() {
            result = montgomery_mul(&result, &result, &modulus, factor);
            if (byte >> bit) & 1 == 1 {
                result = montgomery_mul(&result, &base_montgomery, &modulus, factor);
            }
        }
    }

    limbs_to_be(&montgomery_mul(&result, &one, &modulus, factor))
}

// ------------------------------------------------------------------------ RC4

/// RC4 stream cipher.
pub struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        assert!(!key.is_empty(), "RC4 needs a non-empty key");
        let mut state = [0u8; 256];
        for (index, byte) in state.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, j as usize);
        }
        Self { state, i: 0, j: 0 }
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.state[self.i as usize]);
        self.state.swap(self.i as usize, self.j as usize);
        let index = self.state[self.i as usize].wrapping_add(self.state[self.j as usize]);
        self.state[index as usize]
    }

    /// XOR the keystream into `data`.
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            *byte ^= self.next_byte();
        }
    }

    /// Throw away keystream bytes.
    pub fn discard(&mut self, count: usize) {
        for _ in 0..count {
            self.next_byte();
        }
    }
}

// --------------------------------------------------------------- the handshake

/// A TCP stream whose payload is RC4-encrypted after an MSE handshake.
pub struct EncryptedStream {
    inner: TcpStream,
    encrypt: Rc4,
    decrypt: Rc4,
}

impl EncryptedStream {
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }
}

impl Read for EncryptedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.decrypt.apply(&mut buffer[..read]);
        Ok(read)
    }
}

impl Write for EncryptedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let mut encrypted = buffer.to_vec();
        self.encrypt.apply(&mut encrypted);
        self.inner.write_all(&encrypted)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn hash(parts: &[&[u8]]) -> [u8; 20] {
    let mut hasher = sha1::Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

fn random_private_key() -> [u8; 20] {
    let mut key = [0u8; 20];
    key.copy_from_slice(&util::random_bytes(20));
    // A nonzero 160-bit exponent.
    key[0] |= 0x80;
    key
}

fn read_encrypted(reader: &mut TcpStream, rc4: &mut Rc4, buffer: &mut [u8]) -> io::Result<()> {
    reader.read_exact(buffer)?;
    rc4.apply(buffer);
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Perform the MSE handshake as the initiating side.
///
/// On success the returned stream encrypts writes and decrypts reads with
/// RC4, ready for the regular BitTorrent handshake.
pub fn connect(mut stream: TcpStream, info_hash: &[u8; 20]) -> io::Result<EncryptedStream> {
    let private_key = random_private_key();
    let public_key = mod_pow(&[2], &private_key);
    stream.write_all(&public_key)?;

    let mut remote_public = [0u8; 96];
    stream.read_exact(&mut remote_public)?;
    let shared = mod_pow(&remote_public, &private_key);

    // Prove knowledge of the shared secret and name the torrent in one
    // write: req1 followed by req2 xor req3. The responder expects both
    // hashes back to back; waiting for a reply hash before sending req2 is
    // what standard clients do not do.
    let req1 = hash(&[b"req1", &shared]);
    let req2 = hash(&[b"req2", info_hash]);
    let req3 = hash(&[b"req3", &shared]);
    let mut synchronisation = [0u8; 40];
    synchronisation[..20].copy_from_slice(&req1);
    for index in 0..20 {
        synchronisation[20 + index] = req2[index] ^ req3[index];
    }
    stream.write_all(&synchronisation)?;

    // RC4 keys are direction-specific and bound to the torrent.
    let key_a = hash(&[b"keyA", &shared, info_hash]);
    let key_b = hash(&[b"keyB", &shared, info_hash]);
    let mut encrypt = Rc4::new(&key_a);
    let mut decrypt = Rc4::new(&key_b);
    encrypt.discard(RC4_DISCARD);
    decrypt.discard(RC4_DISCARD);

    // Offer RC4 and send the VC block. Ours is the only one carrying an
    // initial-payload length (len(IA) + IA).
    let pad_len = (util::random_u32() % 512) as usize;
    let pad = util::random_bytes(pad_len);
    let mut vc = Vec::with_capacity(8 + 4 + 2 + pad.len() + 2);
    vc.extend_from_slice(&[0u8; 8]);
    vc.extend_from_slice(&CRYPTO_RC4.to_be_bytes());
    vc.extend_from_slice(&(pad.len() as u16).to_be_bytes());
    vc.extend_from_slice(&pad);
    vc.extend_from_slice(&0u16.to_be_bytes()); // no initial payload
    encrypt.apply(&mut vc);
    stream.write_all(&vc)?;

    // The responder may send up to MAX_PEER_PADDING plaintext bytes (PadB)
    // between its DH key and its encrypted VC, so the VC is found by scanning
    // for the window that decrypts to the all-zero verification constant.
    let window = find_vc(&mut stream, &key_b)?;
    let mut verification = window;
    decrypt.apply(&mut verification);
    if verification != [0u8; 8] {
        return Err(invalid("bad MSE VC"));
    }

    // The responder's VC is VC, selected crypto and padding. Unlike ours it
    // has no initial-payload length: bytes after padD are stream data.
    let mut header = [0u8; 6];
    read_encrypted(&mut stream, &mut decrypt, &mut header)?;
    let selected = u32::from_be_bytes(header[0..4].try_into().unwrap());
    if selected & CRYPTO_RC4 == 0 {
        return Err(invalid("peer selected an unsupported crypto mode"));
    }
    let pad_len = u16::from_be_bytes(header[4..6].try_into().unwrap()) as usize;
    let mut pad = vec![0u8; pad_len];
    read_encrypted(&mut stream, &mut decrypt, &mut pad)?;

    Ok(EncryptedStream {
        inner: stream,
        encrypt,
        decrypt,
    })
}

/// Maximum plaintext padding a peer may put before its VC (PadB).
const MAX_PEER_PADDING: usize = 512;

/// Read past the responder's plaintext padding to its encrypted VC.
///
/// RC4 is a stream, so the keystream the VC is encrypted with is fixed: the
/// first eight bytes after the 1024-byte discard. A rolling window over the
/// incoming bytes therefore finds the VC without rewinding the cipher. Reads
/// stay one byte wide on purpose: the responder's crypto header follows the
/// VC in the same TCP segment, and anything read past the match would be
/// consumed from the socket and lost.
fn find_vc(stream: &mut TcpStream, key: &[u8; 20]) -> io::Result<[u8; 8]> {
    let mut probe = Rc4::new(key);
    probe.discard(RC4_DISCARD);
    let mut mask = [0u8; 8];
    probe.apply(&mut mask); // zeros XOR keystream = keystream

    let mut window = [0u8; 8];
    for _ in 0..MAX_PEER_PADDING + window.len() {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        window.rotate_left(1);
        window[7] = byte[0];
        if window
            .iter()
            .zip(mask.iter())
            .all(|(byte, mask)| byte ^ mask == 0)
        {
            return Ok(window);
        }
    }
    Err(invalid("MSE VC not found"))
}

/// Perform the MSE handshake as the responding side.
///
/// Peers that prefer encryption dial us with an obfuscated handshake (its
/// RSA public key almost never starts with the plaintext protocol length,
/// so the incoming connection's first byte tells the two apart). On
/// success the returned stream encrypts writes and decrypts reads with
/// RC4, ready for the regular BitTorrent handshake.
///
/// The initiator's obfuscated handshake may carry an initial payload
/// (`IA`) — usually its BitTorrent handshake, which the caller parses
/// instead of reading it from the stream again.
pub fn accept(
    mut stream: TcpStream,
    info_hash: &[u8; 20],
) -> io::Result<(EncryptedStream, Vec<u8>)> {
    // PadA (initiator padding before the key) is zero for the clients we
    // interoperate with; the DH verification below rejects misreads.
    let mut remote_public = [0u8; 96];
    stream.read_exact(&mut remote_public)?;
    let private_key = random_private_key();
    let shared_secret = mod_pow(&remote_public, &private_key);
    let public = mod_pow(&[2], &private_key);
    stream.write_all(&public)?;

    // The initiator's HASH1 proves the key exchange; the encrypted XOR of
    // HASH2 and HASH3 that follows proves the torrent.
    let mut sync = [0u8; 20];
    stream.read_exact(&mut sync)?;
    if hash(&[b"req1", &shared_secret]) != sync {
        return Err(invalid("MSE key exchange failed"));
    }

    // Key directions match [`connect`]: the initiator encrypts with keyA,
    // we encrypt with keyB.
    let key_a = hash(&[b"keyA", &shared_secret, info_hash]);
    let key_b = hash(&[b"keyB", &shared_secret, info_hash]);
    let mut decrypt = Rc4::new(&key_a);
    let mut encrypt = Rc4::new(&key_b);
    decrypt.discard(RC4_DISCARD);
    encrypt.discard(RC4_DISCARD);

    // HASH2 xor HASH3, then the verification constant, the crypto offers
    // and the initial payload length, all encrypted.
    let mut xor = [0u8; 20];
    read_encrypted(&mut stream, &mut decrypt, &mut xor)?;
    let req2 = hash(&[b"req2", info_hash]);
    let req3 = hash(&[b"req3", &shared_secret]);
    for index in 0..20 {
        if xor[index] != req2[index] ^ req3[index] {
            return Err(invalid("MSE torrent check failed"));
        }
    }
    let mut verification = [0u8; 8];
    read_encrypted(&mut stream, &mut decrypt, &mut verification)?;
    if verification != [0u8; 8] {
        return Err(invalid("bad MSE VC"));
    }
    let mut provide = [0u8; 4];
    read_encrypted(&mut stream, &mut decrypt, &mut provide)?;
    if u32::from_be_bytes(provide) & CRYPTO_RC4 == 0 {
        return Err(invalid("peer offered no supported crypto mode"));
    }
    let mut length = [0u8; 2];
    read_encrypted(&mut stream, &mut decrypt, &mut length)?;
    let initial = u16::from_be_bytes(length) as usize;
    let mut initial_payload = vec![0u8; initial];
    read_encrypted(&mut stream, &mut decrypt, &mut initial_payload)?;

    // Our reply: the verification constant, RC4 selected, and padding
    // (PadD). No initial payload — the BitTorrent handshake we send next
    // is the reply to what `initial_payload` already carried.
    let pad_len = (util::random_u32() % 512) as usize;
    let mut reply = Vec::with_capacity(8 + 4 + 2 + pad_len);
    reply.extend_from_slice(&[0u8; 8]);
    reply.extend_from_slice(&CRYPTO_RC4.to_be_bytes());
    reply.extend_from_slice(&(pad_len as u16).to_be_bytes());
    reply.extend_from_slice(&util::random_bytes(pad_len));
    encrypt.apply(&mut reply);
    stream.write_all(&reply)?;

    Ok((
        EncryptedStream {
            inner: stream,
            encrypt,
            decrypt,
        },
        initial_payload,
    ))
}

#[cfg(test)]
mod tests;
