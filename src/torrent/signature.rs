//! BEP 35 signature parsing and Ed25519 certificate verification.

use super::types::TorrentSignature;
use crate::bencode::Value;
use ring::signature::{UnparsedPublicKey, ED25519};

/// Read the top-level `signature` and `certificate` fields.
///
/// This is the Ed25519 profile of BEP 35 used by Rebound: the signature
/// covers exactly the raw info dictionary bytes and the certificate carries
/// the signing public key. Anything malformed yields `None` or an unverified
/// signature instead of failing the whole torrent.
pub(super) fn parse_signature(value: &Value, info: &[u8]) -> Option<TorrentSignature> {
    let signature = value.get("signature")?.as_bytes()?.to_vec();
    let certificate = value
        .get("certificate")
        .and_then(Value::as_bytes)
        .map(<[u8]>::to_vec);
    let verified = certificate
        .as_deref()
        .and_then(certificate_public_key)
        .map(|key| verify_ed25519(&key, info, &signature))
        .unwrap_or(false);
    Some(TorrentSignature {
        certificate,
        signature,
        verified,
    })
}

/// Whether `signature` is a valid Ed25519 signature of `message` by `key`.
fn verify_ed25519(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(message, signature)
        .is_ok()
}

/// DER tag for a SEQUENCE, the only structure the certificate walk needs.
const DER_SEQUENCE: u8 = 0x30;
/// DER tag for an OBJECT IDENTIFIER.
const DER_OID: u8 = 0x06;
/// DER tag for a BIT STRING.
const DER_BIT_STRING: u8 = 0x03;
/// DER encoding of the Ed25519 object identifier (1.3.101.112).
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];
/// Maximum SEQUENCE nesting followed inside a certificate.
const MAX_CERTIFICATE_DEPTH: usize = 16;

/// Extract the Ed25519 public key from a DER-encoded X.509 certificate.
///
/// Certificates are searched for a SubjectPublicKeyInfo sequence holding the
/// Ed25519 algorithm identifier followed by a 32-byte BIT STRING. Unknown or
/// malformed structures simply return `None`.
fn certificate_public_key(certificate: &[u8]) -> Option<[u8; 32]> {
    find_ed25519_key(certificate, 0)
}

/// Walk DER TLVs looking for an Ed25519 SubjectPublicKeyInfo.
fn find_ed25519_key(data: &[u8], depth: usize) -> Option<[u8; 32]> {
    if depth > MAX_CERTIFICATE_DEPTH {
        return None;
    }
    let mut rest = data;
    while let Some((tag, value, next)) = der_tlv(rest) {
        if tag == DER_SEQUENCE {
            if let Some(key) = ed25519_spki(value) {
                return Some(key);
            }
            if let Some(key) = find_ed25519_key(value, depth + 1) {
                return Some(key);
            }
        }
        rest = next;
    }
    None
}

/// Decode a SubjectPublicKeyInfo whose algorithm is Ed25519.
fn ed25519_spki(sequence: &[u8]) -> Option<[u8; 32]> {
    let (algorithm_tag, algorithm, rest) = der_tlv(sequence)?;
    if algorithm_tag != DER_SEQUENCE {
        return None;
    }
    let (oid_tag, oid, _) = der_tlv(algorithm)?;
    if oid_tag != DER_OID || oid != ED25519_OID {
        return None;
    }
    let (bits_tag, bits, _) = der_tlv(rest)?;
    if bits_tag != DER_BIT_STRING || bits.len() != 33 || bits[0] != 0 {
        return None;
    }
    bits[1..].try_into().ok()
}

/// Split one DER tag-length-value triple into tag, value and the remainder.
fn der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    // High-tag-number form is not used by the structures we inspect.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first & 0x80 == 0 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() {
            return None;
        }
        if count > rest.len() {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let mut length = 0usize;
        for &byte in bytes {
            length = length.checked_mul(256)?.checked_add(byte as usize)?;
        }
        (length, rest)
    };
    if length > rest.len() {
        return None;
    }
    let (value, rest) = rest.split_at(length);
    Some((tag, value, rest))
}
