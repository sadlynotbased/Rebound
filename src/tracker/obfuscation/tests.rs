use super::*;
use crate::util::{hex_decode, hex_encode};

fn bytes(hex: &str) -> Vec<u8> {
    hex_decode(hex).unwrap()
}

fn hash(hex: &str) -> [u8; 20] {
    bytes(hex).try_into().unwrap()
}

#[test]
fn sha_ih_is_the_double_hash() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    // The info hash already went through SHA-1 once; `sha_ih` hashes it again.
    assert_eq!(sha_ih(&info_hash), crate::sha1::sha1(&info_hash));
    assert_ne!(sha_ih(&info_hash), info_hash);
}

#[test]
fn without_an_iv_the_info_hash_is_the_key() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    assert_eq!(key(&info_hash, None), info_hash);
}

#[test]
fn derives_the_key_from_an_iv() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    let iv = bytes("00112233445566778899aabbccddeeff");
    let mut input = info_hash.to_vec();
    input.extend_from_slice(&iv);
    assert_eq!(key(&info_hash, Some(&iv)), crate::sha1::sha1(&input));
}

#[test]
fn rc4_matches_a_known_vector() {
    // The RC4 keystream for the key "Key" starts with these bytes.
    assert_eq!(hex_encode(&rc4(b"Key", 9)), "eb9f7781b734ca72a7");
}

#[test]
fn xor_wraps_the_mask_like_the_spec_example() {
    let data = bytes("00112233445566778899");
    let mask = bytes("010203");
    assert_eq!(
        xor_with_mask(&data, &mask, 0).unwrap(),
        bytes("01132132465667758b98")
    );
    // Starting inside the mask shifts it, and it wraps at the end.
    assert_eq!(
        xor_with_mask(&data, &mask, 1).unwrap(),
        bytes("0212233147546474899b")
    );
}

#[test]
fn obfuscates_ipv4_peer_lists() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    let plaintext = bytes("c00002011ae1cb00710f2b");
    let (i_param, n_param) = obscure_params(&info_hash, None, 1, 2);
    let ciphertext = obfuscate_peers(
        &plaintext,
        &info_hash,
        None,
        Some(i_param),
        Some(n_param),
        IPV4_PEER_SIZE,
    )
    .unwrap();
    assert_ne!(ciphertext, plaintext);
    assert_eq!(
        deobfuscate_peers(
            &ciphertext,
            &info_hash,
            None,
            Some(i_param),
            Some(n_param),
            IPV4_PEER_SIZE,
        )
        .unwrap(),
        plaintext
    );
}

#[test]
fn deobfuscates_ipv6_peer_lists_in_place() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    let plaintext = bytes(
        "20010db80000000000000000000000011ae1\
         20010db80000000000000000000000021ae2\
         20010db80000000000000000000000031ae3",
    );
    let (i_param, n_param) = obscure_params(&info_hash, None, 2, 3);
    let ciphertext = obfuscate_peers(
        &plaintext,
        &info_hash,
        None,
        Some(i_param),
        Some(n_param),
        IPV6_PEER_SIZE,
    )
    .unwrap();
    assert_eq!(
        deobfuscate_peers(
            &ciphertext,
            &info_hash,
            None,
            Some(i_param),
            Some(n_param),
            IPV6_PEER_SIZE,
        )
        .unwrap(),
        plaintext
    );
}

#[test]
fn deobfuscates_when_i_and_n_are_omitted() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    let plaintext = bytes("c00002011ae1cb00710f2b37c8d906081ae1");
    let ciphertext =
        obfuscate_peers(&plaintext, &info_hash, None, None, None, IPV4_PEER_SIZE).unwrap();
    assert_eq!(
        deobfuscate_peers(&ciphertext, &info_hash, None, None, None, IPV4_PEER_SIZE).unwrap(),
        plaintext
    );
}

#[test]
fn rejects_malformed_obfuscation_parameters() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    let data = bytes("c00002011ae1");
    // Only one of i/n.
    assert!(deobfuscate_peers(&data, &info_hash, None, Some(1), None, 6).is_none());
    assert!(deobfuscate_peers(&data, &info_hash, None, None, Some(1), 6).is_none());
    // n decodes to zero.
    let (x, y) = reserved_values(&info_hash, None).unwrap();
    assert!(deobfuscate_peers(&data, &info_hash, None, Some(x), Some(y), 6).is_none());
    // An absurd mask length is refused rather than allocated.
    assert!(deobfuscate_peers(&data, &info_hash, None, Some(0), Some(u32::MAX ^ y), 6).is_none());
    // Unknown entry size.
    assert!(deobfuscate_peers(&data, &info_hash, None, None, None, 0).is_none());
}

#[test]
fn empty_peer_list_is_fine() {
    let info_hash = hash("0123456789abcdef0123456789abcdef01234567");
    assert_eq!(
        deobfuscate_peers(&[], &info_hash, None, None, None, 6).unwrap(),
        Vec::<u8>::new()
    );
}
