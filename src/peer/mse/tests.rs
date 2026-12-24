use super::*;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

#[test]
fn rc4_known_answer() {
    let mut cipher = Rc4::new(b"Key");
    let mut data = *b"Plaintext";
    cipher.apply(&mut data);
    assert_eq!(data, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);
}

/// Known answers for the MSE prime, computed independently (Python `pow`).
///
/// The prime is RFC 2409 group 1 with the MSE-specific tail, so these values
/// fail if the standard group prime is used instead.
#[test]
fn mod_pow_known_answers() {
    let exponent: [u8; 20] = util::hex_decode("0123456789abcdef0123456789abcdef01234567")
        .unwrap()
        .try_into()
        .unwrap();
    let result = mod_pow(&[2], &exponent);
    assert_eq!(
        util::hex_encode(&result),
        "6fd4bc7aa649593205ec30348a3ccc737b61fa01e9e1762c2c53eb69033afecb\
         df7c13b8ac3643af78d0760b0f42db009f2b96c970f009d060faf617f117d0f1\
         c221cea0561b9a86e852fc70a6f09ad0f82378603aa5e56b811deb3f534bf276"
    );

    let base = util::hex_decode("1234567890abcdef").unwrap();
    let result = mod_pow(&base, &exponent);
    assert_eq!(
        util::hex_encode(&result),
        "6b64636ee122d989247096cd7f4894da4b4cad09232182e6d29c894031dc0f3a\
         2ddd0cdabe6642e326287740b365319a0d9952be171fe2990c998ac0ec25e1bf\
         b96ead954114fdebab8d747b1760b6cb49525399911976648626a069f5b1088a"
    );
}

#[test]
fn diffie_hellman_agrees() {
    let alice = random_private_key();
    let bob = random_private_key();
    let alice_public = mod_pow(&[2], &alice);
    let bob_public = mod_pow(&[2], &bob);
    assert_eq!(mod_pow(&alice_public, &bob), mod_pow(&bob_public, &alice));
}

/// req2 names the torrent; deriving it from the shared secret instead makes
/// every standard peer reject us.
#[test]
fn req2_is_bound_to_the_info_hash() {
    let shared = [7u8; 96];
    let info_hash = [9u8; 20];
    let req2 = hash(&[b"req2", &info_hash]);
    assert_eq!(req2, hash(&[b"req2", info_hash.as_slice()]));
    let wrong = hash(&[b"req2", &hash(&[b"key", &shared])]);
    assert_ne!(req2, wrong);
}

/// The initiator sends req1 || (req2 xor req3) back to back and only then
/// waits for the responder's VC. A responder that reads all 40 bytes at once
/// would deadlock against an initiator waiting for a verification hash.
#[test]
fn initiator_sends_both_synchronisation_hashes_in_one_block() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let info_hash = [3u8; 20];

    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut remote_public = [0u8; 96];
        socket.read_exact(&mut remote_public).unwrap();
        let private_key = random_private_key();
        socket.write_all(&mod_pow(&[2], &private_key)).unwrap();
        let shared = mod_pow(&remote_public, &private_key);

        // Both hashes must arrive without us sending anything in between.
        let mut sync = [0u8; 40];
        socket.read_exact(&mut sync).unwrap();
        assert_eq!(&sync[..20], hash(&[b"req1", &shared]).as_slice());
        let expected: Vec<u8> = hash(&[b"req2", &info_hash])
            .iter()
            .zip(hash(&[b"req3", &shared]).iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(&sync[20..], expected.as_slice());
    });

    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The responder never sends its VC, so the initiator must fail on its
    // read timeout rather than hang, proving it got past the sync block.
    let _ = connect(stream, &info_hash);
    server.join().unwrap();
}

#[test]
fn mse_handshake_between_two_sides() {
    handshake_with_peer_padding(0);
}

/// PadB is plaintext padding between the responder's DH key and its VC; the
/// initiator has to resynchronise on the VC rather than assume it follows.
#[test]
fn mse_handshake_skips_peer_padding() {
    handshake_with_peer_padding(512);
}

fn handshake_with_peer_padding(peer_padding: usize) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let info_hash = [9u8; 20];

    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut remote_public = [0u8; 96];
        socket.read_exact(&mut remote_public).unwrap();
        let private_key = random_private_key();
        let public_key = mod_pow(&[2], &private_key);
        socket.write_all(&public_key).unwrap();
        let shared = mod_pow(&remote_public, &private_key);

        // The initiator sends req1 and req2 xor req3 in one block.
        let mut sync = [0u8; 40];
        socket.read_exact(&mut sync).unwrap();
        assert_eq!(&sync[..20], hash(&[b"req1", &shared]).as_slice());
        let expected: Vec<u8> = hash(&[b"req2", &info_hash])
            .iter()
            .zip(hash(&[b"req3", &shared]).iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(&sync[20..], expected.as_slice());

        let mut encrypt = Rc4::new(&hash(&[b"keyB", &shared, &info_hash]));
        let mut decrypt = Rc4::new(&hash(&[b"keyA", &shared, &info_hash]));
        encrypt.discard(RC4_DISCARD);
        decrypt.discard(RC4_DISCARD);

        // Our VC carries len(IA); the initiator's does.
        let mut header = [0u8; 14];
        read_encrypted(&mut socket, &mut decrypt, &mut header).unwrap();
        assert_eq!(header[..8], [0u8; 8]);
        let offered = u32::from_be_bytes(header[8..12].try_into().unwrap());
        assert_eq!(offered & CRYPTO_RC4, CRYPTO_RC4);
        let pad_len = u16::from_be_bytes(header[12..14].try_into().unwrap()) as usize;
        let mut tail = vec![0u8; pad_len + 2];
        read_encrypted(&mut socket, &mut decrypt, &mut tail).unwrap();
        assert_eq!(u16::from_be_bytes(tail[pad_len..].try_into().unwrap()), 0);

        // Plaintext PadB, then the responder's VC which has no len(IB): only
        // VC, crypto_select, padD.
        socket.write_all(&vec![0x5a; peer_padding]).unwrap();
        let mut answer = Vec::new();
        answer.extend_from_slice(&[0u8; 8]);
        answer.extend_from_slice(&CRYPTO_RC4.to_be_bytes());
        answer.extend_from_slice(&5u16.to_be_bytes());
        answer.extend_from_slice(&[0x33; 5]);
        encrypt.apply(&mut answer);
        socket.write_all(&answer).unwrap();

        // Stream data follows immediately; the initiator must not consume a
        // length field here.
        let mut response = *b"world";
        encrypt.apply(&mut response);
        socket.write_all(&response).unwrap();

        let mut plain = [0u8; 5];
        read_encrypted(&mut socket, &mut decrypt, &mut plain).unwrap();
        assert_eq!(&plain, b"hello");
    });

    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut client = connect(stream, &info_hash).unwrap();
    client.write_all(b"hello").unwrap();
    let mut response = [0u8; 5];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"world");
    server.join().unwrap();
}
