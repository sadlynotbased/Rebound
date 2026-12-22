use super::*;
use std::net::{TcpListener, TcpStream};
use std::thread;

#[test]
fn rc4_known_answer() {
    let mut cipher = Rc4::new(b"Key");
    let mut data = *b"Plaintext";
    cipher.apply(&mut data);
    assert_eq!(data, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);
}

#[test]
fn mod_pow_known_answers() {
    let exponent: [u8; 20] = util::hex_decode("0123456789abcdef0123456789abcdef01234567")
        .unwrap()
        .try_into()
        .unwrap();
    let result = mod_pow(&[2], &exponent);
    assert_eq!(
        util::hex_encode(&result),
        "0ac686f018c221e32d3267dabc909c7571d6daac3a982ff99474cd5f0a22dc56\
         db7b038471dd21fda504be65097fc946114b8101a427a5235102bf2252bb3678\
         67770711d3ac421c9a8fbd8f282f35e4b849828f205338607d6b5229fbd887e5"
    );

    let base = util::hex_decode("1234567890abcdef").unwrap();
    let result = mod_pow(&base, &exponent);
    assert_eq!(
        util::hex_encode(&result),
        "6e9c6648a3bf3a6db2cb31e671b7b49a5562650c13747c68878fc862fb183d8c\
         5b6352f3c6242210a4bff6535b817ed338526bf0521cfffa0e1ee88bcc4b41b0\
         ec1d5cbff693e0d9bcc4f628d4e40f2bad509bbd597a1ff506a55d195d676213"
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

#[test]
fn mse_handshake_between_two_sides() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let info_hash = [9u8; 20];

    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();

        let mut remote_public = [0u8; 96];
        socket.read_exact(&mut remote_public).unwrap();
        let private_key = random_private_key();
        let public_key = mod_pow(&[2], &private_key);
        socket.write_all(&public_key).unwrap();
        let shared = mod_pow(&remote_public, &private_key);

        let mut req1 = [0u8; 20];
        socket.read_exact(&mut req1).unwrap();
        assert_eq!(req1, hash(&[b"req1", &shared]));

        let secret_key = hash(&[b"key", &shared]);
        let req2 = hash(&[b"req2", &secret_key]);
        let req3 = hash(&[b"req3", &shared]);
        let reply: Vec<u8> = req2.iter().zip(req3.iter()).map(|(a, b)| a ^ b).collect();
        socket.write_all(&reply).unwrap();

        let mut encrypt = Rc4::new(&hash(&[b"keyB", &shared, &info_hash]));
        let mut decrypt = Rc4::new(&hash(&[b"keyA", &shared, &info_hash]));
        encrypt.discard(RC4_DISCARD);
        decrypt.discard(RC4_DISCARD);

        let mut header = [0u8; 14];
        read_encrypted(&mut socket, &mut decrypt, &mut header).unwrap();
        assert_eq!(header[..8], [0u8; 8]);
        let offered = u32::from_be_bytes(header[8..12].try_into().unwrap());
        assert_eq!(offered & CRYPTO_RC4, CRYPTO_RC4);
        let pad_len = u16::from_be_bytes(header[12..14].try_into().unwrap()) as usize;
        let mut tail = vec![0u8; pad_len + 2];
        read_encrypted(&mut socket, &mut decrypt, &mut tail).unwrap();
        assert_eq!(u16::from_be_bytes(tail[pad_len..].try_into().unwrap()), 0);

        let mut answer = Vec::new();
        answer.extend_from_slice(&[0u8; 8]);
        answer.extend_from_slice(&CRYPTO_RC4.to_be_bytes());
        answer.extend_from_slice(&0u16.to_be_bytes());
        answer.extend_from_slice(&0u16.to_be_bytes());
        encrypt.apply(&mut answer);
        socket.write_all(&answer).unwrap();

        // The stream is now encrypted in both directions.
        let mut plain = [0u8; 5];
        read_encrypted(&mut socket, &mut decrypt, &mut plain).unwrap();
        assert_eq!(&plain, b"hello");
        let mut response = *b"world";
        encrypt.apply(&mut response);
        socket.write_all(&response).unwrap();
    });

    let stream = TcpStream::connect(address).unwrap();
    let mut client = connect(stream, &info_hash).unwrap();
    client.write_all(b"hello").unwrap();
    let mut response = [0u8; 5];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"world");
    server.join().unwrap();
}
