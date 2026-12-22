use super::*;

#[test]
fn peer_ids_are_twenty_bytes_and_random() {
    let first = generate_peer_id();
    let second = generate_peer_id();
    assert_eq!(first.len(), 20);
    assert_eq!(&first[..8], b"-RB0100-");
    assert_ne!(first, second);
    assert!(first[8..].iter().all(|byte| byte.is_ascii_alphanumeric()));
}

#[test]
fn v2_handshake_roundtrips_through_a_fake_peer() {
    use std::net::TcpListener;
    use std::thread;

    let full = [0x5au8; 32];
    let truncated = handshake::truncate_sha256(&full);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        // The client tries MSE first; drop those connections and answer
        // the first plaintext BitTorrent handshake.
        loop {
            let (mut socket, _) = listener.accept().unwrap();
            let mut header = [0u8; 20];
            let mut read = 0;
            while read < header.len() {
                match socket.peek(&mut header[read..]) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => read += count,
                }
            }
            if read == header.len() && header[0] == 19 && &header[1..] == handshake::PROTOCOL {
                let received = handshake::read_v2(&mut socket, &full).unwrap();
                assert_eq!(received.info_hash, truncated);
                assert!(received.supports_v2());
                handshake::write_v2(&mut socket, &full, &[b'S'; 20], true, false).unwrap();
                return;
            }
        }
    });
    let (_, received) =
        connect_with_handshake_v2(address, &full, &[b'C'; 20], Duration::from_secs(5)).unwrap();
    assert_eq!(received.peer_id, [b'S'; 20]);
    assert!(received.supports_v2());
    assert!(received.matches_v2(&full));
    server.join().unwrap();
}
