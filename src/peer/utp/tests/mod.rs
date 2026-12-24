//! Tests for the uTP codec, sequence arithmetic and loopback transport.

mod congestion;

use super::seq::seq_before;
use super::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn sample(kind: PacketType) -> Packet {
    Packet {
        kind,
        connection_id: 0x1234,
        timestamp: 1,
        timestamp_difference: 2,
        window: 3,
        seq: 4,
        ack: 5,
        sack: None,
        payload: b"payload".to_vec(),
    }
}

#[test]
fn packets_roundtrip() {
    for kind in [
        PacketType::Data,
        PacketType::Fin,
        PacketType::State,
        PacketType::Reset,
        PacketType::Syn,
    ] {
        let packet = sample(kind);
        assert_eq!(Packet::decode(&packet.encode()), Some(packet));
    }
}

#[test]
fn selective_ack_is_parsed() {
    let mut packet = sample(PacketType::State);
    packet.sack = Some(vec![0b0000_0010, 0, 0, 0]);
    let decoded = Packet::decode(&packet.encode()).unwrap();
    assert_eq!(decoded.sack, Some(vec![0b0000_0010, 0, 0, 0]));
}

#[test]
fn rejects_short_or_wrong_version_packets() {
    assert!(Packet::decode(&[0u8; 19]).is_none());
    let mut bytes = sample(PacketType::Data).encode();
    bytes[0] = (PacketType::Data as u8) << 4 | 2;
    assert!(Packet::decode(&bytes).is_none());
}

#[test]
fn sequence_comparison_wraps() {
    assert!(seq_before(65534, 1));
    assert!(!seq_before(1, 65534));
    assert!(seq_before(5, 6));
    assert!(!seq_before(6, 5));
}

/// Exchange bytes with a hand-written responder over loopback.
#[test]
fn transfers_data_over_loopback() {
    let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = responder.local_addr().unwrap();
    responder
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let server = thread::spawn(move || {
        let mut buffer = [0u8; 2048];
        let (size, from) = responder.recv_from(&mut buffer).unwrap();
        let syn = Packet::decode(&buffer[..size]).unwrap();
        assert_eq!(syn.kind, PacketType::Syn);
        let connection_id = syn.connection_id;

        let state = Packet {
            kind: PacketType::State,
            connection_id,
            timestamp: 0,
            timestamp_difference: 0,
            window: RECEIVE_WINDOW,
            seq: 1000,
            ack: syn.seq,
            sack: None,
            payload: Vec::new(),
        };
        responder.send_to(&state.encode(), from).unwrap();

        // Receive one data packet and acknowledge it, then send a reply.
        let mut received = Vec::new();
        let reply_seq = 1000u16;
        loop {
            let (size, from) = responder.recv_from(&mut buffer).unwrap();
            let packet = Packet::decode(&buffer[..size]).unwrap();
            if packet.kind != PacketType::Data {
                continue;
            }
            // Data from the initiator carries the connection id one above
            // the SYN's, as libtorrent expects.
            assert_eq!(packet.connection_id, connection_id.wrapping_add(1));
            let peer_ack = packet.seq;
            received.extend_from_slice(&packet.payload);
            let ack = Packet {
                kind: PacketType::State,
                connection_id,
                timestamp: 0,
                timestamp_difference: 0,
                window: RECEIVE_WINDOW,
                seq: reply_seq,
                ack: packet.seq,
                sack: None,
                payload: Vec::new(),
            };
            responder.send_to(&ack.encode(), from).unwrap();
            if received == b"hello uTP" {
                let reply = Packet {
                    kind: PacketType::Data,
                    connection_id,
                    timestamp: 0,
                    timestamp_difference: 0,
                    window: RECEIVE_WINDOW,
                    // A STATE does not consume a sequence number, so the
                    // first DATA reuses the STATE's sequence.
                    seq: reply_seq,
                    ack: peer_ack,
                    sack: None,
                    payload: b"hi back".to_vec(),
                };
                responder.send_to(&reply.encode(), from).unwrap();
                break;
            }
        }
    });

    let mut stream = UtpStream::connect(address, Duration::from_secs(5)).unwrap();
    stream.write_all(b"hello uTP").unwrap();
    let mut reply = [0u8; 7];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"hi back");
    drop(stream);
    server.join().unwrap();
}

/// Our own connect implementation talks to our own listener.
#[test]
fn listener_accepts_and_exchanges_data() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        let mut request = [0u8; 9];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"hello uTP");
        stream.write_all(b"hi back").unwrap();
    });

    let mut client = UtpStream::connect(address, Duration::from_secs(5)).unwrap();
    client.write_all(b"hello uTP").unwrap();
    let mut reply = [0u8; 7];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"hi back");
    drop(client);
    server.join().unwrap();
}

/// Garbage on the listening port must not disturb later connections.
#[test]
fn listener_ignores_malformed_datagrams() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr();
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    attacker.send_to(&[0xff; 3], address).unwrap();
    attacker.send_to(&[0u8; 19], address).unwrap();
    let mut bogus = sample(PacketType::Data).encode();
    bogus[0] = (PacketType::Data as u8) << 4 | 2;
    attacker.send_to(&bogus, address).unwrap();

    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
    });
    let mut client = UtpStream::connect(address, Duration::from_secs(5)).unwrap();
    client.write_all(b"ping").unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    drop(client);
    server.join().unwrap();
}

/// Forward datagrams between a client and a listener, dropping the first
/// data packet and briefly holding back another so uTP has to recover.
#[test]
fn listener_recovers_from_dropped_and_reordered_packets() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = listener.local_addr();
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").unwrap();
    front
        .set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    back.set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    let front_addr = front.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let relay_stop = Arc::clone(&stop);
    let relay = thread::spawn(move || {
        let mut client: Option<SocketAddr> = None;
        let mut client_data = 0usize;
        let mut server_data = 0usize;
        let mut dropped = false;
        let mut held: Option<(Vec<u8>, SocketAddr, Instant)> = None;
        let mut held_once = false;
        let mut buffer = [0u8; 2048];
        let is_data = |bytes: &[u8]| {
            Packet::decode(bytes)
                .map(|packet| packet.kind == PacketType::Data && !packet.payload.is_empty())
                .unwrap_or(false)
        };
        while !relay_stop.load(Ordering::Relaxed) {
            if let Ok((size, from)) = front.recv_from(&mut buffer) {
                client = Some(from);
                let data = buffer[..size].to_vec();
                if is_data(&data) {
                    client_data += 1;
                    // Lose one packet after the stream is established.
                    if client_data == 2 && !dropped {
                        dropped = true;
                        continue;
                    }
                }
                let _ = back.send_to(&data, server_addr);
            }
            if let Ok((size, _)) = back.recv_from(&mut buffer) {
                let Some(client) = client else { continue };
                let data = buffer[..size].to_vec();
                if let Some((held_data, held_to, _)) = held.take() {
                    let _ = front.send_to(&data, held_to);
                    let _ = front.send_to(&held_data, held_to);
                } else {
                    if is_data(&data) {
                        server_data += 1;
                        // Hold one packet back so the next overtakes it.
                        if server_data == 2 && !held_once {
                            held_once = true;
                            held = Some((data, client, Instant::now()));
                            continue;
                        }
                    }
                    let _ = front.send_to(&data, client);
                }
            }
            // Never hold a packet for long: that would just stall the test.
            if let Some((_, _, at)) = &held {
                if at.elapsed() > Duration::from_millis(20) {
                    if let Some((data, to, _)) = held.take() {
                        let _ = front.send_to(&data, to);
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
    });

    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        let mut request = vec![0u8; 4096];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request, vec![0x5a; 4096]);
        stream.write_all(&vec![0xa5; 4096]).unwrap();
        // Stay alive until the client closes so queued data can be
        // retransmitted if the relay loses it.
        let mut tail = [0u8; 1];
        let _ = stream.read(&mut tail);
    });

    let mut client = UtpStream::connect(front_addr, Duration::from_secs(10)).unwrap();
    client.write_all(&vec![0x5a; 4096]).unwrap();
    let mut reply = vec![0u8; 4096];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, vec![0xa5; 4096]);
    drop(client);
    server.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    relay.join().unwrap();
}

/// Bind an unrelated UDP socket that plays the holepunch target.
fn punch_target() -> UdpSocket {
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    target
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    target
}

/// A punch must leave from the connection's own socket port, not a fresh one:
/// that port is the NAT mapping the peer was told about.
#[test]
fn punch_probes_use_the_connections_socket_port() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let client = UtpStream::connect(listener.local_addr(), Duration::from_secs(5)).unwrap();
    let server = listener.accept().unwrap();
    let target = punch_target();
    let target_addr = target.local_addr().unwrap();
    let local = client.local_addr();

    let sent = client.punch(target_addr, 3).unwrap();
    assert_eq!(sent, 3);
    let mut buffer = [0u8; 2048];
    for _ in 0..sent {
        let (size, from) = target.recv_from(&mut buffer).unwrap();
        assert_eq!(from, local, "probe left from a different socket");
        let packet = Packet::decode(&buffer[..size]).unwrap();
        assert_eq!(packet.kind, PacketType::Syn);
    }
    drop(server);
    drop(client);
}

/// An accepted connection shares the listener's socket, so its probes use
/// the listener's port too.
#[test]
fn punch_from_a_shared_connection_uses_the_listener_port() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr();
    let client = UtpStream::connect(address, Duration::from_secs(5)).unwrap();
    let server = listener.accept().unwrap();
    let target = punch_target();
    let target_addr = target.local_addr().unwrap();

    assert_eq!(server.punch(target_addr, 2).unwrap(), 2);
    let mut buffer = [0u8; 2048];
    let (_, from) = target.recv_from(&mut buffer).unwrap();
    assert_eq!(from.port(), address.port());
    drop(server);
    drop(client);
}

/// The probe count is capped no matter what the caller asks for.
#[test]
fn punch_probes_are_bounded() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let client = UtpStream::connect(listener.local_addr(), Duration::from_secs(5)).unwrap();
    let server = listener.accept().unwrap();
    let target = punch_target();
    let target_addr = target.local_addr().unwrap();

    let started = Instant::now();
    assert_eq!(
        client.punch(target_addr, u32::MAX).unwrap(),
        MAX_PUNCH_PROBES
    );
    // Fire-and-forget: bounded in time as well as in probe count.
    assert!(started.elapsed() < Duration::from_secs(2));
    let mut buffer = [0u8; 2048];
    for _ in 0..MAX_PUNCH_PROBES {
        target.recv_from(&mut buffer).unwrap();
    }
    drop(server);
    drop(client);
}

/// The cloneable write half drives the same socket, and no-op requests send
/// nothing at all.
#[test]
fn writer_punches_and_empty_requests_are_ignored() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let client = UtpStream::connect(listener.local_addr(), Duration::from_secs(5)).unwrap();
    let server = listener.accept().unwrap();
    let target = punch_target();
    let target_addr = target.local_addr().unwrap();

    assert_eq!(client.punch(target_addr, 0).unwrap(), 0);
    assert_eq!(client.punch("0.0.0.0:0".parse().unwrap(), 4).unwrap(), 0);
    assert_eq!(client.writer().punch(target_addr, 1).unwrap(), 1);
    let mut buffer = [0u8; 2048];
    let (_, from) = target.recv_from(&mut buffer).unwrap();
    assert_eq!(from, client.local_addr());
    drop(server);
    drop(client);
}

/// Losing the very first data packet must not shift the whole stream: the
/// first packet seen out of order must not be accepted as if it were next.
#[test]
fn listener_recovers_when_first_data_packet_is_lost() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = listener.local_addr();
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").unwrap();
    front
        .set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    back.set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    let front_addr = front.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let relay_stop = Arc::clone(&stop);
    let relay = thread::spawn(move || {
        let mut client: Option<SocketAddr> = None;
        let mut data_seen = 0usize;
        let mut dropped = false;
        let mut buffer = [0u8; 2048];
        let is_data = |bytes: &[u8]| {
            Packet::decode(bytes)
                .map(|packet| packet.kind == PacketType::Data && !packet.payload.is_empty())
                .unwrap_or(false)
        };
        while !relay_stop.load(Ordering::Relaxed) {
            if let Ok((size, from)) = front.recv_from(&mut buffer) {
                client = Some(from);
                let data = buffer[..size].to_vec();
                if is_data(&data) {
                    data_seen += 1;
                    // Lose only the first data packet; later ones pass.
                    if data_seen == 1 && !dropped {
                        dropped = true;
                        continue;
                    }
                }
                let _ = back.send_to(&data, server_addr);
            }
            if let Ok((size, _)) = back.recv_from(&mut buffer) {
                if let Some(client) = client {
                    let _ = front.send_to(&buffer[..size], client);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
    });

    let payload: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
    let expected = payload.clone();
    let expected_len = expected.len();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut got = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(size) => got.extend_from_slice(&buffer[..size]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
            if got.len() >= expected_len {
                break;
            }
        }
        got
    });

    let mut client = UtpStream::connect(front_addr, Duration::from_secs(5)).unwrap();
    client.write_all(&payload).unwrap();
    let got = server.join().unwrap();
    drop(client);
    stop.store(true, Ordering::Relaxed);
    relay.join().unwrap();
    assert_eq!(got, expected);
}

/// A slow reader must not lose its connection: data delivered to the
/// application still counts against the receive window, so the driver applies
/// backpressure instead of closing when the reader falls behind.
#[test]
fn slow_reader_keeps_the_connection_open() {
    let listener = UtpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr();
    const BYTES: usize = 1100;
    let (written_tx, written_rx) = std::sync::mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        // One small write per byte: more messages than the old bounded
        // delivery channel could hold. Pacing keeps the UDP queues from
        // overflowing, so the test measures delivery backpressure rather
        // than loss recovery.
        for _ in 0..BYTES {
            stream.write_all(&[0x7e]).unwrap();
            thread::sleep(Duration::from_micros(200));
        }
        written_tx.send(()).unwrap();
        // Wait for the reader to finish before closing.
        let mut tail = [0u8; 1];
        let _ = stream.read(&mut tail);
    });
    let mut client = UtpStream::connect(address, Duration::from_secs(5)).unwrap();
    written_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // Let the driver deliver the backlog while nobody is reading.
    thread::sleep(Duration::from_millis(100));
    let mut got = vec![0u8; BYTES];
    client.read_exact(&mut got).unwrap();
    assert_eq!(got, vec![0x7e; BYTES]);
    drop(client);
    server.join().unwrap();
}
