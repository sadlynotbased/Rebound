use super::*;

#[test]
fn roundtrip_with_reserved_bits() {
    let info_hash = [7u8; 20];
    let peer_id = [9u8; 20];
    let mut buffer = Vec::new();
    write(&mut buffer, &info_hash, &peer_id, true, true).unwrap();
    assert_eq!(buffer.len(), 68);
    assert_eq!(buffer[0], 19);

    let handshake = read(&mut buffer.as_slice(), &info_hash).unwrap();
    assert_eq!(handshake.info_hash, info_hash);
    assert_eq!(handshake.peer_id, peer_id);
    assert_eq!(handshake.reserved[5] & 0x10, 0x10);
    assert_eq!(handshake.reserved[7] & 0x01, 0x01);
    assert_eq!(handshake.reserved[7] & 0x04, 0x04);
}

#[test]
fn v2_handshake_uses_the_truncated_sha256_hash() {
    let full = [0xa5u8; 32];
    let peer_id = [9u8; 20];
    let mut buffer = Vec::new();
    write_v2(&mut buffer, &full, &peer_id, true, false).unwrap();
    assert_eq!(buffer.len(), 68);
    // Reserved bytes start at offset 20, so V2_BIT is buffer[27].
    assert_eq!(buffer[27] & 0x10, 0x10);
    assert_eq!(&buffer[28..48], &full[..20]);

    let handshake = read_v2(&mut buffer.as_slice(), &full).unwrap();
    assert_eq!(handshake.info_hash, truncate_sha256(&full));
    assert_eq!(handshake.peer_id, peer_id);
    assert!(handshake.supports_v2());
    assert!(handshake.matches_v2(&full));
    assert!(supports_v2(&handshake.reserved));
}

#[test]
fn read_v2_rejects_a_different_hash() {
    let mut buffer = Vec::new();
    write_v2(&mut buffer, &[1u8; 32], &[2u8; 20], false, false).unwrap();
    let error = read_v2(&mut buffer.as_slice(), &[3u8; 32]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn v1_handshake_does_not_set_the_v2_bit() {
    let mut buffer = Vec::new();
    write(&mut buffer, &[7u8; 20], &[9u8; 20], false, false).unwrap();
    assert_eq!(buffer[27] & 0x10, 0);
}

#[test]
fn rejects_mismatched_info_hash() {
    let mut buffer = Vec::new();
    write(&mut buffer, &[1u8; 20], &[2u8; 20], false, false).unwrap();
    let error = read(&mut buffer.as_slice(), &[3u8; 20]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn rejects_bad_protocol() {
    let mut buffer = vec![19];
    buffer.extend_from_slice(b"NotBitTorrentProto");
    buffer.extend_from_slice(&[0u8; 8 + 20 + 20]);
    assert!(read(&mut buffer.as_slice(), &[0u8; 20]).is_err());
}
