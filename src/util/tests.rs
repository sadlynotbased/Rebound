use super::*;

#[test]
fn hex_roundtrip() {
    let bytes = [0x00, 0x0f, 0xa5, 0xff];
    assert_eq!(hex_encode(&bytes), "000fa5ff");
    assert_eq!(hex_decode("000fa5ff").unwrap(), bytes);
    assert!(hex_decode("0g").is_none());
    assert!(hex_decode("abc").is_none());
}

#[test]
fn percent_codec() {
    let encoded = percent_encode(&[0x12, 0x34, b'a', b'-', b' ', 0xff]);
    assert_eq!(encoded, "%124a- %FF".replace(' ', "%20"));
    assert_eq!(
        percent_decode(&encoded),
        vec![0x12, 0x34, b'a', b'-', b' ', 0xff]
    );
}

#[test]
fn percent_decode_keeps_invalid_escapes() {
    assert_eq!(percent_decode("100%"), b"100%");
    assert_eq!(percent_decode("%zz"), b"%zz");
    assert_eq!(percent_decode("%41"), b"A");
}

#[test]
fn random_bytes_are_filled() {
    assert_eq!(random_bytes(20).len(), 20);
    assert_ne!(random_u32(), random_u32() | 1 << 31);
}
