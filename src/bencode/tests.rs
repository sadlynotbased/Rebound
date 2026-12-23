use super::*;

#[test]
fn decodes_known_encodings() {
    assert_eq!(decode(b"i42e").unwrap(), Value::Int(42));
    assert_eq!(decode(b"i-7e").unwrap(), Value::Int(-7));
    assert_eq!(decode(b"4:spam").unwrap(), Value::Bytes(b"spam".to_vec()));
    assert_eq!(
        decode(b"l4:spami3ee").unwrap(),
        Value::list(vec![Value::text("spam"), Value::int(3)])
    );
    let dict = decode(b"d3:cow3:moo4:spam4:eggse").unwrap();
    assert_eq!(dict.get("cow").unwrap().as_str(), Some("moo"));
    assert_eq!(dict.get("spam").unwrap().as_str(), Some("eggs"));
}

#[test]
fn roundtrips() {
    let value = Value::dict([
        ("announce", Value::text("http://tracker.example/announce")),
        (
            "info",
            Value::dict([
                ("length", Value::int(1234)),
                ("name", Value::text("file.bin")),
                ("piece length", Value::int(16384)),
                ("pieces", Value::bytes(vec![0xab; 20])),
            ]),
        ),
    ]);
    let encoded = encode_to_vec(&value);
    assert_eq!(decode(&encoded).unwrap(), value);
}

#[test]
fn dict_keys_are_sorted() {
    let value = Value::dict([("b", Value::int(1)), ("a", Value::int(2))]);
    assert_eq!(encode_to_vec(&value), b"d1:ai2e1:bi1ee");
}

#[test]
fn rejects_malformed_input() {
    assert_eq!(decode(b"i42"), Err(Error::UnexpectedEof));
    assert_eq!(decode(b"4:spa"), Err(Error::UnexpectedEof));
    assert_eq!(decode(b"i42ei").unwrap_err(), Error::TrailingData);
    assert_eq!(decode(b"x"), Err(Error::InvalidToken(b'x')));
    assert_eq!(decode(b"3:abc0:"), Err(Error::TrailingData));
    assert_eq!(decode(b"i1x2e"), Err(Error::InvalidInteger));
    assert_eq!(decode(b"d1:a"), Err(Error::UnexpectedEof));
}

#[test]
fn prefix_decoding_stops_at_value_end() {
    let (value, consumed) = decode_prefix(b"d1:ai1eeEXTRA").unwrap();
    assert_eq!(value.get("a").unwrap().as_int(), Some(1));
    assert_eq!(consumed, 8);
}

#[test]
fn field_spans_slice_the_original_bytes() {
    let info = Value::dict([("name", Value::text("x")), ("length", Value::int(3))]);
    let torrent = Value::dict([
        ("announce", Value::text("http://tracker")),
        ("info", info.clone()),
    ]);
    let encoded = encode_to_vec(&torrent);
    let (start, end) = field_span(&encoded, "info").unwrap().unwrap();
    assert_eq!(&encoded[start..end], encode_to_vec(&info).as_slice());
    assert_eq!(field_span(&encoded, "missing").unwrap(), None);
    assert!(field_span(b"i1e", "info").is_err());
}

#[test]
fn field_bytes_borrows_the_raw_value() {
    let info = Value::dict([("name", Value::text("x"))]);
    let encoded = encode_to_vec(&Value::dict([("info", info.clone())]));
    let raw = field_bytes(&encoded, "info").unwrap().unwrap();
    assert_eq!(raw, encode_to_vec(&info).as_slice());
    assert_eq!(field_bytes(&encoded, "missing").unwrap(), None);
    assert!(field_bytes(b"i1e", "info").is_err());
}

#[test]
fn field_span_agrees_with_decode_on_duplicate_keys() {
    // `decode` keeps the last duplicate key, so the raw span must be the last
    // one too: torrent parsing takes the info hash from the span but the
    // metadata from the decoded value.
    let data = b"d4:infoi1e4:infoi2ee";
    assert_eq!(
        decode(data).unwrap().get("info").and_then(Value::as_int),
        Some(2)
    );
    assert_eq!(field_bytes(data, "info").unwrap(), Some(b"i2e".as_slice()));
}

#[test]
fn depth_limit() {
    let deep = format!("{}e", "l".repeat(MAX_DEPTH + 5));
    assert_eq!(decode(deep.as_bytes()), Err(Error::TooDeep));
}
