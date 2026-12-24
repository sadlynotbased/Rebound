use super::*;
use crate::bencode::{self, Value};
use std::path::PathBuf;

fn info_dict(length: u64, piece_length: u64, piece_count: usize) -> Value {
    Value::dict([
        ("name", Value::text("example.bin")),
        ("length", Value::int(length as i64)),
        ("piece length", Value::int(piece_length as i64)),
        ("pieces", Value::bytes(vec![0xab; piece_count * 20])),
    ])
}

#[test]
fn parses_single_file_info() {
    let encoded = bencode::encode_to_vec(&info_dict(100, 32, 4));
    let info = parse_info(&encoded).unwrap();
    assert_eq!(info.name, "example.bin");
    assert!(!info.is_multi);
    assert_eq!(info.total_length, 100);
    assert_eq!(info.pieces.len(), 4);
    assert_eq!(info.piece_len(0), 32);
    assert_eq!(info.piece_len(3), 4);
    assert_eq!(info.files.len(), 1);
    // Without a `private` key the torrent is public.
    assert!(!info.private);
    assert!(!private_flag(&encoded).unwrap());
}

#[test]
fn parses_the_private_flag() {
    let mut value = info_dict(100, 32, 4);
    if let Value::Dict(fields) = &mut value {
        fields.insert(b"private".to_vec(), Value::int(1));
    }
    let encoded = bencode::encode_to_vec(&value);
    assert!(parse_info(&encoded).unwrap().private);
    assert!(private_flag(&encoded).unwrap());

    // Only 1 marks a torrent private; 0 and other values stay public.
    for flag in [0, 2] {
        let mut value = info_dict(100, 32, 4);
        if let Value::Dict(fields) = &mut value {
            fields.insert(b"private".to_vec(), Value::int(flag));
        }
        assert!(!parse_info(&bencode::encode_to_vec(&value)).unwrap().private);
    }
}

#[test]
fn parses_multi_file_info_with_padding() {
    let value = Value::dict([
        ("name", Value::text("folder")),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 40])),
        (
            "files",
            Value::list(vec![
                Value::dict([
                    ("length", Value::int(10)),
                    ("path", Value::list(vec![Value::text("a.txt")])),
                ]),
                Value::dict([
                    ("length", Value::int(6)),
                    (
                        "path",
                        Value::list(vec![Value::text(".pad"), Value::text("6")]),
                    ),
                    ("attr", Value::text("p")),
                ]),
                Value::dict([
                    ("length", Value::int(16)),
                    (
                        "path",
                        Value::list(vec![Value::text("sub"), Value::text("b.bin")]),
                    ),
                ]),
            ]),
        ),
    ]);
    let info = parse_info(&bencode::encode_to_vec(&value)).unwrap();
    assert!(info.is_multi);
    assert_eq!(info.total_length, 32);
    assert_eq!(info.files.len(), 3);
    assert!(info.files[1].padding);
    assert_eq!(info.files[2].path, PathBuf::from("sub/b.bin"));
}

#[test]
fn rejects_unsafe_paths() {
    let value = Value::dict([
        ("name", Value::text("folder")),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
        (
            "files",
            Value::list(vec![Value::dict([
                ("length", Value::int(16)),
                (
                    "path",
                    Value::list(vec![Value::text(".."), Value::text("escape")]),
                ),
            ])]),
        ),
    ]);
    assert!(matches!(
        parse_info(&bencode::encode_to_vec(&value)),
        Err(MetadataError::UnsafePath(_))
    ));
}

/// A one-file multi-file torrent whose path component is `component`.
fn info_with_component(component: &str) -> Value {
    Value::dict([
        ("name", Value::text("folder")),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
        (
            "files",
            Value::list(vec![Value::dict([
                ("length", Value::int(16)),
                ("path", Value::list(vec![Value::text(component)])),
            ])]),
        ),
    ])
}

#[cfg(unix)]
#[test]
fn a_colon_in_a_path_component_stays_allowed_on_unix() {
    // On Unix `C:evil` is an ordinary file name, not a drive prefix.
    let info = parse_info(&bencode::encode_to_vec(&info_with_component("C:evil"))).unwrap();
    assert_eq!(info.files[0].path, PathBuf::from("C:evil"));
}

#[cfg(windows)]
#[test]
fn a_drive_prefix_in_a_path_component_is_rejected_on_windows() {
    // On Windows `C:evil` parses as Prefix("C:") and would escape the root.
    assert!(matches!(
        parse_info(&bencode::encode_to_vec(&info_with_component("C:evil"))),
        Err(MetadataError::UnsafePath(_))
    ));
}

#[test]
fn rejects_a_total_length_overflow() {
    let huge = Value::dict([
        ("length", Value::int(i64::MAX)),
        ("path", Value::list(vec![Value::text("a")])),
    ]);
    let value = Value::dict([
        ("name", Value::text("folder")),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
        ("files", Value::list(vec![huge.clone(), huge.clone(), huge])),
    ]);
    assert!(matches!(
        parse_info(&bencode::encode_to_vec(&value)),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn rejects_a_piece_length_above_the_cap_before_allocating() {
    let piece_length = MAX_PIECE_LENGTH + 1;
    // One piece covering the whole length: without the cap this parses fine.
    let encoded = bencode::encode_to_vec(&info_dict(piece_length, piece_length, 1));
    assert!(matches!(
        parse_info(&encoded),
        Err(MetadataError::Inconsistent(_))
    ));
    // The largest accepted piece length still parses.
    let encoded = bencode::encode_to_vec(&info_dict(MAX_PIECE_LENGTH, MAX_PIECE_LENGTH, 1));
    assert!(parse_info(&encoded).is_ok());
}

#[test]
fn rejects_piece_count_mismatch() {
    let encoded = bencode::encode_to_vec(&info_dict(100, 32, 2));
    assert!(matches!(
        parse_info(&encoded),
        Err(MetadataError::Inconsistent(_))
    ));
}
