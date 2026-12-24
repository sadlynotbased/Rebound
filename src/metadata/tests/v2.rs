use super::*;
use crate::bencode::{self, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn v2_info(files: Vec<(&str, Value)>, piece_length: u64) -> Value {
    Value::dict([
        ("name", Value::text("v2")),
        ("piece length", Value::int(piece_length as i64)),
        ("meta version", Value::int(2)),
        ("file tree", Value::dict(files)),
    ])
}

#[test]
fn parses_v2_file_tree_and_aligns_files() {
    let root_a = [0x11u8; 32];
    let root_b = [0x22u8; 32];
    let info = v2_info(
        vec![
            ("a.txt", v2_file(10, Some(root_a))),
            ("b.txt", v2_file(20, Some(root_b))),
        ],
        16384,
    );
    let encoded = bencode::encode_to_vec(&info);

    let parsed = parse_info(&encoded).unwrap();
    // a.txt takes 10 bytes, then 16374 padding bytes align b.txt to the piece.
    assert_eq!(parsed.total_length, 16404);
    assert_eq!(parsed.piece_count(), 2);
    assert_eq!(parsed.files.len(), 3);
    assert_eq!(parsed.files[0].path, PathBuf::from("a.txt"));
    assert!(parsed.files[1].padding);
    assert_eq!(parsed.files[1].length, 16374);
    assert_eq!(parsed.files[2].path, PathBuf::from("b.txt"));
    assert!(parsed.pieces.is_empty());
    assert!(!parsed.has_piece_hashes());

    let v2 = parse_info_v2(&encoded).unwrap().unwrap();
    assert_eq!(v2.meta_version, Some(2));
    assert_eq!(v2.files.len(), 2);
    assert_eq!(v2.files[0].pieces_root, Some(root_a));
    assert_eq!(v2.files[1].length, 20);
}

#[test]
fn rejects_a_v2_total_length_overflow() {
    let info = v2_info(
        vec![
            ("a.bin", v2_file(i64::MAX as u64, Some([1u8; 32]))),
            ("b.bin", v2_file(i64::MAX as u64, Some([2u8; 32]))),
            ("c.bin", v2_file(i64::MAX as u64, Some([3u8; 32]))),
        ],
        16384,
    );
    assert!(matches!(
        parse_info(&bencode::encode_to_vec(&info)),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn rejects_v2_piece_lengths_below_16k_or_not_a_power_of_two() {
    for piece_length in [8192u64, 24576, 49152] {
        let encoded = bencode::encode_to_vec(&v2_info(
            vec![("a.bin", v2_file(10, Some([1u8; 32])))],
            piece_length,
        ));
        assert!(matches!(
            parse_info(&encoded),
            Err(MetadataError::Inconsistent(_))
        ));
        assert!(matches!(
            parse_info_v2(&encoded),
            Err(MetadataError::Inconsistent(_))
        ));
    }
    // 32 KiB is a valid power-of-two multiple of the 16 KiB block.
    let encoded = bencode::encode_to_vec(&v2_info(
        vec![("a.bin", v2_file(10, Some([1u8; 32])))],
        32768,
    ));
    assert!(parse_info(&encoded).is_ok());
    assert!(parse_info_v2(&encoded).is_ok());
}

#[test]
fn rejects_v2_piece_lengths_above_the_cap() {
    let over = MAX_PIECE_LENGTH * 2;
    let encoded = bencode::encode_to_vec(&v2_info(
        vec![("a.bin", v2_file(10, Some([1u8; 32])))],
        over,
    ));
    assert!(matches!(
        parse_info(&encoded),
        Err(MetadataError::Inconsistent(_))
    ));
    assert!(matches!(
        parse_info_v2(&encoded),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn parses_nested_v2_file_tree() {
    let root = [0x33u8; 32];
    let info = Value::dict([
        ("name", Value::text("v2")),
        ("piece length", Value::int(16384)),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([("dir", Value::dict([("file.bin", v2_file(5, Some(root)))]))]),
        ),
    ]);
    let encoded = bencode::encode_to_vec(&info);
    let v2 = parse_info_v2(&encoded).unwrap().unwrap();
    assert_eq!(v2.files[0].path, PathBuf::from("dir/file.bin"));
    assert!(parse_info(&encoded).unwrap().is_multi);
}

#[test]
fn parses_hybrid_info_with_both_representations() {
    let root = [0x66u8; 32];
    let info = Value::dict([
        ("name", Value::text("hybrid")),
        ("piece length", Value::int(16384)),
        ("length", Value::int(10)),
        ("pieces", Value::bytes(vec![0xab; 20])),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([("hybrid", v2_file(10, Some(root)))]),
        ),
    ]);
    let encoded = bencode::encode_to_vec(&info);
    let parsed = parse_info(&encoded).unwrap();
    assert!(!parsed.is_multi);
    assert_eq!(parsed.total_length, 10);
    assert_eq!(parsed.pieces.len(), 1);
    let v2 = parse_info_v2(&encoded).unwrap().unwrap();
    assert_eq!(v2.files.len(), 1);
    assert_eq!(v2.files[0].pieces_root, Some(root));
}

#[test]
fn rejects_v2_files_without_a_pieces_root() {
    let encoded = bencode::encode_to_vec(&v2_info(vec![("a.bin", v2_file(10, None))], 16384));
    assert!(matches!(
        parse_info_v2(&encoded),
        Err(MetadataError::Missing("pieces root"))
    ));
    assert!(matches!(
        parse_info(&encoded),
        Err(MetadataError::Missing("pieces root"))
    ));
}

#[test]
fn allows_empty_v2_files_without_a_pieces_root() {
    let encoded = bencode::encode_to_vec(&v2_info(vec![("empty", v2_file(0, None))], 16384));
    let v2 = parse_info_v2(&encoded).unwrap().unwrap();
    assert_eq!(v2.files[0].length, 0);
    assert_eq!(v2.files[0].pieces_root, None);
}

#[test]
fn rejects_a_file_tree_root_that_is_a_file() {
    let tree = Value::dict([(
        "",
        Value::dict([
            ("length", Value::int(1)),
            ("pieces root", Value::bytes(vec![0u8; 32])),
        ]),
    )]);
    let info = Value::dict([
        ("name", Value::text("bad")),
        ("piece length", Value::int(16384)),
        ("meta version", Value::int(2)),
        ("file tree", tree),
    ]);
    assert!(matches!(
        parse_info_v2(&bencode::encode_to_vec(&info)),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn rejects_future_meta_versions() {
    let info = Value::dict([
        ("name", Value::text("future")),
        ("piece length", Value::int(16)),
        ("meta version", Value::int(3)),
        ("length", Value::int(1)),
        ("pieces", Value::bytes(vec![0u8; 20])),
    ]);
    assert!(matches!(
        parse_info(&bencode::encode_to_vec(&info)),
        Err(MetadataError::UnsupportedVersion(3))
    ));
}

#[test]
fn v2_info_keeps_piece_layers_for_known_roots() {
    let leaves = vec![[1u8; 32], [2u8; 32]];
    let root = merkle_root_v2(&leaves);
    let other = [0x55u8; 32];
    let encoded =
        bencode::encode_to_vec(&v2_info(vec![("a.bin", v2_file(32768, Some(root)))], 16384));
    let mut layers = BTreeMap::new();
    layers.insert(root, leaves.clone());
    layers.insert(other, vec![[9u8; 32]]);
    let v2 = parse_info_v2_with_layers(&encoded, Some(&layers))
        .unwrap()
        .unwrap();
    assert_eq!(v2.piece_layers.get(&root), Some(&leaves));
    assert!(!v2.piece_layers.contains_key(&other));
}

#[test]
fn v2_info_drops_piece_layers_that_do_not_fold_to_the_root() {
    let root = [0x44u8; 32];
    let leaves = vec![[1u8; 32], [2u8; 32]];
    assert_ne!(merkle_root_v2(&leaves), root);
    let encoded =
        bencode::encode_to_vec(&v2_info(vec![("a.bin", v2_file(32768, Some(root)))], 16384));
    let mut layers = BTreeMap::new();
    layers.insert(root, leaves);
    let v2 = parse_info_v2_with_layers(&encoded, Some(&layers))
        .unwrap()
        .unwrap();
    assert!(v2.piece_layers.is_empty());
}

#[test]
fn v2_info_drops_piece_layers_with_the_wrong_length() {
    let leaves = vec![[1u8; 32], [2u8; 32]];
    let root = merkle_root_v2(&leaves);
    // The file is one piece long, but the layer has two hashes.
    let encoded =
        bencode::encode_to_vec(&v2_info(vec![("a.bin", v2_file(16384, Some(root)))], 16384));
    let mut layers = BTreeMap::new();
    layers.insert(root, leaves);
    let v2 = parse_info_v2_with_layers(&encoded, Some(&layers))
        .unwrap()
        .unwrap();
    assert!(v2.piece_layers.is_empty());
}
