use super::*;
use crate::bencode::{self, Value};
use crate::sha1;
use ring::signature::{Ed25519KeyPair, KeyPair};

// DER tags used to build test certificates.
const DER_SEQUENCE: u8 = 0x30;
const DER_OID: u8 = 0x06;
const DER_BIT_STRING: u8 = 0x03;
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

fn sample() -> (Vec<u8>, Value, Vec<u8>) {
    let info = Value::dict([
        ("name", Value::text("file.bin")),
        ("length", Value::int(10)),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
    ]);
    let info_bytes = bencode::encode_to_vec(&info);
    let torrent = Value::dict([
        ("announce", Value::text("http://tracker.example/announce")),
        (
            "announce-list",
            Value::list(vec![
                Value::list(vec![Value::text("http://tracker.example/announce")]),
                Value::list(vec![Value::text("udp://tracker.example:6969/announce")]),
            ]),
        ),
        (
            "url-list",
            Value::list(vec![
                Value::text("http://seed.example/"),
                Value::text("http://mirror.example/"),
            ]),
        ),
        ("httpseeds", Value::text("http://hoffman.example/")),
        ("info", info),
    ]);
    (bencode::encode_to_vec(&torrent), torrent, info_bytes)
}

#[test]
fn parses_metadata_and_keeps_raw_info() {
    let (encoded, _, info_bytes) = sample();
    let torrent = parse(&encoded).unwrap();
    assert_eq!(torrent.info, info_bytes);
    assert_eq!(torrent.info_hash, sha1::sha1(&info_bytes));
    assert_eq!(torrent.name, "file.bin");
    assert_eq!(
        torrent.announce,
        vec![
            "http://tracker.example/announce",
            "udp://tracker.example:6969/announce"
        ]
    );
    assert_eq!(torrent.web_seeds.len(), 2);
    assert_eq!(torrent.http_seeds, vec!["http://hoffman.example/"]);
}

#[test]
fn parses_piece_layers() {
    let root = [0x33u8; 20];
    let leaves = vec![[1u8; 20], [2u8; 20], [3u8; 20]];
    let concatenated: Vec<u8> = leaves.iter().flatten().copied().collect();
    let info = Value::dict([
        ("name", Value::text("file.bin")),
        ("length", Value::int(10)),
        ("piece length", Value::int(4)),
        ("root hash", Value::bytes(root.to_vec())),
    ]);
    let torrent = Value::dict([
        ("info", info),
        (
            "piece layers",
            Value::dict([
                (root.to_vec(), Value::bytes(concatenated)),
                // Malformed entries are skipped, not fatal.
                (vec![0u8; 19], Value::bytes(vec![0u8; 20])),
                ([0x44u8; 20].to_vec(), Value::bytes(vec![0u8; 21])),
            ]),
        ),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert_eq!(parsed.piece_layers.get(&root), Some(&leaves));
    assert_eq!(parsed.piece_layers.len(), 1);
}

#[test]
fn parses_v2_torrent_with_sha256_info_hash() {
    let pieces_root = [0x55u8; 32];
    let leaves = vec![[1u8; 32], [2u8; 32]];
    let concatenated: Vec<u8> = leaves.iter().flatten().copied().collect();
    let info = Value::dict([
        ("name", Value::text("v2.bin")),
        ("piece length", Value::int(16384)),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([(
                "v2.bin",
                Value::dict([(
                    "",
                    Value::dict([
                        ("length", Value::int(32768)),
                        ("pieces root", Value::bytes(pieces_root.to_vec())),
                    ]),
                )]),
            )]),
        ),
    ]);
    let info_bytes = bencode::encode_to_vec(&info);
    let torrent = Value::dict([
        ("info", info),
        (
            "piece layers",
            Value::dict([(pieces_root.to_vec(), Value::bytes(concatenated))]),
        ),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    let full = crate::metadata::sha256(&info_bytes);
    let mut truncated = [0u8; 20];
    truncated.copy_from_slice(&full[..20]);
    assert_eq!(parsed.info_hash_v2, Some(full));
    assert_eq!(parsed.info_hash, truncated);
    assert_eq!(parsed.handshake_hash(), truncated);
    assert_eq!(parsed.meta_version, Some(2));
    assert!(parsed.supports_v2());
    assert!(parsed.is_v2_only());
    assert!(parsed.piece_layers.is_empty());
    assert_eq!(parsed.piece_layers_v2.get(&pieces_root), Some(&leaves));
}

#[test]
fn parses_hybrid_torrent_with_both_hashes() {
    let v1_root = [0x33u8; 20];
    let v1_leaves = vec![[1u8; 20], [2u8; 20]];
    let v1_concatenated: Vec<u8> = v1_leaves.iter().flatten().copied().collect();
    let v2_root = [0x44u8; 32];
    let v2_leaves = vec![[3u8; 32], [4u8; 32]];
    let v2_concatenated: Vec<u8> = v2_leaves.iter().flatten().copied().collect();
    let info = Value::dict([
        ("name", Value::text("hybrid.bin")),
        ("piece length", Value::int(16384)),
        ("length", Value::int(40000)),
        ("pieces", Value::bytes(vec![0xab; 3 * 20])),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([(
                "hybrid.bin",
                Value::dict([(
                    "",
                    Value::dict([
                        ("length", Value::int(40000)),
                        ("pieces root", Value::bytes(v2_root.to_vec())),
                    ]),
                )]),
            )]),
        ),
    ]);
    let info_bytes = bencode::encode_to_vec(&info);
    let torrent = Value::dict([
        ("info", info),
        (
            "piece layers",
            Value::dict([
                (v1_root.to_vec(), Value::bytes(v1_concatenated)),
                (v2_root.to_vec(), Value::bytes(v2_concatenated)),
            ]),
        ),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert_eq!(parsed.info_hash, sha1::sha1(&info_bytes));
    assert_eq!(
        parsed.info_hash_v2,
        Some(crate::metadata::sha256(&info_bytes))
    );
    assert_eq!(parsed.meta_version, Some(2));
    assert_eq!(parsed.piece_layers.get(&v1_root), Some(&v1_leaves));
    assert_eq!(parsed.piece_layers_v2.get(&v2_root), Some(&v2_leaves));
    assert!(parsed.supports_v2());
    assert!(!parsed.is_v2_only());
}

#[test]
fn rejects_files_without_info() {
    let encoded = bencode::encode_to_vec(&Value::dict([("announce", Value::text("http://x"))]));
    assert!(matches!(parse(&encoded), Err(TorrentError::MissingInfo)));
    assert!(matches!(
        parse(b"not bencode"),
        Err(TorrentError::Bencode(_))
    ));
}

#[test]
fn rejects_info_without_name() {
    let info = Value::dict([("length", Value::int(1))]);
    let encoded = bencode::encode_to_vec(&Value::dict([("info", info)]));
    assert!(matches!(parse(&encoded), Err(TorrentError::MissingName)));
}

/// Encode one DER tag-length-value triple.
fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
    out.extend_from_slice(contents);
    out
}

/// Build a minimal X.509-shaped certificate carrying `public_key`.
fn test_certificate(public_key: &[u8]) -> Vec<u8> {
    let algorithm = der(DER_SEQUENCE, &der(DER_OID, ED25519_OID));
    let mut bits = vec![0u8];
    bits.extend_from_slice(public_key);
    let spki = der(
        DER_SEQUENCE,
        &[algorithm.clone(), der(DER_BIT_STRING, &bits)].concat(),
    );
    let tbs = der(
        DER_SEQUENCE,
        &[
            der(0x02, &[1]),        // serial number
            algorithm.clone(),      // signature algorithm
            der(DER_SEQUENCE, &[]), // issuer
            der(DER_SEQUENCE, &[]), // validity
            der(DER_SEQUENCE, &[]), // subject
            spki,                   // subject public key info
        ]
        .concat(),
    );
    der(
        DER_SEQUENCE,
        &[tbs, algorithm, der(DER_BIT_STRING, &[0, 0xaa])].concat(),
    )
}

/// Build a signed torrent, optionally replacing the info dictionary after
/// signing so the signature no longer matches.
fn signed_sample(seed: u8, tamper: bool) -> (Vec<u8>, Vec<u8>) {
    let key_pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let info = Value::dict([
        ("name", Value::text("signed.bin")),
        ("length", Value::int(5)),
        ("piece length", Value::int(4)),
        ("pieces", Value::bytes(vec![0u8; 20])),
    ]);
    let info_bytes = bencode::encode_to_vec(&info);
    let signature = key_pair.sign(&info_bytes);
    let certificate = test_certificate(key_pair.public_key().as_ref());
    let torrent_info = if tamper {
        Value::dict([
            ("name", Value::text("tampered.bin")),
            ("length", Value::int(5)),
            ("piece length", Value::int(4)),
            ("pieces", Value::bytes(vec![0u8; 20])),
        ])
    } else {
        info
    };
    let torrent = Value::dict([
        ("info", torrent_info),
        ("signature", Value::bytes(signature.as_ref().to_vec())),
        ("certificate", Value::bytes(certificate.clone())),
    ]);
    (bencode::encode_to_vec(&torrent), certificate)
}

#[test]
fn unsigned_torrent_has_no_signature() {
    let (encoded, _, _) = sample();
    let torrent = parse(&encoded).unwrap();
    assert!(torrent.signature.is_none());
    assert!(!torrent.is_signed());
    assert!(!torrent.signature_verified());
}

#[test]
fn verifies_valid_ed25519_signature() {
    let (encoded, certificate) = signed_sample(7, false);
    let torrent = parse(&encoded).unwrap();
    let signature = torrent.signature.as_ref().unwrap();
    assert_eq!(
        signature.certificate.as_deref(),
        Some(certificate.as_slice())
    );
    assert!(signature.verified);
    assert!(torrent.is_signed());
    assert!(torrent.signature_verified());
}

#[test]
fn rejects_signature_over_tampered_info() {
    let (encoded, _) = signed_sample(7, true);
    let torrent = parse(&encoded).unwrap();
    assert!(torrent.is_signed());
    assert!(!torrent.signature_verified());
}

#[test]
fn malformed_certificate_and_signature_do_not_panic() {
    let info = Value::dict([("name", Value::text("x"))]);
    let torrent = Value::dict([
        ("info", info),
        ("certificate", Value::bytes(vec![0x30, 0x82, 0xff])),
        ("signature", Value::bytes(vec![0u8; 64])),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert!(!parsed.signature_verified());

    // A valid certificate with a signature of the wrong length.
    let key_pair = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let certificate = test_certificate(key_pair.public_key().as_ref());
    let torrent = Value::dict([
        ("info", Value::dict([("name", Value::text("x"))])),
        ("certificate", Value::bytes(certificate)),
        ("signature", Value::bytes(vec![1, 2, 3])),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert!(!parsed.signature_verified());

    // Non-bytes fields are ignored rather than fatal.
    let torrent = Value::dict([
        ("info", Value::dict([("name", Value::text("x"))])),
        ("signature", Value::int(1)),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert!(parsed.signature.is_none());
}

#[test]
fn parses_and_merges_bep38_hints() {
    let outer = [1u8; 20];
    let inner = [2u8; 20];
    let extra = [3u8; 20];
    let info = Value::dict([
        ("name", Value::text("file.bin")),
        ("length", Value::int(10)),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
        (
            "similar",
            Value::list(vec![
                Value::bytes(inner.to_vec()),
                Value::bytes(outer.to_vec()),
            ]),
        ),
        (
            "collections",
            Value::list(vec![Value::text("show.season1")]),
        ),
    ]);
    let torrent = Value::dict([
        ("info", info),
        (
            "similar",
            Value::list(vec![
                Value::bytes(outer.to_vec()),
                Value::bytes(extra.to_vec()),
                // Wrong hash width is ignored.
                Value::bytes(vec![0u8; 19]),
            ]),
        ),
        (
            "collections",
            Value::list(vec![Value::text("show"), Value::text("show.season1")]),
        ),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert_eq!(parsed.similar, vec![outer, extra, inner]);
    assert_eq!(parsed.collections, vec!["show", "show.season1"]);
}

#[test]
fn ignores_malformed_bep38_hints() {
    let info = Value::dict([
        ("name", Value::text("file.bin")),
        ("length", Value::int(10)),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
        ("similar", Value::int(7)),
        (
            "collections",
            Value::list(vec![Value::int(1), Value::text("")]),
        ),
    ]);
    let torrent = Value::dict([
        ("info", info),
        ("similar", Value::bytes(vec![9u8; 20])),
        ("collections", Value::text("solo")),
    ]);
    let parsed = parse(&bencode::encode_to_vec(&torrent)).unwrap();
    assert_eq!(parsed.similar, vec![[9u8; 20]]);
    assert_eq!(parsed.collections, vec!["solo"]);
}

/// Build a parsed multi-file torrent carrying BEP 38 hints.
fn hint_torrent(files: &[(&str, i64)], similar: &[[u8; 20]], collections: &[&str]) -> TorrentFile {
    let info = Value::dict([
        ("name", Value::text("root")),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 20])),
        (
            "files",
            Value::list(
                files
                    .iter()
                    .map(|(path, length)| {
                        Value::dict([
                            ("length", Value::int(*length)),
                            (
                                "path",
                                Value::list(path.split('/').map(Value::text).collect()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    let torrent = Value::dict([
        ("info", info),
        (
            "similar",
            Value::list(
                similar
                    .iter()
                    .map(|hash| Value::bytes(hash.to_vec()))
                    .collect(),
            ),
        ),
        (
            "collections",
            Value::list(collections.iter().map(|name| Value::text(name)).collect()),
        ),
    ]);
    parse(&bencode::encode_to_vec(&torrent)).unwrap()
}

#[test]
fn lists_info_files_for_matching() {
    let torrent = hint_torrent(&[("video/ep1.mkv", 100), ("readme.txt", 5)], &[], &[]);
    assert_eq!(
        torrent.file_entries(),
        vec![
            NeededFile {
                path: "video/ep1.mkv".into(),
                length: 100,
                pieces: Vec::new(),
            },
            NeededFile {
                path: "readme.txt".into(),
                length: 5,
                pieces: Vec::new(),
            },
        ]
    );
}

#[test]
fn file_entries_carry_the_piece_hashes_covering_each_file() {
    let info = Value::dict([
        ("name", Value::text("root")),
        ("piece length", Value::int(8)),
        (
            "pieces",
            Value::bytes([[0x11u8; 20], [0x22u8; 20]].concat()),
        ),
        (
            "files",
            Value::list(vec![
                Value::dict([
                    ("length", Value::int(8)),
                    ("path", Value::list(vec![Value::text("a.bin")])),
                ]),
                Value::dict([
                    ("length", Value::int(8)),
                    ("path", Value::list(vec![Value::text("b.bin")])),
                ]),
            ]),
        ),
    ]);
    let torrent = parse(&bencode::encode_to_vec(&Value::dict([("info", info)]))).unwrap();
    let entries = torrent.file_entries();
    assert_eq!(entries[0].pieces, vec![[0x11; 20]]);
    assert_eq!(entries[1].pieces, vec![[0x22; 20]]);
}

#[test]
fn same_name_and_size_alone_cannot_skip_a_torrent() {
    let hash = [7u8; 20];
    let torrent = hint_torrent(&[("video/ep1.mkv", 100)], &[hash], &[]);
    let local = LocalTorrent {
        info_hash: hash,
        similar: Vec::new(),
        collections: Vec::new(),
        files: vec![LocalFile {
            path: "video/ep1.mkv".into(),
            length: 100,
            pieces: Vec::new(),
        }],
    };
    let result = torrent.match_local(&[local]);
    assert_eq!(result.files.len(), 1);
    // Without hashes the content is unverified: it is re-usable, not whole.
    assert!(!result.files[0].whole);
    assert_eq!(result.files[0].matched_bytes, 100);
    assert!(!result.can_skip);
}

#[test]
fn matching_piece_hashes_make_a_file_whole() {
    let hash = [7u8; 20];
    let torrent = hint_torrent(&[("video/ep1.mkv", 100)], &[hash], &[]);
    let local = LocalTorrent {
        info_hash: hash,
        similar: Vec::new(),
        collections: Vec::new(),
        files: vec![LocalFile {
            path: "video/ep1.mkv".into(),
            length: 100,
            pieces: vec![[1u8; 20], [2u8; 20]],
        }],
    };
    let needed = vec![NeededFile {
        path: "video/ep1.mkv".into(),
        length: 100,
        pieces: vec![[1u8; 20], [2u8; 20]],
    }];
    let result = match_local_data(&torrent, &needed, &[local]);
    assert!(result.files[0].whole);
    assert!(result.can_skip);

    // One shared hash is not enough: the content may differ.
    let needed = vec![NeededFile {
        path: "video/ep1.mkv".into(),
        length: 100,
        pieces: vec![[1u8; 20], [3u8; 20]],
    }];
    let local = LocalTorrent {
        info_hash: hash,
        similar: Vec::new(),
        collections: Vec::new(),
        files: vec![LocalFile {
            path: "video/ep1.mkv".into(),
            length: 100,
            pieces: vec![[1u8; 20], [2u8; 20]],
        }],
    };
    let result = match_local_data(&torrent, &needed, &[local]);
    assert!(!result.files[0].whole);
    assert!(!result.can_skip);
}

#[test]
fn matches_partial_file_from_shared_pieces() {
    let needed = NeededFile {
        path: "video/ep1.mkv".into(),
        length: 100,
        pieces: vec![[1u8; 20], [2u8; 20], [3u8; 20]],
    };
    let local = LocalFile {
        path: "video/ep1.mkv".into(),
        length: 80,
        pieces: vec![[9u8; 20], [2u8; 20], [1u8; 20]],
    };
    let matched = match_file(&needed, &local).unwrap();
    assert!(!matched.whole);
    assert_eq!(matched.shared_pieces, 2);
    assert_eq!(matched.matched_bytes, 80);
}

#[test]
fn does_not_match_unrelated_files() {
    let needed = NeededFile {
        path: "video/ep1.mkv".into(),
        length: 100,
        pieces: Vec::new(),
    };
    let local = LocalFile {
        path: "video/ep2.mkv".into(),
        length: 100,
        pieces: Vec::new(),
    };
    assert!(match_file(&needed, &local).is_none());
}

#[test]
fn size_mismatch_is_not_whole() {
    let needed = NeededFile {
        path: "ep1.mkv".into(),
        length: 100,
        pieces: Vec::new(),
    };
    let local = LocalFile {
        path: "ep1.mkv".into(),
        length: 60,
        pieces: Vec::new(),
    };
    let matched = match_file(&needed, &local).unwrap();
    assert!(!matched.whole);
    assert_eq!(matched.matched_bytes, 60);

    // When both sides know their pieces and none overlap, nothing is usable.
    let needed = NeededFile {
        path: "ep1.mkv".into(),
        length: 100,
        pieces: vec![[1u8; 20]],
    };
    let local = LocalFile {
        path: "ep1.mkv".into(),
        length: 90,
        pieces: vec![[8u8; 20]],
    };
    assert!(match_file(&needed, &local).is_none());
}

#[test]
fn ignores_local_torrents_without_matching_hints() {
    let torrent = hint_torrent(&[("ep1.mkv", 10)], &[[1u8; 20]], &[]);
    let local = LocalTorrent {
        info_hash: [2u8; 20],
        similar: Vec::new(),
        collections: Vec::new(),
        files: vec![LocalFile {
            path: "ep1.mkv".into(),
            length: 10,
            pieces: Vec::new(),
        }],
    };
    let result = torrent.match_local(&[local]);
    assert!(result.files.is_empty());
    assert!(!result.can_skip);
}

#[test]
fn matches_by_collection_and_symmetric_hints() {
    let local_hash = [5u8; 20];
    let torrent = hint_torrent(&[("ep1.mkv", 10)], &[], &["show.season1"]);
    let by_collection = LocalTorrent {
        info_hash: local_hash,
        similar: Vec::new(),
        collections: vec!["show.season1".into()],
        files: vec![LocalFile {
            path: "ep1.mkv".into(),
            length: 10,
            pieces: Vec::new(),
        }],
    };
    // Matching hints list the file, but without piece hashes it is not
    // verified and the download is not skipped.
    assert!(!torrent.match_local(&[by_collection]).can_skip);

    // A previously added torrent can point at the new one.
    let torrent = hint_torrent(&[("ep1.mkv", 10)], &[], &[]);
    let by_symmetry = LocalTorrent {
        info_hash: local_hash,
        similar: vec![torrent.info_hash],
        collections: Vec::new(),
        files: vec![LocalFile {
            path: "ep1.mkv".into(),
            length: 10,
            pieces: Vec::new(),
        }],
    };
    assert!(!torrent.match_local(&[by_symmetry]).can_skip);
}
