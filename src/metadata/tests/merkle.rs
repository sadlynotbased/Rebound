use super::*;
use crate::bencode::{self, Value};
use crate::sha1;

/// A Merkle info dictionary: `root hash` instead of `pieces`.
fn merkle_info(root: [u8; 20], length: u64, piece_length: u64) -> Value {
    Value::dict([
        ("name", Value::text("merkle.bin")),
        ("length", Value::int(length as i64)),
        ("piece length", Value::int(piece_length as i64)),
        ("root hash", Value::bytes(root.to_vec())),
    ])
}

#[test]
fn parses_merkle_info_with_root_hash() {
    let root = [0x5a; 20];
    let encoded = bencode::encode_to_vec(&merkle_info(root, 100, 32));
    let info = parse_info(&encoded).unwrap();
    // Four pieces of 32, 32, 32 and 4 bytes.
    assert_eq!(info.piece_count(), 4);
    assert!(!info.has_piece_hashes());
    assert_eq!(info.pieces, vec![root]);
    assert_eq!(info.merkle_root(), Some(root));
    assert_eq!(root_hash(&encoded).unwrap(), Some(root));
}

#[test]
fn parses_merkle_info_with_piece_layers() {
    let leaves: Vec<[u8; 20]> = (0..4u8).map(|index| [index; 20]).collect();
    let root = merkle_root(&leaves);
    let encoded = bencode::encode_to_vec(&merkle_info(root, 100, 32));
    let info = parse_info_with_leaves(&encoded, Some(&leaves)).unwrap();
    assert!(info.has_piece_hashes());
    assert_eq!(info.pieces, leaves);
}

#[test]
fn rejects_piece_layers_that_do_not_match_the_root() {
    let leaves: Vec<[u8; 20]> = (0..4u8).map(|index| [index; 20]).collect();
    let encoded = bencode::encode_to_vec(&merkle_info([0x99; 20], 100, 32));
    assert!(matches!(
        parse_info_with_leaves(&encoded, Some(&leaves)),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn rejects_piece_layers_with_the_wrong_count() {
    let leaves: Vec<[u8; 20]> = (0..3u8).map(|index| [index; 20]).collect();
    let root = merkle_root(&leaves);
    let encoded = bencode::encode_to_vec(&merkle_info(root, 100, 32));
    assert!(matches!(
        parse_info_with_leaves(&encoded, Some(&leaves)),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn rejects_a_piece_count_above_the_cap() {
    // A tiny info dictionary can claim an enormous piece count; it must be
    // refused before any per-piece allocation.
    let encoded = bencode::encode_to_vec(&merkle_info([0x5a; 20], MAX_PIECE_COUNT + 1, 1));
    assert!(matches!(
        parse_info(&encoded),
        Err(MetadataError::Inconsistent(_))
    ));
    let encoded = bencode::encode_to_vec(&merkle_info([0x5a; 20], MAX_PIECE_COUNT, 1));
    assert!(parse_info(&encoded).is_ok());
}

#[test]
fn rejects_a_root_hash_that_is_not_twenty_bytes() {
    let value = Value::dict([
        ("name", Value::text("bad.bin")),
        ("length", Value::int(1)),
        ("piece length", Value::int(16)),
        ("root hash", Value::bytes(vec![0u8; 19])),
    ]);
    assert!(matches!(
        parse_info(&bencode::encode_to_vec(&value)),
        Err(MetadataError::Inconsistent(_))
    ));
}

#[test]
fn merkle_root_follows_the_bep30_tree() {
    let a = sha1::sha1(b"a");
    let b = sha1::sha1(b"b");
    let c = sha1::sha1(b"c");

    // A single leaf is its own root.
    assert_eq!(merkle_root(&[a]), a);

    // Two leaves hash their concatenation.
    let mut pair = [0u8; 40];
    pair[..20].copy_from_slice(&a);
    pair[20..].copy_from_slice(&b);
    assert_eq!(merkle_root(&[a, b]), sha1::sha1(&pair));

    // Three leaves pad the fourth with the zero filler hash.
    let ab = sha1::sha1(&pair);
    let mut c_zero = [0u8; 40];
    c_zero[..20].copy_from_slice(&c);
    let mut top = [0u8; 40];
    top[..20].copy_from_slice(&ab);
    top[20..].copy_from_slice(&sha1::sha1(&c_zero));
    assert_eq!(merkle_root(&[a, b, c]), sha1::sha1(&top));

    assert_eq!(merkle_root(&[]), [0u8; 20]);
}

#[test]
fn bep30_merkle_path_is_hand_computable() {
    let join = |left: [u8; 20], right: [u8; 20]| {
        let mut pair = [0u8; 40];
        pair[..20].copy_from_slice(&left);
        pair[20..].copy_from_slice(&right);
        sha1::sha1(&pair)
    };
    let a = sha1::sha1(b"a");
    let b = sha1::sha1(b"b");
    let c = sha1::sha1(b"c");
    let d = sha1::sha1(b"d");
    let leaves = [a, b, c, d];
    let ab = join(a, b);
    let cd = join(c, d);
    let root = join(ab, cd);

    // Leaf offsets are 3..=6, so piece 1 (offset 4) proves with its sibling
    // a (offset 3), the uncle cd (offset 2) and the root (offset 0).
    assert_eq!(
        crate::metadata::merkle::merkle_path(&leaves, 1).unwrap(),
        vec![(4, b), (3, a), (2, cd), (0, root)]
    );
    // Piece 2 is the mirror image: own hash 5, sibling d at 6, uncle ab at 1.
    assert_eq!(
        crate::metadata::merkle::merkle_path(&leaves, 2).unwrap(),
        vec![(5, c), (6, d), (1, ab), (0, root)]
    );
    // A single leaf is its own root, so the list is just that leaf.
    assert_eq!(
        crate::metadata::merkle::merkle_path(&[a], 0).unwrap(),
        vec![(0, a)]
    );
    assert_eq!(crate::metadata::merkle::merkle_path(&leaves, 4), None);
}

#[test]
fn v2_merkle_root_pads_with_zero_hashes() {
    let a = sha256(b"a");
    let b = sha256(b"b");
    // A single leaf is its own root.
    assert_eq!(merkle_root_v2(&[a]), a);
    // Two leaves hash their concatenation.
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&a);
    pair[32..].copy_from_slice(&b);
    assert_eq!(merkle_root_v2(&[a, b]), sha256(&pair));
    // Three leaves pad the fourth with the zero hash.
    let c = sha256(b"c");
    let ab = sha256(&pair);
    let mut c_zero = [0u8; 64];
    c_zero[..32].copy_from_slice(&c);
    let mut top = [0u8; 64];
    top[..32].copy_from_slice(&ab);
    top[32..].copy_from_slice(&sha256(&c_zero));
    assert_eq!(merkle_root_v2(&[a, b, c]), sha256(&top));
    assert_eq!(merkle_root_v2(&[]), [0u8; 32]);
}

#[test]
fn v2_piece_hash_covers_16k_blocks_and_zero_padding() {
    // One 16 KiB leaf: the piece hash is just the block hash.
    let block = vec![0x11u8; V2_BLOCK_SIZE];
    assert_eq!(v2_piece_hash(&block, block.len(), 1), sha256(&block));

    // Two leaves: a short second block is hashed as-is.
    let mut data = block.clone();
    data.extend_from_slice(b"tail");
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&sha256(&block));
    pair[32..].copy_from_slice(&sha256(b"tail"));
    assert_eq!(v2_piece_hash(&data, data.len(), 2), sha256(&pair));

    // Bytes past the end of the file become zero leaves, not zero-data
    // leaves: the second leaf is the all-zero filler hash.
    let mut expected = [0u8; 64];
    expected[..32].copy_from_slice(&sha256(&block));
    assert_eq!(v2_piece_hash(&block, block.len(), 2), sha256(&expected));

    // An all-padding piece is the root of a tree of zero leaves.
    assert_eq!(v2_piece_hash(&[], 0, 2), sha256(&[0u8; 64]));
}

#[test]
fn v2_merkle_proof_verifies_against_the_root() {
    // Five hashes: the list is padded to eight leaves, so this also
    // covers a non-power-of-two piece layer.
    let hashes: Vec<[u8; 32]> = (0..5u8).map(|index| sha256(&[index])).collect();
    let root = merkle_root_v2(&hashes);
    for (index, hash) in hashes.iter().enumerate() {
        let proof = merkle_proof_v2(&hashes, index).unwrap();
        assert!(verify_merkle_proof_v2(*hash, index, &proof, root));
    }
    assert_eq!(merkle_proof_v2(&hashes, hashes.len()), None);
}

#[test]
fn v2_merkle_proof_rejects_a_wrong_piece() {
    let hashes: Vec<[u8; 32]> = (0..4u8).map(|index| sha256(&[index])).collect();
    let root = merkle_root_v2(&hashes);
    let proof = merkle_proof_v2(&hashes, 2).unwrap();
    assert!(!verify_merkle_proof_v2([0xee; 32], 2, &proof, root));
}

#[test]
fn v2_merkle_proof_rejects_a_wrong_root() {
    let hashes: Vec<[u8; 32]> = (0..4u8).map(|index| sha256(&[index])).collect();
    let proof = merkle_proof_v2(&hashes, 1).unwrap();
    assert!(!verify_merkle_proof_v2(hashes[1], 1, &proof, [0xee; 32]));
}

#[test]
fn v2_merkle_proof_rejects_a_truncated_proof() {
    let hashes: Vec<[u8; 32]> = (0..4u8).map(|index| sha256(&[index])).collect();
    let root = merkle_root_v2(&hashes);
    let proof = merkle_proof_v2(&hashes, 0).unwrap();
    assert_eq!(proof.len(), 2);
    // Index zero still fits the shortened tree, so only the hash chain
    // can catch the missing uncle.
    assert!(!verify_merkle_proof_v2(hashes[0], 0, &proof[..1], root));
    assert!(!verify_merkle_proof_v2(hashes[0], 0, &[], root));
    // An index outside the tree covered by the proof is rejected too.
    assert!(!verify_merkle_proof_v2(hashes[3], 4, &proof, root));
}

/// BEP 30 hash list for `piece`: the piece's own hash, its sibling and its
/// uncles up to and including the root, as `(breadth-first offset, hash)`.
fn merkle_path(leaves: &[[u8; 20]], piece: usize) -> Vec<(usize, [u8; 20])> {
    let width = leaves.len().next_power_of_two();
    let mut level = leaves.to_vec();
    level.resize(width, [0u8; 20]);
    let mut position = piece;
    let mut path = vec![(width - 1 + piece, level[piece])];
    while level.len() > 1 {
        let base = level.len() - 1;
        path.push((base + (position ^ 1), level[position ^ 1]));
        let mut parents = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            let mut joined = [0u8; 40];
            joined[..20].copy_from_slice(&pair[0]);
            joined[20..].copy_from_slice(&pair[1]);
            parents.push(sha1::sha1(&joined));
        }
        level = parents;
        position /= 2;
    }
    path.push((0, level[0]));
    path
}

#[test]
fn bep30_merkle_path_verifies_against_the_root() {
    // Five leaves: the tree is padded to eight, covering a non-power-of-two
    // piece count.
    let leaves: Vec<[u8; 20]> = (0..5u8).map(|index| sha1::sha1(&[index])).collect();
    let root = merkle_root(&leaves);
    let width = leaves.len().next_power_of_two();
    for (piece, hash) in leaves.iter().enumerate() {
        let path = merkle_path(&leaves, piece);
        assert!(
            verify_merkle_path(*hash, piece, width, &path, root),
            "piece {piece}"
        );
    }
}

#[test]
fn bep30_merkle_path_rejects_a_wrong_piece() {
    let leaves: Vec<[u8; 20]> = (0..4u8).map(|index| sha1::sha1(&[index])).collect();
    let root = merkle_root(&leaves);
    let path = merkle_path(&leaves, 2);
    assert!(!verify_merkle_path([0xee; 20], 2, 4, &path, root));
    // The own-hash entry in the path must also match the bytes.
    let mut tampered = path.clone();
    tampered[0].1 = [0xee; 20];
    assert!(!verify_merkle_path(leaves[2], 2, 4, &tampered, root));
}

#[test]
fn bep30_merkle_path_rejects_a_wrong_root() {
    let leaves: Vec<[u8; 20]> = (0..4u8).map(|index| sha1::sha1(&[index])).collect();
    let path = merkle_path(&leaves, 1);
    assert!(!verify_merkle_path(leaves[1], 1, 4, &path, [0xee; 20]));
}

#[test]
fn bep30_merkle_path_rejects_a_truncated_path() {
    let leaves: Vec<[u8; 20]> = (0..4u8).map(|index| sha1::sha1(&[index])).collect();
    let root = merkle_root(&leaves);
    let path = merkle_path(&leaves, 0);
    // Without the uncle the fold cannot reach the root.
    assert!(!verify_merkle_path(leaves[0], 0, 4, &path[..2], root));
    assert!(!verify_merkle_path(leaves[0], 0, 4, &[], root));
    // A piece outside the leaf layer cannot be valid.
    assert!(!verify_merkle_path(leaves[0], 4, 4, &path, root));
    // A leaf count that is not a power of two has no BEP 30 tree.
    assert!(!verify_merkle_path(leaves[0], 0, 3, &path, root));
}

#[test]
fn bep30_known_merkle_path_matches_the_full_one() {
    // Five leaves pad the tree to eight, like a non-power-of-two piece count.
    let leaves: Vec<[u8; 20]> = (0..5u8).map(|index| sha1::sha1(&[index])).collect();
    let root = merkle_root(&leaves);
    let width = leaves.len().next_power_of_two();
    let known: Vec<Option<[u8; 20]>> = leaves.iter().copied().map(Some).collect();
    for (piece, hash) in leaves.iter().enumerate() {
        let path = crate::metadata::merkle::merkle_path_known(&known, piece).unwrap();
        assert_eq!(
            path,
            crate::metadata::merkle::merkle_path(&leaves, piece).unwrap(),
            "piece {piece}"
        );
        assert!(verify_merkle_path(*hash, piece, width, &path, root));
    }
}

#[test]
fn bep30_known_merkle_path_needs_the_own_hash_and_every_uncle() {
    let leaves: Vec<[u8; 20]> = (0..4u8).map(|index| sha1::sha1(&[index])).collect();
    let mut known: Vec<Option<[u8; 20]>> = leaves.iter().copied().map(Some).collect();

    // Piece 0's own hash is unknown.
    known[0] = None;
    assert_eq!(crate::metadata::merkle::merkle_path_known(&known, 0), None);
    // Piece 1 misses its first-level sibling (leaf 0).
    assert_eq!(crate::metadata::merkle::merkle_path_known(&known, 1), None);
    // Piece 2 has its first-level sibling but misses the uncle above it.
    assert_eq!(crate::metadata::merkle::merkle_path_known(&known, 2), None);
    // Piece 3 does not need leaf 0 at the first level, but does higher up.
    assert_eq!(crate::metadata::merkle::merkle_path_known(&known, 3), None);
    // A piece outside the known range has no own hash.
    assert_eq!(crate::metadata::merkle::merkle_path_known(&known, 4), None);

    known[0] = Some(leaves[0]);
    for piece in 0..leaves.len() {
        assert!(
            crate::metadata::merkle::merkle_path_known(&known, piece).is_some(),
            "piece {piece}"
        );
    }
}

#[test]
fn sha256_known_vectors() {
    assert_eq!(
        crate::util::hex_encode(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        crate::util::hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
