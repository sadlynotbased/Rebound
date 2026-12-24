use super::*;

#[test]
fn super_seed_advertises_nothing_at_first() {
    let seed = SuperSeed::new(bits(&[true; 4]));
    assert_eq!(seed.advertise(), bits(&[false; 4]));
    assert!(!seed.is_complete());
}

#[test]
fn super_seed_reveals_one_piece_at_a_time() {
    let mut seed = SuperSeed::new(bits(&[true; 4]));
    seed.register(1);
    let first = seed.reveal(1).expect("first piece");
    // Nothing else until the peer announces the first piece.
    assert_eq!(seed.reveal(1), None);
    seed.note_have(1, first);
    let second = seed.reveal(1).expect("second piece");
    assert_ne!(first, second);
    // The first piece is never revealed to this peer again.
    seed.note_have(1, second);
    let third = seed.reveal(1).expect("third piece");
    assert_ne!(third, first);
    assert_ne!(third, second);
}

#[test]
fn super_seed_tracks_peers_separately() {
    let mut seed = SuperSeed::new(bits(&[true; 2]));
    seed.register(1);
    seed.register(2);
    let one = seed.reveal(1).expect("peer 1 piece");
    let two = seed.reveal(2).expect("peer 2 piece");
    // Fresh pieces are handed out before any duplicate.
    assert_ne!(one, two);
    // Each peer may only download the piece it was told about.
    assert!(seed.permits(1, one, 100));
    assert!(!seed.permits(1, two, 100));
    assert!(!seed.permits(3, one, 100));
    // A fully served piece is cut off.
    seed.served(1, one, 100);
    assert!(!seed.permits(1, one, 100));
    // Disconnecting releases the peer's state.
    seed.remove(1);
    assert!(!seed.permits(1, one, 100));
}

#[test]
fn super_seed_never_reveals_a_piece_it_does_not_have() {
    // Piece 1 is not available, but the one available piece has been seen,
    // so superseeding is complete and the normal reveal path runs.
    let mut seed = SuperSeed::new(bits(&[true, false]));
    seed.register(1);
    seed.note_have(1, 0);
    assert!(seed.is_complete());
    // The peer lacks piece 1, but we cannot announce it.
    assert_eq!(seed.reveal(1), None);
}

#[test]
fn super_seed_completes_when_every_piece_is_seen() {
    let mut seed = SuperSeed::new(bits(&[true, false, true]));
    seed.register(1);
    seed.note_have(1, 0);
    assert!(!seed.is_complete());
    seed.note_have(1, 2);
    assert!(seed.is_complete());
    // A completed superseed advertises everything and serves freely.
    assert_eq!(seed.advertise(), bits(&[true, false, true]));
    assert!(seed.permits(1, 2, 10));
    assert!(seed.permits(9, 0, 10));
}
