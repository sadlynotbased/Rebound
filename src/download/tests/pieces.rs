use super::*;

/// Torrent info whose files are `(length, padding)` pairs.
fn torrent_info(piece_length: u64, pieces: usize, files: &[(u64, bool)]) -> TorrentInfo {
    use crate::metadata::FileEntry;
    let files: Vec<FileEntry> = files
        .iter()
        .enumerate()
        .map(|(index, &(length, padding))| FileEntry {
            path: PathBuf::from(format!("file{index}")),
            length,
            padding,
        })
        .collect();
    let total_length = files.iter().map(|file| file.length).sum();
    TorrentInfo {
        name: "test".to_string(),
        piece_length,
        pieces: vec![[0u8; 20]; pieces],
        files,
        is_multi: true,
        total_length,
        private: false,
    }
}

#[test]
fn wanted_pieces_skip_padding_only_pieces() {
    // Three 16-byte pieces: real file | padding | real file.
    let info = torrent_info(16, 3, &[(16, false), (16, true), (16, false)]);
    let wanted = wanted_pieces(&info);
    assert!(wanted.get(0));
    assert!(!wanted.get(1));
    assert!(wanted.get(2));
}

#[test]
fn wanted_pieces_keep_pieces_shared_with_padding() {
    // 20 bytes of data then 12 bytes of padding: piece 1 spans both, and
    // blocks are requested per piece, so it has to stay wanted.
    let info = torrent_info(16, 2, &[(20, false), (12, true)]);
    let wanted = wanted_pieces(&info);
    assert!(wanted.get(0));
    assert!(wanted.get(1));
}

#[test]
fn remaining_wanted_ignores_unwanted_pieces() {
    let wanted = bits(&[true, false, true]);
    assert_eq!(remaining_wanted(&bits(&[true, false, false]), &wanted), 1);
    assert_eq!(remaining_wanted(&bits(&[false, false, false]), &wanted), 2);
    assert_eq!(remaining_wanted(&bits(&[true, false, true]), &wanted), 0);
}

#[test]
fn partial_seed_has_every_wanted_piece_but_not_all() {
    let wanted = bits(&[true, false, true]);
    assert!(is_partial_seed(&bits(&[true, false, true]), &wanted));
    assert!(!is_partial_seed(&bits(&[true, false, false]), &wanted));
    // Having every piece makes it a full seed, not a partial one.
    assert!(!is_partial_seed(&bits(&[true, true, true]), &wanted));
    // A peer that wants nothing is upload-only too.
    assert!(is_partial_seed(&Bitfield::new(3), &Bitfield::new(3)));
}

#[test]
fn rarest_piece_is_preferred() {
    let have = Bitfield::new(4);
    let availability = [5u32, 1, 3, 1];
    let queue: VecDeque<u32> = (0..4).collect();
    let mut best = None;
    for position in 0..queue.len() {
        let piece = queue[position] as usize;
        if have.get(piece) {
            continue;
        }
        let score = availability[piece];
        if best
            .map(|best: usize| score < availability[queue[best] as usize])
            .unwrap_or(true)
        {
            best = Some(position);
        }
    }
    assert_eq!(best, Some(1));
}

#[test]
fn allowed_fast_restricts_choice_while_choking() {
    let have = Bitfield::new(8);
    let availability = [9u32, 1, 5, 2, 8, 3, 7, 4];
    let queue: VecDeque<u32> = (0..8).collect();
    let allowed: BTreeSet<u32> = [2, 5].into_iter().collect();

    // Unchoked: the rarest piece overall wins.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, None, None),
        Some(1)
    );
    // Choked: only allowed-fast pieces are considered, rarest first.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, Some(&allowed), None),
        Some(5)
    );
    // An empty allowed set yields nothing.
    assert_eq!(
        choose_piece(
            &queue,
            &have,
            &availability,
            None,
            Some(&BTreeSet::new()),
            None
        ),
        None
    );
}

#[test]
fn allowed_fast_is_found_beyond_the_normal_window() {
    let pieces = CLAIM_WINDOW as u32 + 4;
    let have = Bitfield::new(pieces as usize);
    let availability = vec![0u32; pieces as usize];
    let queue: VecDeque<u32> = (0..pieces).collect();
    let last = pieces - 1;
    let allowed: BTreeSet<u32> = [last].into_iter().collect();

    // The normal scan only looks at the window, so it picks the front.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, None, None),
        Some(0)
    );
    // A restricted scan covers the whole queue and finds the allowed piece.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, Some(&allowed), None),
        Some(last as usize)
    );
}

#[test]
fn allowed_fast_skips_pieces_we_have_or_peer_lacks() {
    let mut have = Bitfield::new(4);
    have.set(1);
    let availability = [1u32, 1, 1, 1];
    let queue: VecDeque<u32> = (0..4).collect();
    let allowed: BTreeSet<u32> = [1, 2].into_iter().collect();

    // Piece 1 is already ours.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, Some(&allowed), None),
        Some(2)
    );
    let mut peer_has = Bitfield::new(4);
    peer_has.set(3);
    // Neither remaining allowed piece is served by this peer.
    assert_eq!(
        choose_piece(
            &queue,
            &have,
            &availability,
            Some(&peer_has),
            Some(&allowed),
            None
        ),
        None
    );
}
