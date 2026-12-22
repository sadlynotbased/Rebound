use super::*;

/// Pieces that hold at least one byte of a real (non-padding) file.
///
/// Padding files are part of the torrent's byte stream but are never stored
/// (see [`crate::storage`]), so a piece made up entirely of padding does not
/// need to be downloaded. A peer that is missing only such pieces is a
/// *partial seed* in the sense of BEP 21: incomplete, but with nothing left
/// that it wants.
pub(super) fn wanted_pieces(info: &TorrentInfo) -> Bitfield {
    let mut wanted = Bitfield::new(info.piece_count());
    if info.piece_length == 0 {
        return wanted;
    }
    let mut offset = 0u64;
    for file in &info.files {
        let start = offset;
        offset = offset.saturating_add(file.length);
        if file.padding || file.length == 0 {
            continue;
        }
        // A piece shared between a real file and padding is still wanted:
        // blocks are fetched per piece, never per file.
        let first = start / info.piece_length;
        let last = (offset - 1) / info.piece_length;
        for index in first..=last {
            wanted.set(index as usize);
        }
    }
    wanted
}

/// Number of wanted pieces still missing.
pub(super) fn remaining_wanted(have: &Bitfield, wanted: &Bitfield) -> usize {
    (0..wanted.len())
        .filter(|&index| wanted.get(index) && !have.get(index))
        .count()
}

/// Whether this peer is a BEP 21 partial seed.
///
/// That is the case when some pieces are missing but every piece we want is
/// present. A peer that has every piece is a full seed, not a partial one.
pub(super) fn is_partial_seed(have: &Bitfield, wanted: &Bitfield) -> bool {
    !have.has_all() && remaining_wanted(have, wanted) == 0
}
