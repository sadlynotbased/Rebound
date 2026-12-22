use super::*;
use std::path::PathBuf;

/// A multi-file torrent with the given file lengths and a piece length.
fn selection_info(lengths: &[u64], piece_length: u64) -> TorrentInfo {
    let files: Vec<FileEntry> = lengths
        .iter()
        .enumerate()
        .map(|(index, &length)| FileEntry {
            path: PathBuf::from(format!("file{index}")),
            length,
            padding: false,
        })
        .collect();
    TorrentInfo {
        name: "selection".to_string(),
        piece_length,
        pieces: Vec::new(),
        files,
        is_multi: true,
        total_length: lengths.iter().sum(),
        private: false,
    }
}

#[test]
fn selection_keeps_pieces_spanning_selected_and_unselected_files() {
    // Three 8-byte files but pieces of 10 bytes: pieces 0 and 1 each cross a
    // file boundary, so selecting only the middle file still wants both.
    let info = selection_info(&[8, 8, 8], 10);
    let selection = FileSelection::from_indices(&info, &[1]).unwrap();
    assert_eq!(info.selected_pieces(&selection), vec![true, true, false]);

    // With a 16-byte piece length piece 0 covers files 0 and 1, and piece 1
    // covers files 1 and 2: both intersect the selected middle file.
    let info = selection_info(&[10, 10, 10], 16);
    let selection = FileSelection::from_indices(&info, &[1]).unwrap();
    assert_eq!(info.selected_pieces(&selection), vec![true, true]);
}

#[test]
fn selection_queues_only_pieces_of_selected_files() {
    // One 16-byte piece per file: selecting the middle file selects piece 1.
    let info = selection_info(&[16, 16, 16], 16);
    let selection = FileSelection::from_indices(&info, &[1]).unwrap();
    assert_eq!(info.selected_pieces(&selection), vec![false, true, false]);
}

#[test]
fn selection_ignores_out_of_range_indices() {
    let info = selection_info(&[16, 16, 16], 16);
    // Only invalid indices: nothing is selected, so the caller keeps the
    // default of downloading everything.
    assert!(FileSelection::from_indices(&info, &[3, 99]).is_none());
    // Valid indices survive alongside invalid ones.
    let selection = FileSelection::from_indices(&info, &[2, 99]).unwrap();
    assert!(!selection.is_selected(0));
    assert!(!selection.is_selected(1));
    assert!(selection.is_selected(2));
    assert!(!selection.selects_all(&info));
    let everything = FileSelection::from_indices(&info, &[0, 1, 2]).unwrap();
    assert!(everything.selects_all(&info));
}
