use super::*;
use crate::metadata::FileEntry;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let unique = format!(
        "rebound-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    fs::create_dir_all(&path).unwrap();
    path
}

fn info(files: Vec<FileEntry>, multi: bool) -> TorrentInfo {
    let total = files.iter().map(|file| file.length).sum();
    TorrentInfo {
        name: "root".to_string(),
        piece_length: 16,
        pieces: Vec::new(),
        files,
        is_multi: multi,
        total_length: total,
        private: false,
    }
}

#[test]
fn writes_single_file() {
    let dir = temp_dir("single");
    let output = dir.join("out.bin");
    let mut storage = Storage::create(
        &output,
        &info(
            vec![FileEntry {
                path: output.clone(),
                length: 10,
                padding: false,
            }],
            false,
        ),
    )
    .unwrap();
    storage.write_at(2, b"abcdef").unwrap();
    storage.write_at(8, b"ij").unwrap();
    storage.flush().unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"\0\0abcdefij");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writes_across_file_boundaries_and_skips_padding() {
    let dir = temp_dir("multi");
    let files = vec![
        FileEntry {
            path: PathBuf::from("a.bin"),
            length: 5,
            padding: false,
        },
        FileEntry {
            path: PathBuf::from("pad"),
            length: 3,
            padding: true,
        },
        FileEntry {
            path: PathBuf::from("sub/b.bin"),
            length: 4,
            padding: false,
        },
    ];
    let mut storage = Storage::create(&dir, &info(files, true)).unwrap();
    // 12 bytes: 5 in a.bin, 3 padding, 4 in sub/b.bin.
    storage.write_at(0, b"0123456789ab").unwrap();
    storage.flush().unwrap();
    assert_eq!(fs::read(dir.join("a.bin")).unwrap(), b"01234");
    assert_eq!(fs::read(dir.join("sub/b.bin")).unwrap(), b"89ab");
    assert!(!dir.join("pad").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn selection_discards_unselected_files() {
    let dir = temp_dir("selection");
    let files = vec![
        FileEntry {
            path: PathBuf::from("a.bin"),
            length: 5,
            padding: false,
        },
        FileEntry {
            path: PathBuf::from("b.bin"),
            length: 5,
            padding: false,
        },
        FileEntry {
            path: PathBuf::from("c.bin"),
            length: 5,
            padding: false,
        },
    ];
    let info = info(files, true);
    let selection = FileSelection::from_indices(&info, &[1]).unwrap();
    let mut storage = Storage::create_with_selection(&dir, &info, Some(&selection)).unwrap();
    storage.write_at(0, b"0123456789abcde").unwrap();
    storage.flush().unwrap();
    assert!(!dir.join("a.bin").exists());
    assert_eq!(fs::read(dir.join("b.bin")).unwrap(), b"56789");
    assert!(!dir.join("c.bin").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn create_extends_a_short_file_but_never_truncates_a_long_one() {
    let dir = temp_dir("resize");
    let short = dir.join("short.bin");
    let long = dir.join("long.bin");
    fs::write(&short, b"ab").unwrap();
    fs::write(&long, vec![0x7fu8; 32]).unwrap();
    let info = info(
        vec![
            FileEntry {
                path: short.clone(),
                length: 8,
                padding: false,
            },
            FileEntry {
                path: long.clone(),
                length: 8,
                padding: false,
            },
        ],
        true,
    );
    let mut storage = Storage::create(&dir, &info).unwrap();
    // The short file grew to the torrent length.
    assert_eq!(fs::metadata(&short).unwrap().len(), 8);
    // The longer file kept its size and its tail.
    assert_eq!(fs::metadata(&long).unwrap().len(), 32);
    storage.write_at(8, b"12345678").unwrap();
    storage.flush().unwrap();
    assert_eq!(&fs::read(&long).unwrap()[..8], b"12345678");
    assert_eq!(&fs::read(&long).unwrap()[8..], &[0x7f; 24]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rejects_writes_past_the_end() {
    let dir = temp_dir("bounds");
    let output = dir.join("out.bin");
    let mut storage = Storage::create(
        &output,
        &info(
            vec![FileEntry {
                path: output.clone(),
                length: 4,
                padding: false,
            }],
            false,
        ),
    )
    .unwrap();
    assert!(storage.write_at(4, b"x").is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reads_back_across_files_and_padding() {
    let dir = temp_dir("read");
    let files = vec![
        FileEntry {
            path: PathBuf::from("a.bin"),
            length: 5,
            padding: false,
        },
        FileEntry {
            path: PathBuf::from("pad"),
            length: 3,
            padding: true,
        },
        FileEntry {
            path: PathBuf::from("sub/b.bin"),
            length: 4,
            padding: false,
        },
    ];
    let mut storage = Storage::create(&dir, &info(files, true)).unwrap();
    storage.write_at(0, b"0123456789ab").unwrap();
    let mut buffer = [0u8; 12];
    storage.read_at(0, &mut buffer).unwrap();
    assert_eq!(&buffer, b"01234\0\0\089ab");
    let mut middle = [0xffu8; 4];
    storage.read_at(4, &mut middle).unwrap();
    assert_eq!(&middle, b"4\0\0\0");
    fs::remove_dir_all(dir).unwrap();
}
