use super::*;
use crate::torrent::FileMatch;

/// A match entry for one file, whole or partial.
fn file_match(whole: bool) -> FileMatch {
    FileMatch {
        path: "a.bin".to_string(),
        local_path: "a.bin".to_string(),
        matched_bytes: if whole { 10 } else { 4 },
        whole,
        shared_pieces: 0,
    }
}

#[test]
fn decision_covers_download_partial_and_skip() {
    assert_eq!(
        local_data_decision(&LocalDataMatch::default()),
        LocalDataDecision::Download
    );
    assert_eq!(
        local_data_decision(&LocalDataMatch {
            files: vec![file_match(false)],
            can_skip: false,
        }),
        LocalDataDecision::Partial
    );
    assert_eq!(
        local_data_decision(&LocalDataMatch {
            files: vec![file_match(true)],
            can_skip: true,
        }),
        LocalDataDecision::Skip
    );
}

#[test]
fn the_initial_announce_reports_the_torrent_size() {
    use crate::bencode::Value;

    let info = Value::dict([
        ("name", Value::text("a.bin")),
        ("length", Value::int(100)),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 7 * 20])),
    ]);
    let encoded = crate::bencode::encode_to_vec(&info);
    assert_eq!(initial_left(Some(&encoded)), 100);
    // A magnet does not know the size yet.
    assert_eq!(initial_left(None), 0);
    // Malformed metadata falls back to zero instead of failing discovery.
    assert_eq!(initial_left(Some(b"not bencode")), 0);
}

#[test]
fn scans_regular_files_recursively() {
    let directory = std::env::temp_dir().join(format!(
        "rebound-local-data-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(directory.join("sub")).unwrap();
    std::fs::write(directory.join("a.bin"), b"hello").unwrap();
    std::fs::write(directory.join("sub/b.bin"), b"world!").unwrap();

    let mut files = scan_directory(&directory);
    files.sort_by(|left, right| left.path.cmp(&right.path));
    assert_eq!(
        files,
        vec![
            LocalFile {
                path: "a.bin".to_string(),
                length: 5,
                pieces: Vec::new(),
            },
            LocalFile {
                path: "sub/b.bin".to_string(),
                length: 6,
                pieces: Vec::new(),
            },
        ]
    );

    std::fs::remove_dir_all(&directory).unwrap();
}
