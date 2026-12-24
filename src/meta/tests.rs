use super::*;
use crate::bencode::{self, Value};

fn sample_torrent() -> Vec<u8> {
    let info = Value::dict([
        ("name", Value::text("dir")),
        ("piece length", Value::int(16)),
        ("pieces", Value::bytes(vec![0u8; 40])),
        ("private", Value::int(1)),
        (
            "files",
            Value::list(vec![
                Value::dict([
                    ("length", Value::int(10)),
                    ("path", Value::list(vec![Value::text("a.txt")])),
                ]),
                Value::dict([
                    ("length", Value::int(22)),
                    ("path", Value::list(vec![Value::text("b.bin")])),
                ]),
            ]),
        ),
    ]);
    bencode::encode_to_vec(&Value::dict([
        ("announce", Value::text("http://tracker.example/announce")),
        ("url-list", Value::text("http://seed.example/")),
        ("info", info),
    ]))
}

#[test]
fn describes_a_magnet() {
    let magnet = crate::magnet::parse(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Example&tr=udp%3A%2F%2Ft.example%3A6969&so=0,2",
    )
    .unwrap();
    let text = describe_magnet(&magnet);
    assert!(text.contains("Magnet link"));
    assert!(text.contains("0123456789abcdef0123456789abcdef01234567"));
    assert!(text.contains("Example"));
    assert!(text.contains("udp://t.example:6969"));
    assert!(text.contains("select only"));
    assert!(text.contains("0, 2"));
}

#[test]
fn describes_a_torrent_file() {
    let torrent = crate::torrent::parse(&sample_torrent()).unwrap();
    let text = describe_torrent(&torrent);
    assert!(text.contains("Torrent file"));
    assert!(text.contains("name"));
    assert!(text.contains("dir"));
    assert!(text.contains("private"));
    assert!(text.contains("yes"));
    assert!(text.contains("piece length"));
    assert!(text.contains("a.txt"));
    assert!(text.contains("b.bin"));
    assert!(text.contains("http://tracker.example/announce"));
    assert!(text.contains("http://seed.example/"));
    assert!(text.contains("32 bytes"));
}

#[test]
fn loads_magnets_and_torrent_paths() {
    let source = load("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567").unwrap();
    assert!(matches!(source, Source::Magnet(_)));
    assert!(load("/definitely/not/a/file").is_err());

    let directory = std::env::temp_dir().join(format!("rebound-meta-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("sample.torrent");
    std::fs::write(&path, sample_torrent()).unwrap();
    let source = load(path.to_str().unwrap()).unwrap();
    assert!(matches!(source, Source::Torrent(_)));
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn loads_a_magnet_scheme_case_insensitively() {
    let source = load("MAGNET:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567").unwrap();
    assert!(matches!(source, Source::Magnet(_)));
}

#[test]
fn formats_sizes() {
    assert_eq!(human_size(999), "999 bytes");
    assert_eq!(human_size(1_500), "1.50 KB");
    assert_eq!(human_size(57_145_661), "57.15 MB");
}
