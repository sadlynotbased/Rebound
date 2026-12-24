use super::*;
use crate::torrent::FileMatch;
use std::net::Ipv4Addr;

/// A routable address with a distinct port.
fn peer_address(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[test]
fn routes_deduplicate_and_queue_for_metadata_workers() {
    let router = PeerRouter::new();
    router.route(peer_address(1));
    router.route(peer_address(1));
    router.route(peer_address(0)); // no port: never routable
    assert_eq!(router.discovered(), 1);
    // The second copy was dropped, so one take gets one address.
    assert_eq!(router.take(Duration::ZERO), Some(peer_address(1)));
    assert_eq!(router.take(Duration::ZERO), None);
    // Nothing is running any more, so the router is finished.
    router.channel_closed();
    assert!(router.finished());
}

#[test]
fn a_worker_keeps_waiting_while_discovery_is_still_running() {
    let router = PeerRouter::new();
    let _guard = DiscoveryGuard::new(&router);
    router.channel_closed();
    // Discovery has not reported back yet: an empty take must not be read as
    // the end of the stream.
    assert!(!router.finished());
    // A late discovery result still arrives.
    router.route(peer_address(2));
    assert_eq!(router.take(Duration::from_secs(1)), Some(peer_address(2)));
    drop(_guard);
    assert!(router.finished());
}

#[test]
fn attaching_the_pool_seeds_it_with_every_discovery() {
    let router = PeerRouter::new();
    router.route(peer_address(3));
    router.route(peer_address(4));
    let pool = Arc::new(PeerPool::new(&[], Duration::from_secs(1)));
    router.attach_pool(Arc::clone(&pool));
    // Everything queued for metadata workers is now pending a connection.
    let pending: Vec<SocketAddr> = pool
        .state
        .lock()
        .unwrap()
        .pending
        .iter()
        .map(|entry| entry.address)
        .collect();
    assert_eq!(pending, vec![peer_address(3), peer_address(4)]);
    // Later discoveries bypass the queue and join the pool directly.
    router.route(peer_address(5));
    let pending: Vec<SocketAddr> = pool
        .state
        .lock()
        .unwrap()
        .pending
        .iter()
        .map(|entry| entry.address)
        .collect();
    assert_eq!(pending.len(), 3);
    assert!(pending.contains(&peer_address(5)));
    assert_eq!(router.discovered(), 3);
}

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
