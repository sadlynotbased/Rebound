use super::*;

/// Pieces to download: real-file pieces narrowed to a BEP 53 selection.
pub(super) fn wanted_pieces_for(
    info: &TorrentInfo,
    selection: Option<&metadata::FileSelection>,
) -> Bitfield {
    let mut wanted = wanted_pieces(info);
    if let Some(selection) = selection {
        for (index, selected) in info.selected_pieces(selection).into_iter().enumerate() {
            if !selected {
                wanted.clear(index);
            }
        }
    }
    wanted
}

/// Pieces whose whole byte range is stored for a BEP 53 selection.
///
/// A piece that spans a selected and an unselected file is downloaded (to
/// verify it) but its unselected bytes are discarded, so it must not be
/// advertised or served.
pub(super) fn servable_pieces(
    info: &TorrentInfo,
    selection: Option<&metadata::FileSelection>,
) -> Bitfield {
    let mut servable = all_pieces(info.piece_count());
    let Some(selection) = selection else {
        return servable;
    };
    if info.piece_length == 0 {
        return servable;
    }
    let mut start = 0u64;
    for (index, file) in info.files.iter().enumerate() {
        let end = start.saturating_add(file.length);
        if file.length > 0 && !file.padding && !selection.is_selected(index) {
            let first = start / info.piece_length;
            let last = (end - 1) / info.piece_length;
            for piece in first..=last {
                servable.clear(piece as usize);
            }
        }
        start = end;
    }
    servable
}

/// Whether every wanted piece can still be checked with a BEP 53 selection.
///
/// A selection skips the final whole-torrent root checks, because the Merkle
/// trees of partially selected files are incomplete. That is only safe when
/// each piece already has an immediate hash: SHA-1 piece hashes, or a BEP 52
/// piece-layer hash (a single-piece file's root counts too).
pub(super) fn selection_is_verifiable(
    wanted: &Bitfield,
    has_piece_hashes: bool,
    merkle_root: Option<[u8; 20]>,
    v2: Option<&Bep52>,
    v2_only: bool,
) -> bool {
    // A BEP 30 torrent known only by its root hash accepts pieces
    // provisionally; with the final check disabled that would be unverified.
    if merkle_root.is_some() && !has_piece_hashes {
        return false;
    }
    if v2_only {
        if let Some(v2) = v2 {
            for (index, entry) in v2.pieces.iter().enumerate() {
                if !wanted.get(index) {
                    continue;
                }
                if let Some(entry) = entry {
                    if entry.expected(&v2.layers).is_none() {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn download_pieces(
    peers: &[SocketAddr],
    info: &TorrentInfo,
    merkle_root: Option<[u8; 20]>,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    mut storage: Storage,
    resume: bool,
    trackers: &[String],
    web_seeds: &[String],
    http_seeds: &[String],
    peer_limit: usize,
    v2: Option<Bep52>,
    options: &Options,
    pool: Option<Arc<PeerPool>>,
) -> Result<(), DownloadError> {
    let num_pieces = info.piece_count();
    let has_piece_hashes = info.has_piece_hashes();
    let v2_only = v2
        .as_ref()
        .map(|v2| is_v2_only(info_hash, Some(&v2.info_hash)))
        .unwrap_or(false);

    // A BEP 53 selection narrows both the queue and the resume scan. The
    // selection lives in storage so the engine's public entry point (and its
    // tests) stay unchanged.
    let selection_active = storage.selection().is_some();
    let wanted = wanted_pieces_for(info, storage.selection());
    if selection_active
        && !selection_is_verifiable(&wanted, has_piece_hashes, merkle_root, v2.as_ref(), v2_only)
    {
        return Err(DownloadError::Metadata(
            "file selection needs per-piece hashes to verify the download".to_string(),
        ));
    }

    // Resume: hash what is already on disk and keep the good pieces.
    let mut have = Bitfield::new(num_pieces);
    let mut downloaded = 0u64;
    // Recorded v2 piece hashes, needed for the final Merkle root check (and
    // filled in during resume for pieces that are kept).
    let mut v2_leaves: Option<Vec<Option<[u8; 32]>>> = v2.as_ref().map(|_| vec![None; num_pieces]);
    if resume && v2_only {
        // Pure v2: pieces are verified against the file Merkle tree. Without
        // piece layers only single-piece files have a hash known up front.
        if let Some(v2) = &v2 {
            let mut verified = 0usize;
            let mut known = 0usize;
            for index in 0..num_pieces as u32 {
                if !wanted.get(index as usize) {
                    continue;
                }
                let length = info.piece_len(index) as usize;
                let mut buffer = vec![0u8; length];
                if storage
                    .read_at(index as u64 * info.piece_length, &mut buffer)
                    .is_err()
                {
                    break;
                }
                let Some(entry) = v2.pieces.get(index as usize).and_then(Option::as_ref) else {
                    continue;
                };
                let Some(expected) = entry.expected(&v2.layers) else {
                    continue;
                };
                known += 1;
                let computed = entry.compute(&buffer);
                if computed == expected {
                    have.set(index as usize);
                    downloaded += length as u64;
                    if let Some(leaves) = v2_leaves.as_mut() {
                        leaves[index as usize] = Some(computed);
                    }
                    verified += 1;
                }
            }
            if verified > 0 {
                ui::message(&format!("  resume: {verified} v2 piece(s) already on disk"));
            } else if known == 0 {
                ui::message("  resume skipped: no v2 piece layers to verify against");
            }
        }
    } else if resume && !has_piece_hashes {
        // A Merkle torrent known only by its root hash has nothing to check
        // individual pieces against; start over and verify the root instead.
        ui::message("  resume skipped: no per-piece hashes for this Merkle torrent");
    } else if resume {
        for index in 0..num_pieces as u32 {
            if !wanted.get(index as usize) {
                continue;
            }
            let length = info.piece_len(index) as usize;
            let mut buffer = vec![0u8; length];
            if storage
                .read_at(index as u64 * info.piece_length, &mut buffer)
                .is_err()
            {
                break;
            }
            if sha1::sha1(&buffer) == info.pieces[index as usize] {
                // Hybrid torrents also carry a v2 tree: reject a piece that
                // the v1 hash likes but the v2 layers do not.
                if let Some(v2) = &v2 {
                    if let Some(entry) = v2.pieces.get(index as usize).and_then(Option::as_ref) {
                        let computed = entry.compute(&buffer);
                        if let Some(expected) = entry.expected(&v2.layers) {
                            if expected != computed {
                                continue;
                            }
                        }
                        if let Some(leaves) = v2_leaves.as_mut() {
                            leaves[index as usize] = Some(computed);
                        }
                    }
                }
                have.set(index as usize);
                downloaded += length as u64;
            }
        }
        if have.count() > 0 {
            ui::message(&format!(
                "  resume: {} piece(s) already on disk",
                have.count()
            ));
        }
    }

    let remaining = remaining_wanted(&have, &wanted);
    let partial_seed = is_partial_seed(&have, &wanted);
    let queue: VecDeque<u32> = (0..num_pieces as u32)
        .filter(|index| wanted.get(*index as usize) && !have.get(*index as usize))
        .collect();
    // Pieces spanning an unselected file can be downloaded but not served.
    let servable = servable_pieces(info, storage.selection());
    // BEP 16 only applies once we are a seed: while pieces are still missing
    // the peer needs the normal bitfield to download them.
    let super_seed = (options.super_seed && remaining == 0).then(|| {
        let mut available = servable.clone();
        for index in 0..num_pieces {
            if !wanted.get(index) {
                available.clear(index);
            }
        }
        Mutex::new(SuperSeed::new(available))
    });
    let started = Instant::now();
    let (info_hash_v2, v2_pieces, v2_layers) = match v2 {
        Some(v2) => (Some(v2.info_hash), v2.pieces, v2.layers),
        None => (None, Vec::new(), BTreeMap::new()),
    };
    let had_super_seed = super_seed.is_some();
    let shared = Arc::new(Shared {
        info_hash: *info_hash,
        private: info.private,
        info_hash_v2,
        v2_only,
        v2_pieces,
        v2_layers,
        // With a partial selection the per-file Merkle trees are incomplete,
        // so their final root check is skipped (pieces are still checked
        // against any known piece hash).
        v2_leaves: if selection_active {
            None
        } else {
            v2_leaves.map(Mutex::new)
        },
        pieces: info.pieces.clone(),
        has_piece_hashes,
        merkle_root,
        merkle_leaves: (merkle_root.is_some() && !has_piece_hashes && !selection_active)
            .then(|| Mutex::new(vec![None; num_pieces])),
        piece_length: info.piece_length,
        total_length: info.total_length,
        num_pieces,
        wanted,
        have: Mutex::new(have),
        servable,
        availability: Mutex::new(vec![0; num_pieces]),
        queue: Mutex::new(queue),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(downloaded),
        initial_downloaded: downloaded,
        started,
        speed: Mutex::new(SpeedMeter::new(started, downloaded)),
        remaining: AtomicUsize::new(remaining),
        finished: AtomicBool::new(remaining == 0),
        last_report: Mutex::new(Instant::now()),
        last_progress: Mutex::new(Instant::now()),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed,
    });

    if remaining == 0 {
        if partial_seed {
            ui::message("  partial seed: all wanted pieces are present (BEP 21 upload-only)");
            // The swarm should see us as a partial seed, not a downloader.
            announce_partial_seed(trackers, &shared, peer_id, options.port, downloaded);
        } else {
            ui::message("already complete");
        }
        if !options.seed {
            return Ok(());
        }
    }

    // Callers that stream peers in while the download runs hand in their
    // pool; otherwise the given address list is all we have.
    let pool = pool.unwrap_or_else(|| Arc::new(PeerPool::new(peers, options.retry_base)));
    let choke = Arc::new(ChokeManager::new());
    let duplicates = Arc::new(DuplicateGuard::new());
    let mut web_handles = Vec::new();
    if info.is_multi {
        for files in multi_web_seed_sources(info, web_seeds) {
            let shared = Arc::clone(&shared);
            web_handles.push(thread::spawn(move || {
                download_from_web_seed("web seed", shared, |piece, shared| {
                    fetch_piece_from_web_seed_files(&files, piece, shared)
                });
            }));
        }
    } else {
        for url in web_seeds {
            let shared = Arc::clone(&shared);
            // BEP 19: a url-list entry ending in `/` is a directory, so the
            // torrent name is the file name inside it.
            let url = single_file_web_seed_url(url, &info.name);
            web_handles.push(thread::spawn(move || {
                download_from_web_seed("web seed", shared, |piece, shared| {
                    fetch_piece_from_web_seed(&url, piece, shared)
                });
            }));
        }
    }
    for url in http_seeds {
        let shared = Arc::clone(&shared);
        let url = url.clone();
        web_handles.push(thread::spawn(move || {
            download_from_web_seed("http seed", shared, |piece, shared| {
                fetch_piece_from_http_seed(&url, piece, shared)
            });
        }));
    }
    if options.listen {
        match spawn_listener(
            options.port,
            Arc::clone(&shared),
            Arc::clone(&pool),
            Arc::clone(&choke),
            *peer_id,
            Arc::clone(&duplicates),
        ) {
            // Listening is routine; only a failure is worth a line.
            Ok(()) => {}
            Err(error) => {
                ui::message(&format!(
                    "  could not listen on port {}: {error}",
                    options.port
                ));
            }
        }
    }
    if remaining > 0 {
        // Feed the progress bar while the download runs; it stops on its own
        // once every piece is verified (or when the UI ends).
        let monitor_shared = Arc::clone(&shared);
        let monitor_pool = Arc::clone(&pool);
        thread::spawn(move || monitor_progress(monitor_shared, monitor_pool));
        run_workers(
            Arc::clone(&shared),
            Arc::clone(&pool),
            *peer_id,
            options.timeout,
            peer_limit,
            trackers,
            options,
            Arc::clone(&choke),
            Arc::clone(&duplicates),
        );
    }
    if options.seed && shared.finished.load(Ordering::Relaxed) && !had_super_seed {
        // A seeder has no pieces to request, so the worker loop would exit
        // immediately and the seeder would only ever accept incoming
        // connections. Leechers that refuse to dial out still need to be
        // served: re-announce to discover them and dial their addresses.
        let dialer_shared = Arc::clone(&shared);
        let dialer_pool = Arc::clone(&pool);
        let dialer_choke = Arc::clone(&choke);
        let dialer_duplicates = duplicates;
        let dialer_trackers = trackers.to_vec();
        let dialer_options = options.clone();
        let dialer_peer_id = *peer_id;
        let dialer_limit = peer_limit;
        thread::spawn(move || {
            run_seed_dialer(
                dialer_shared,
                dialer_pool,
                dialer_choke,
                dialer_duplicates,
                dialer_peer_id,
                dialer_trackers,
                dialer_options,
                dialer_limit,
            );
        });
    }

    for handle in web_handles {
        let _ = handle.join();
    }

    if remaining > 0 {
        shared.storage.lock().unwrap().flush()?;
        let elapsed = shared.started.elapsed().as_secs_f64();
        let transferred = shared
            .downloaded
            .load(Ordering::Relaxed)
            .saturating_sub(shared.initial_downloaded);
        let average = transferred as f64 / elapsed.max(0.001) / 1_000_000.0;
        ui::message(&format!(
            "  {:.2} MB in {:.1} s ({:.2} MB/s average, {:.2} MB uploaded)",
            transferred as f64 / 1_000_000.0,
            elapsed,
            average,
            choke.uploaded() as f64 / 1_000_000.0
        ));
        let (missing, incomplete) = {
            let have = shared.have.lock().unwrap();
            (remaining_wanted(&have, &shared.wanted), !have.has_all())
        };
        if missing > 0 {
            return Err(DownloadError::Incomplete { missing });
        }
        if incomplete {
            // Every wanted piece arrived, but the torrent stays incomplete
            // (padding-only pieces). Announce the partial-seed state (BEP 21).
            ui::message("  partial seed: all wanted pieces are present (BEP 21 upload-only)");
            let downloaded = shared.downloaded.load(Ordering::Relaxed);
            announce_partial_seed(trackers, &shared, peer_id, options.port, downloaded);
        }
    }
    if !selection_active {
        verify_merkle_root(&shared)?;
        verify_v2_roots(&shared)?;
    }
    if options.seed {
        ui::message("seeding; press Ctrl-C to stop");
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
    Ok(())
}

/// Feed the progress bar until the download finishes or the UI ends.
///
/// The bar shows the share of the wanted stream on disk, the sliding-window
/// speed, and the peers in use out of all peers discovered so far.
fn monitor_progress(shared: Arc<Shared>, pool: Arc<PeerPool>) {
    // Bytes of wanted pieces the torrent holds in total.
    let total_bytes: u64 = (0..shared.num_pieces)
        .filter(|&index| shared.wanted.get(index))
        .map(|index| shared.piece_len(index as u32))
        .sum();
    while !shared.finished.load(Ordering::Relaxed) && !ui::stopped() {
        thread::sleep(Duration::from_millis(250));
        push_progress(&shared, &pool, total_bytes);
    }
    // Freeze the bar at its final state before it settles.
    push_progress(&shared, &pool, total_bytes);
}

/// Sample the shared state and the peer pool into one progress update.
fn push_progress(shared: &Shared, pool: &PeerPool, total_bytes: u64) {
    let speed = shared.speed.lock().unwrap().speed(Instant::now());
    let (peers_used, peers_found) = {
        let state = pool.state.lock().unwrap();
        (state.connected.len(), state.seen.len())
    };
    ui::progress(ui::Progress {
        total_bytes,
        left_bytes: shared.left(),
        speed_bps: speed,
        peers_used,
        peers_found,
    });
}

/// Keep a seeder connected to the swarm.
///
/// A seeder never requests pieces, so the download worker loop has nothing
/// to wait for and would exit immediately; a seeder that only accepts
/// incoming connections starves leechers that refuse to dial out. This
/// loop re-announces to the trackers to discover leechers and dials their
/// addresses, so the leecher sees an incoming connection and uploads flow.
/// Runs until the process ends (a seeder lives until Ctrl-C).
#[allow(clippy::too_many_arguments)]
fn run_seed_dialer(
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    choke: Arc<ChokeManager>,
    duplicates: Arc<DuplicateGuard>,
    peer_id: [u8; 20],
    trackers: Vec<String>,
    options: Options,
    max_peers: usize,
) {
    let mut last_refresh = Instant::now() - options.refresh_interval;
    loop {
        if ui::stopped() {
            return;
        }
        // Discover fresh leechers through the trackers, like the download
        // path's refresh does; re-announces carry left = 0.
        if last_refresh.elapsed() >= options.refresh_interval {
            last_refresh = Instant::now();
            let pool = Arc::clone(&pool);
            let trackers = trackers.clone();
            let info_hash = shared.info_hash;
            thread::spawn(move || {
                let summary = announce_all(&trackers, &info_hash, &peer_id, options.port, 0);
                for address in summary.peers {
                    pool.add(address);
                }
            });
        }
        // Dial every address whose retry has come due; the connection is
        // served by the same loop an accepted connection uses, so the
        // leecher receives our pieces (peer_worker is the *downloading*
        // worker and would exit at once on a finished download).
        let mut state = pool.state.lock().unwrap();
        while state.active < max_peers {
            let Some(entry) = pool.take_ready(&mut state) else {
                break;
            };
            state.active += 1;
            let address = entry.address;
            PeerPool::add_connection(&mut state, address);
            let attempts = entry.attempts;
            drop(state);
            let shared_worker = Arc::clone(&shared);
            let pool_worker = Arc::clone(&pool);
            let choke_worker = Arc::clone(&choke);
            let duplicates_worker = Arc::clone(&duplicates);
            thread::spawn(move || {
                let connection = match shared_worker.info_hash_v2 {
                    Some(hash) if shared_worker.v2_only => {
                        peer::connect_with_handshake_v2(address, &hash, &peer_id, options.timeout)
                    }
                    _ => peer::connect_with_handshake(
                        address,
                        &shared_worker.info_hash,
                        &peer_id,
                        options.timeout,
                    ),
                };
                if let Ok((stream, handshake)) = connection {
                    let _ = serve_established(
                        stream,
                        handshake,
                        address,
                        None,
                        Arc::clone(&shared_worker),
                        Arc::clone(&pool_worker),
                        Arc::clone(&choke_worker),
                        peer_id,
                        Arc::clone(&duplicates_worker),
                    );
                }
                // A seeder connection is never "finished": always let the
                // pool retry with backoff, so churn re-dials new leechers.
                pool_worker.worker_finished(address, attempts, false);
            });
            state = pool.state.lock().unwrap();
        }
        drop(state);
        let wait = pool
            .next_retry_in(&pool.state.lock().unwrap())
            .unwrap_or(Duration::from_millis(500))
            .min(Duration::from_millis(500));
        thread::sleep(wait.max(Duration::from_millis(200)));
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;
    use crate::metadata::FileEntry;
    use std::path::PathBuf;

    /// Three 16-byte files, one piece per file.
    fn three_file_info() -> TorrentInfo {
        let files: Vec<FileEntry> = (0..3)
            .map(|index| FileEntry {
                path: PathBuf::from(format!("file{index}")),
                length: 16,
                padding: false,
            })
            .collect();
        TorrentInfo {
            name: "selection".to_string(),
            piece_length: 16,
            pieces: vec![[0u8; 20]; 3],
            files,
            is_multi: true,
            total_length: 48,
            private: false,
        }
    }

    #[test]
    fn selection_is_refused_when_pieces_cannot_be_verified() {
        // A Merkle torrent known only by its root hash: pieces are accepted
        // provisionally, and a selection turns the final root check off.
        let mut info = three_file_info();
        info.pieces = vec![[0x77u8; 20]];
        assert!(!info.has_piece_hashes());
        let selection = metadata::FileSelection::from_indices(&info, &[1]).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "rebound-selection-unverifiable-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let storage = Storage::create_with_selection(&directory, &info, Some(&selection)).unwrap();
        let options = Options {
            listen: false,
            seed: false,
            enable_dht: false,
            enable_lsd: false,
            // Keep the would-be download short if the refusal is removed.
            idle_timeout: Duration::from_millis(100),
            refresh_interval: Duration::from_secs(3600),
            ..Options::default()
        };
        let result = download_pieces(
            &[],
            &info,
            Some([0x77u8; 20]),
            &[0u8; 20],
            &[0u8; 20],
            storage,
            false,
            &[],
            &[],
            &[],
            1,
            None,
            &options,
            None,
        );
        assert!(matches!(result, Err(DownloadError::Metadata(_))));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn selecting_the_middle_file_writes_and_requests_only_its_pieces() {
        let info = three_file_info();
        let selection = metadata::FileSelection::from_indices(&info, &[1]).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "rebound-selection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();

        let mut storage =
            Storage::create_with_selection(&directory, &info, Some(&selection)).unwrap();
        let stream: Vec<u8> = (0..48).collect();
        storage.write_at(0, &stream).unwrap();
        storage.flush().unwrap();
        // Only the selected file is created and written.
        assert!(!directory.join("file0").exists());
        assert_eq!(
            std::fs::read(directory.join("file1")).unwrap(),
            &stream[16..32]
        );
        assert!(!directory.join("file2").exists());

        // Only piece 1 (the middle file) is queued for download.
        let wanted = wanted_pieces_for(&info, Some(&selection));
        let queue: Vec<u32> = (0..info.piece_count() as u32)
            .filter(|index| wanted.get(*index as usize))
            .collect();
        assert_eq!(queue, vec![1]);

        std::fs::remove_dir_all(directory).unwrap();
    }
}
