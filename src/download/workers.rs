use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_workers(
    shared: Arc<Shared>,
    pool: Arc<PeerPool>,
    peer_id: [u8; 20],
    timeout: Duration,
    max_peers: usize,
    trackers: &[String],
    options: &Options,
    choke: Arc<ChokeManager>,
    duplicates: Arc<DuplicateGuard>,
) {
    let mut last_refresh = Instant::now() - options.refresh_interval;
    // REB_DEBUG only: watch what limits throughput while the download runs.
    // The handle is dropped on purpose: the reporter exits when the download
    // finishes, and a slow exit must not hold up the summary.
    drop(thread::spawn({
        let shared = Arc::clone(&shared);
        move || run_reporter(shared)
    }));
    loop {
        if shared.finished.load(Ordering::Relaxed) {
            break;
        }
        if shared.last_progress.lock().unwrap().elapsed() > options.idle_timeout {
            ui::message(&format!(
                "  no progress for {:?}, giving up",
                options.idle_timeout
            ));
            break;
        }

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
            let shared_done = Arc::clone(&shared);
            let pool_worker = Arc::clone(&pool);
            let choke_worker = Arc::clone(&choke);
            let duplicates_worker = Arc::clone(&duplicates);
            thread::spawn(move || {
                peer_worker(
                    address,
                    peer_id,
                    timeout,
                    shared_worker,
                    Arc::clone(&pool_worker),
                    choke_worker,
                    duplicates_worker,
                );
                let finished = shared_done.finished.load(Ordering::Relaxed);
                pool_worker.worker_finished(address, attempts, finished);
            });
            state = pool.state.lock().unwrap();
        }

        // Nothing connected: re-query trackers and the DHT, so a download
        // continues after a network switch or outage.
        if state.active == 0
            && last_refresh.elapsed() >= options.refresh_interval
            && pool.start_refresh()
        {
            last_refresh = Instant::now();
            let pool_refresh = Arc::clone(&pool);
            let trackers = trackers.to_vec();
            let info_hash = shared.info_hash;
            let use_dht = options.enable_dht && !shared.private;
            let port = options.port;
            // Re-announces carry the current progress, not a stale zero.
            let left = shared.left();
            thread::spawn(move || {
                refresh_peers(
                    &pool_refresh,
                    &trackers,
                    &info_hash,
                    &peer_id,
                    port,
                    left,
                    use_dht,
                );
                pool_refresh.finish_refresh();
            });
        }

        let wait = pool
            .next_retry_in(&state)
            .unwrap_or(Duration::from_millis(200))
            .min(Duration::from_millis(500));
        let (new_state, _) = pool.changed.wait_timeout(state, wait).unwrap();
        drop(new_state);
    }

    // Once every piece is verified there is nothing left to write, so a
    // worker still blocked on a socket must not delay exit. If we stopped
    // early (idle timeout), wait for writers before the caller flushes.
    if shared.finished.load(Ordering::Relaxed) {
        return;
    }

    let mut state = pool.state.lock().unwrap();
    while state.active > 0 {
        let (new_state, _) = pool
            .changed
            .wait_timeout(state, Duration::from_secs(1))
            .unwrap();
        state = new_state;
    }
}

/// Ask trackers and the DHT for fresh peers after a lull.
pub(super) fn refresh_peers(
    pool: &PeerPool,
    trackers: &[String],
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    left: u64,
    use_dht: bool,
) {
    let mut found = Vec::new();
    if !trackers.is_empty() {
        found.extend(announce_all(trackers, info_hash, peer_id, port, left).peers);
    }
    if use_dht {
        let config = dht::Config {
            announce_port: 0,
            ..dht::Config::default()
        };
        match dht::find_peers(info_hash, &config) {
            Ok(lookup) => found.extend(lookup.peers),
            Err(error) => ui::message(&format!("  dht refresh: {error}")),
        }
    }
    for address in found {
        pool.add(address);
    }
}
