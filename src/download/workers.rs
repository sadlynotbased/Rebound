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

        // Nothing connected, or connected peers have completed nothing for
        // a while (every one of them stalled): re-query trackers and the
        // DHT, so a download continues after a network switch or outage and
        // a stalled tail can still be introduced to a peer holding the
        // missing pieces.
        let stalled = shared.last_progress.lock().unwrap().elapsed() >= STALLED_REFRESH;
        if refresh_due(
            state.active,
            stalled,
            last_refresh.elapsed(),
            options.refresh_interval,
        ) && pool.start_refresh()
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

/// How long without a completed piece before connected peers count as
/// stalled and the pool asks trackers and the DHT for fresh ones.
///
/// Stale-claim recovery (`claim.rs`) duplicates the pieces of connections
/// that trickle or stop — but only to peers that are already connected and
/// hold the data. When every connection is stalled, which is where the last
/// pieces of a download tend to live, no amount of duplication helps: only
/// a fresh announce can introduce a peer that has the missing pieces. The
/// download used to re-announce only while nothing was connected at all, so
/// a tail held by dead connections never refreshed.
const STALLED_REFRESH: Duration = Duration::from_secs(2 * 60);

/// Whether the pool should ask trackers and the DHT for peers again.
///
/// Two triggers: nothing is connected (a download must recover from a
/// network switch or outage), or peers are connected but no piece has
/// completed for [`STALLED_REFRESH`] (a stalled tail). Both are gated by the
/// refresh interval, so trackers are never asked more often than the plain
/// nothing-connected cadence was.
fn refresh_due(
    active: usize,
    stalled: bool,
    since_refresh: Duration,
    refresh_interval: Duration,
) -> bool {
    since_refresh >= refresh_interval && (active == 0 || stalled)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_is_gated_by_the_interval() {
        // Before the interval: never, however empty or stalled the pool is.
        assert!(!refresh_due(
            0,
            true,
            Duration::from_secs(10),
            Duration::from_secs(30)
        ));
        assert!(refresh_due(
            0,
            false,
            Duration::from_secs(30),
            Duration::from_secs(30)
        ));
    }

    #[test]
    fn an_empty_pool_refreshes_without_a_stall_signal() {
        assert!(refresh_due(
            0,
            false,
            Duration::from_secs(60),
            Duration::from_secs(30)
        ));
    }

    #[test]
    fn connected_peers_refresh_only_once_the_tail_stalls() {
        // Peers connected and pieces completing: no announce, however long
        // since the last one.
        assert!(!refresh_due(
            3,
            false,
            Duration::from_secs(600),
            Duration::from_secs(30)
        ));
        // Peers connected but nothing completed for STALLED_REFRESH: the
        // stalled-tail refresh kicks in on the same cadence.
        assert!(refresh_due(
            3,
            true,
            Duration::from_secs(60),
            Duration::from_secs(30)
        ));
    }
}
