use super::*;

/// Run the connection supervisor until the download finishes.
///
/// Dialing is deliberately unthrottled: every pool entry whose retry backoff
/// has expired is dialled in the same pass, until the peer cap is reached, so
/// a fresh announce turns into connections immediately and a burst of dials
/// at start shortens the time to full speed. Failed dials go back to the pool
/// with their exponential backoff unchanged (see `PeerPool::worker_finished`).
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
    // Verification-failure observation, armed with the count this download
    // already carries (the counter is process-wide per download).
    let mut failures = FailureMark {
        failures: shared.verify_failures(),
        at: Instant::now(),
    };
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
        let last_completion = *shared.last_progress.lock().unwrap();
        if last_completion.elapsed() > options.idle_timeout {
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
        // a while (every one of them stalled), or pieces keep failing
        // verification without a completion (a corrupt stream): re-query
        // trackers and the DHT, so a download continues after a network
        // switch or outage and a stalled or poisoned tail can still be
        // introduced to a peer holding the missing pieces.
        let signal = failure_signal(
            &mut failures,
            shared.verify_failures(),
            last_completion,
            Instant::now(),
        );
        if matches!(signal, FailureSignal::Fatal) {
            ui::message(&format!(
                "  {} more piece(s) failed verification with no completion for {:?}, giving up",
                shared.verify_failures() - failures.failures,
                CORRUPT_LOOP_WINDOW,
            ));
            break;
        }
        let stalled = last_completion.elapsed() >= STALLED_REFRESH
            || matches!(signal, FailureSignal::Suspect);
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

/// Verify failures that must pile up, with no completion, before the
/// supervisor declares a corrupt loop.
///
/// A peer that keeps sending blocks that fail the piece hash loops
/// verify-fail → requeue → re-claim: blocks keep arriving, so the download
/// looks alive everywhere else, and it would otherwise only end at the
/// fifteen-minute idle timeout. A normal download completes pieces between
/// failures (each completion re-arms the observation), so this threshold is
/// only reachable when the data stream is going nowhere.
const CORRUPT_LOOP_FAILURES: u64 = 8;

/// How long the supervisor waits for a completion before enough failures
/// without one mean the download gives up. The idle timeout stays the final
/// safety net; this only ends a download that is provably stuck sooner.
const CORRUPT_LOOP_WINDOW: Duration = Duration::from_secs(2 * 60);

/// Failures without a completion that mark the pool as stalled (so
/// trackers and the DHT are asked for fresh peers) before the give-up
/// threshold is reached.
const CORRUPT_SUSPECT_FAILURES: u64 = 2;
/// How long the stalled-suspect mark needs to age before it triggers the
/// refresh.
const CORRUPT_SUSPECT_WINDOW: Duration = Duration::from_secs(30);

/// What the supervisor should do about the failure counter it just read.
enum FailureSignal {
    /// Keep going.
    None,
    /// Failures are piling up with no completion: treat the pool as stalled
    /// and refresh peers sooner.
    Suspect,
    /// A corrupt loop: give up on the download.
    Fatal,
}

/// The supervisor's observation point of the verify-failure counter.
struct FailureMark {
    failures: u64,
    at: Instant,
}

/// Judge the failure counter against the mark.
///
/// Any completion after the mark re-arms it (the stream is moving, whatever
/// failed before). With no completion since the mark, enough new failures
/// over [`CORRUPT_LOOP_WINDOW`] are a [`FailureSignal::Fatal`] corrupt loop,
/// and fewer over [`CORRUPT_SUSPECT_WINDOW`] merely a
/// [`FailureSignal::Suspect`] stalled pool.
fn failure_signal(
    mark: &mut FailureMark,
    failures: u64,
    last_completion: Instant,
    now: Instant,
) -> FailureSignal {
    if last_completion > mark.at {
        *mark = FailureMark { failures, at: now };
        return FailureSignal::None;
    }
    if failures >= mark.failures + CORRUPT_LOOP_FAILURES
        && now.duration_since(mark.at) >= CORRUPT_LOOP_WINDOW
    {
        return FailureSignal::Fatal;
    }
    if failures >= mark.failures + CORRUPT_SUSPECT_FAILURES
        && now.duration_since(mark.at) >= CORRUPT_SUSPECT_WINDOW
    {
        return FailureSignal::Suspect;
    }
    FailureSignal::None
}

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

    /// A mark observed `age` ago, with `last_completion` at the mark.
    fn mark_at(age: Duration) -> FailureMark {
        let at = Instant::now() - age;
        FailureMark { failures: 0, at }
    }

    #[test]
    fn a_completion_re_arms_the_failure_observation() {
        let mut mark = mark_at(CORRUPT_LOOP_WINDOW + Duration::from_secs(60));
        // A piece completed after the mark: whatever failed before does not
        // count against the download.
        let signal = failure_signal(&mut mark, 50, Instant::now(), Instant::now());
        assert!(matches!(signal, FailureSignal::None));
        assert_eq!(mark.failures, 50);
        assert!(mark.at.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn enough_failures_without_a_completion_end_the_download() {
        let mut mark = mark_at(CORRUPT_LOOP_WINDOW);
        let last_completion = mark.at;
        let signal = failure_signal(
            &mut mark,
            CORRUPT_LOOP_FAILURES,
            last_completion,
            Instant::now(),
        );
        assert!(matches!(signal, FailureSignal::Fatal));
    }

    #[test]
    fn few_failures_without_a_completion_only_mark_the_pool_stalled() {
        let mut mark = mark_at(CORRUPT_SUSPECT_WINDOW);
        let last_completion = mark.at;
        let signal = failure_signal(
            &mut mark,
            CORRUPT_SUSPECT_FAILURES,
            last_completion,
            Instant::now(),
        );
        assert!(matches!(signal, FailureSignal::Suspect));
    }

    #[test]
    fn failures_within_the_observation_window_are_not_a_loop_yet() {
        let mut mark = mark_at(Duration::from_secs(10));
        let last_completion = mark.at;
        let signal = failure_signal(
            &mut mark,
            CORRUPT_LOOP_FAILURES,
            last_completion,
            Instant::now(),
        );
        assert!(matches!(signal, FailureSignal::None));
    }

    #[test]
    fn a_failure_count_that_never_moves_is_never_a_loop() {
        // Blocks arriving and pieces completing normally: the counter never
        // passes the threshold, however long the download runs.
        let mut mark = mark_at(CORRUPT_LOOP_WINDOW * 10);
        let last_completion = mark.at;
        let signal = failure_signal(&mut mark, 1, last_completion, Instant::now());
        assert!(matches!(signal, FailureSignal::None));
    }
}
