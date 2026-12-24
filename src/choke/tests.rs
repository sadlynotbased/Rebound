use super::*;

#[test]
fn unchokes_peers_that_upload_to_us() {
    let manager = ChokeManager::new();
    for peer in 0..3 {
        manager.register(peer);
        manager.set_interested(peer, true);
    }
    manager.record_download(0, 100);
    manager.record_download(1, 5000);
    manager.record_download(2, 1000);
    // All three fit in the regular slots.
    assert!(manager.should_unchoke(1));
    assert!(manager.should_unchoke(2));
    assert!(manager.should_unchoke(0));
}

#[test]
fn highest_rate_wins_when_slots_are_scarce() {
    let manager = ChokeManager::with_slots(1);
    for peer in 0..4 {
        manager.register(peer);
        manager.set_interested(peer, true);
    }
    manager.record_download(2, 9000);
    manager.record_download(0, 10);
    // Peer 2 gets the regular slot.
    assert!(manager.should_unchoke(2));
}

#[test]
fn uninterested_peers_are_choked() {
    let manager = ChokeManager::new();
    manager.register(1);
    assert!(!manager.should_unchoke(1));
    manager.set_interested(1, true);
    // Rankings are only recomputed periodically, so force a rechoke.
    manager.state.lock().unwrap().last_rechoke = None;
    assert!(manager.should_unchoke(1));
    manager.set_interested(1, false);
    manager.state.lock().unwrap().last_rechoke = None;
    assert!(!manager.should_unchoke(1));
}

#[test]
fn unregistering_frees_the_slot() {
    let manager = ChokeManager::new();
    manager.register(7);
    manager.set_interested(7, true);
    assert!(manager.should_unchoke(7));
    manager.unregister(7);
    assert!(!manager.should_unchoke(7));
}

#[test]
fn optimistic_slot_goes_to_a_choked_peer() {
    let manager = ChokeManager::with_slots(1);
    for peer in 0..3 {
        manager.register(peer);
        manager.set_interested(peer, true);
    }
    manager.record_download(0, 1000);
    assert!(manager.should_unchoke(0));
    let state = manager.state.lock().unwrap();
    let optimistic = state.optimistic.expect("optimistic slot assigned");
    assert_ne!(optimistic, 0);
    assert!(state.peers[&optimistic].unchoked);
}

#[test]
fn upload_counters_accumulate() {
    let manager = ChokeManager::new();
    manager.register(1);
    manager.record_upload(1, 100);
    manager.record_upload(1, 50);
    assert_eq!(manager.uploaded(), 150);
}

/// The optimistic slot rotates every interval even when no peer's download
/// rate changed, so the same peer cannot keep it forever.
#[test]
fn optimistic_slot_rotates_when_rankings_are_unchanged() {
    let manager = ChokeManager::with_slots(0);
    for peer in 0..3 {
        manager.register(peer);
        manager.set_interested(peer, true);
    }
    let mut chosen = Vec::new();
    for _ in 0..3 {
        // Re-add the same deltas so the ranking is identical every round.
        manager.record_download(0, 300);
        manager.record_download(1, 200);
        manager.record_download(2, 100);
        {
            let mut state = manager.state.lock().unwrap();
            state.last_rechoke = None;
            state.optimistic_since = Instant::now()
                .checked_sub(OPTIMISTIC_INTERVAL + Duration::from_secs(1))
                .unwrap();
        }
        let _ = manager.should_unchoke(0);
        chosen.push(manager.state.lock().unwrap().optimistic.unwrap());
    }
    assert_eq!(chosen, vec![0, 1, 2]);
}
