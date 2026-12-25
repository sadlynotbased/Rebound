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

/// On a big swarm the regular slot count grows with the interested peers:
/// every `INTERESTED_PER_EXTRA_SLOT` beyond the base adds one slot, so a
/// fast link unchokes more of the peers that feed it.
#[test]
fn a_wider_swarm_gets_more_regular_slots() {
    let manager = ChokeManager::new();
    // 40 interested peers: base 8 + (40 - 8) / 16 = 10 regular slots.
    for peer in 0..40u64 {
        manager.register(peer);
        manager.set_interested(peer, true);
        manager.record_download(peer, (40 - peer) * 10_000);
    }
    let _ = manager.should_unchoke(0);
    let state = manager.state.lock().unwrap();
    let unchoked = state
        .peers
        .values()
        .filter(|record| record.unchoked)
        .count();
    // Ten regular slots plus the one optimistic peer.
    assert_eq!(unchoked, 11);
    // The regular slots go to the fastest uploaders.
    for peer in 0..10u64 {
        assert!(state.peers[&peer].unchoked, "peer {peer} must be unchoked");
    }
}

/// The widened count is capped, so a huge swarm never thins any single
/// peer's upload below usefulness.
#[test]
fn the_widened_slot_count_is_capped() {
    let manager = ChokeManager::new();
    for peer in 0..200u64 {
        manager.register(peer);
        manager.set_interested(peer, true);
        manager.record_download(peer, (200 - peer) * 10_000);
    }
    let _ = manager.should_unchoke(0);
    let state = manager.state.lock().unwrap();
    let unchoked = state
        .peers
        .values()
        .filter(|record| record.unchoked)
        .count();
    // MAX_REGULAR_SLOTS plus the one optimistic peer.
    assert_eq!(unchoked, MAX_REGULAR_SLOTS + 1);
}

/// A small swarm keeps the plain base count.
#[test]
fn a_small_swarm_keeps_the_base_slots() {
    let manager = ChokeManager::new();
    for peer in 0..8u64 {
        manager.register(peer);
        manager.set_interested(peer, true);
        manager.record_download(peer, 10_000);
    }
    let _ = manager.should_unchoke(0);
    let state = manager.state.lock().unwrap();
    let unchoked = state
        .peers
        .values()
        .filter(|record| record.unchoked)
        .count();
    // All eight fit in the regular slots, so the optimistic slot has no
    // choked candidate to pick and nothing extra is unchoked.
    assert_eq!(unchoked, REGULAR_SLOTS);
}
