//! Unit tests for LEDBAT congestion control and the delay baseline.

use super::super::congestion::{Congestion, DelayWindow, MIN_CWND, TARGET_DELAY_US};
use super::super::packet::MTU;
use std::time::{Duration, Instant};

fn window() -> DelayWindow {
    DelayWindow::new(Duration::from_secs(120), 2048)
}

#[test]
fn base_delay_expires_after_two_minutes() {
    let mut window = window();
    let start = Instant::now();
    window.sample(start, 1_000);
    assert_eq!(window.min(), Some(1_000));

    // A low sample survives while it is younger than the window.
    window.sample(start + Duration::from_secs(119), 5_000);
    assert_eq!(window.min(), Some(1_000));

    // Once it ages out the baseline rises to the remaining samples.
    window.sample(start + Duration::from_secs(121), 6_000);
    assert_eq!(window.min(), Some(5_000));

    // And eventually every old sample is gone.
    window.sample(start + Duration::from_secs(250), 7_000);
    assert_eq!(window.min(), Some(7_000));
}

#[test]
fn base_delay_samples_are_bounded() {
    let mut window = DelayWindow::new(Duration::from_secs(120), 3);
    let start = Instant::now();
    for (step, sample) in [10u32, 20, 30, 40].into_iter().enumerate() {
        window.sample(start + Duration::from_millis(step as u64), sample);
    }
    // The oldest (and smallest) sample was evicted to stay within capacity.
    assert_eq!(window.min(), Some(20));
}

/// ACK `acked` bytes while the sender has `outstanding` bytes in flight.
fn ack(congestion: &mut Congestion, acked: u32, outstanding: u32) {
    congestion.on_ack(acked, outstanding);
}

#[test]
fn slow_start_grows_before_any_signal() {
    let mut congestion = Congestion::new();
    let before = congestion.cwnd();
    ack(&mut congestion, MTU as u32, before);
    // With no threshold the exponential gain (one MTU) wins.
    assert_eq!(congestion.cwnd(), before + MTU as u32);
}

#[test]
fn window_grows_when_delay_is_below_target() {
    let now = Instant::now();
    let mut congestion = Congestion::new();
    // A delay above the target ends slow start.
    congestion.observe_delay(now, 1_000);
    congestion.observe_delay(now, TARGET_DELAY_US * 3);
    let outstanding = congestion.cwnd();
    ack(&mut congestion, MTU as u32, outstanding);
    let settled = congestion.cwnd();

    // Back at the baseline the queueing delay is zero, below the target.
    congestion.observe_delay(now, 1_000);
    let outstanding = congestion.cwnd();
    ack(&mut congestion, MTU as u32, outstanding);
    assert!(congestion.cwnd() > settled);
}

#[test]
fn window_shrinks_when_delay_is_above_target() {
    let now = Instant::now();
    let mut congestion = Congestion::new();
    congestion.observe_delay(now, 1_000);
    congestion.observe_delay(now, TARGET_DELAY_US * 3);
    let before = congestion.cwnd();
    ack(&mut congestion, MTU as u32, before);
    assert!(congestion.cwnd() < before);
}

/// An ACK from a sender that is not filling its window must not change it:
/// the sample says nothing about the path.
#[test]
fn unsaturated_acks_leave_the_window_unchanged() {
    let now = Instant::now();
    let mut congestion = Congestion::new();

    // Slow start, little data in flight.
    let before = congestion.cwnd();
    ack(&mut congestion, MTU as u32, 0);
    assert_eq!(congestion.cwnd(), before);

    // End slow start with a saturated ACK under a delay above the target.
    congestion.observe_delay(now, 1_000);
    congestion.observe_delay(now, TARGET_DELAY_US * 3);
    let outstanding = congestion.cwnd();
    ack(&mut congestion, MTU as u32, outstanding);
    assert!(!congestion.is_slow_start());

    // Established mode, delay below target, but still not filling the
    // window: the window must not move.
    congestion.observe_delay(now, 1_000);
    let before = congestion.cwnd();
    ack(&mut congestion, MTU as u32, 0);
    assert_eq!(congestion.cwnd(), before);
}

#[test]
fn a_delay_above_target_sets_ssthresh_and_ends_slow_start() {
    let now = Instant::now();
    let mut congestion = Congestion::new();
    congestion.observe_delay(now, 1_000);
    let before = congestion.cwnd();
    assert!(congestion.is_slow_start());

    congestion.observe_delay(now, TARGET_DELAY_US * 3);
    ack(&mut congestion, MTU as u32, before);

    assert!(!congestion.is_slow_start());
    assert_eq!(congestion.ssthresh(), before / 2);
}

#[test]
fn loss_halves_the_window() {
    let mut congestion = Congestion::new();
    // Grow first so halving is not immediately clamped to the minimum.
    for _ in 0..4 {
        let outstanding = congestion.cwnd();
        ack(&mut congestion, MTU as u32, outstanding);
    }
    let before = congestion.cwnd();
    assert!(before / 2 > MIN_CWND);
    congestion.on_loss();
    // The documented loss multiplier is 50%.
    assert_eq!(congestion.cwnd(), before / 2);
}

#[test]
fn loss_ends_slow_start_and_records_the_threshold() {
    let mut congestion = Congestion::new();
    assert!(congestion.is_slow_start());
    congestion.on_loss();
    assert!(!congestion.is_slow_start());
    assert_eq!(congestion.ssthresh(), congestion.cwnd());
}

#[test]
fn window_never_drops_below_the_minimum() {
    let mut congestion = Congestion::new();
    for _ in 0..16 {
        congestion.on_loss();
    }
    assert_eq!(congestion.cwnd(), MIN_CWND);
}

/// Samples can share an Instant when the clock is coarse. Capacity eviction
/// must remove the oldest sample by identity, never a live minimum that
/// merely has the same timestamp.
#[test]
fn capacity_eviction_matches_samples_by_id_not_timestamp() {
    let mut window = DelayWindow::new(Duration::from_secs(120), 2);
    let now = Instant::now();
    window.sample(now, 20);
    window.sample(now, 10);
    assert_eq!(window.min(), Some(10));

    // The oldest sample (20) is evicted; the minimum (10) has the same
    // timestamp but a different id and must survive.
    window.sample(now, 30);
    assert_eq!(window.min(), Some(10));
}
