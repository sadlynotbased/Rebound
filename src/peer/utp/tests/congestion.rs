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

#[test]
fn slow_start_grows_before_any_signal() {
    let mut congestion = Congestion::new();
    let before = congestion.cwnd();
    congestion.on_ack(MTU as u32, before);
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
    congestion.on_ack(MTU as u32, outstanding);
    let settled = congestion.cwnd();

    // Back at the baseline the queueing delay is zero, below the target.
    congestion.observe_delay(now, 1_000);
    let outstanding = congestion.cwnd();
    congestion.on_ack(MTU as u32, outstanding);
    assert!(congestion.cwnd() > settled);
}

#[test]
fn window_shrinks_when_delay_is_above_target() {
    let now = Instant::now();
    let mut congestion = Congestion::new();
    congestion.observe_delay(now, 1_000);
    congestion.observe_delay(now, TARGET_DELAY_US * 3);
    let before = congestion.cwnd();
    congestion.on_ack(MTU as u32, before);
    assert!(congestion.cwnd() < before);
}

#[test]
fn loss_halves_the_window() {
    let mut congestion = Congestion::new();
    // Grow first so halving is not immediately clamped to the minimum.
    for _ in 0..4 {
        let outstanding = congestion.cwnd();
        congestion.on_ack(MTU as u32, outstanding);
    }
    let before = congestion.cwnd();
    assert!(before / 2 > MIN_CWND);
    congestion.on_loss();
    assert_eq!(congestion.cwnd(), before / 2);
}

#[test]
fn window_never_drops_below_the_minimum() {
    let mut congestion = Congestion::new();
    for _ in 0..16 {
        congestion.on_loss();
    }
    assert_eq!(congestion.cwnd(), MIN_CWND);
}
