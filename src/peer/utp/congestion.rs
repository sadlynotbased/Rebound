//! LEDBAT congestion control for a uTP connection (BEP 29).
//!
//! The controller combines a delay-based window adjustment with TCP-like
//! slow start and loss response:
//!
//! * `base_delay` is the sliding minimum one-way delay over the last two
//!   minutes. Subtracting it from the current sample removes the fixed
//!   propagation and clock-offset component, leaving the queueing delay
//!   (`our_delay`) that the controller reacts to.
//! * While `our_delay` stays below the target and nothing was lost, the
//!   window grows like TCP slow start.
//! * Afterwards every ACK applies BEP 29's formula
//!   `cwnd += MAX_CWND_INCREASE * delay_factor * window_factor`.
//! * Loss or a timeout halves the window, as in TCP.

use super::packet::MTU;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// BEP 29's `CCONTROL_TARGET`: the queueing delay we aim to keep, in µs.
/// 100 ms is the value the spec recommends, letting interactive traffic
/// overtake BitTorrent without being obstructed.
pub(super) const TARGET_DELAY_US: u32 = 100_000;

/// BEP 29 keeps the minimum delay of the last two minutes as the baseline.
const BASE_DELAY_WINDOW: Duration = Duration::from_secs(120);

/// Hard cap on remembered delay samples.
///
/// A sample is recorded per ACK, so at very high packet rates two minutes
/// would hold a huge number of them. Capping the history bounds memory per
/// connection; when the cap is reached the oldest samples are forgotten and
/// the effective baseline window is shorter than two minutes, which only
/// lets the baseline adapt a little sooner.
const MAX_DELAY_SAMPLES: usize = 2048;

/// Initial congestion window: four packets, enough to start a transfer
/// without waiting for slow start from a single packet.
const INITIAL_CWND: u32 = 4 * MTU as u32;

/// Lowest congestion window. BEP 29 lets the window reach zero and recover
/// through a timeout; keeping two packets in flight avoids that stall while
/// still throttling hard on a congested link.
pub(super) const MIN_CWND: u32 = 2 * MTU as u32;

/// Upper bound on the congestion window (8 MiB). Our own maximum window,
/// independent of what the peer advertises.
const MAX_CWND: u32 = 8 << 20;

/// Gain of the per-ACK LEDBAT adjustment, in bytes.
///
/// BEP 29 leaves `MAX_CWND_INCREASE_PACKETS_PER_RTT` to the implementation.
/// With a full window `window_factor` is about 1, so one ACK below the target
/// adds this many bytes and one ACK above it removes proportionally more. 32
/// bytes is deliberately gentle: at a 100-packet window the roughly 100 ACKs
/// per RTT add up to a few packets, while slow start handles the initial
/// ramp-up. A large gain would make uTP compete aggressively with TCP, which
/// is exactly what LEDBAT is meant to avoid.
const MAX_CWND_INCREASE: f64 = 32.0;

/// Sliding-window minimum of one-way delay samples.
///
/// Samples older than `window` are dropped and the number retained is capped
/// at `capacity`, so memory is bounded even on a fast link.
pub(super) struct DelayWindow {
    /// Every retained sample, oldest first, for time and capacity expiry.
    samples: VecDeque<(Instant, u32)>,
    /// Candidate minima in non-decreasing order; the front is the minimum.
    ///
    /// A sample that is followed by a smaller one can never be the minimum
    /// again, so it is dropped from here even though it stays in `samples`
    /// until it expires. This keeps `min` cheap without unbounded memory.
    minima: VecDeque<(Instant, u32)>,
    window: Duration,
    capacity: usize,
}

impl DelayWindow {
    pub(super) fn new(window: Duration, capacity: usize) -> Self {
        Self {
            samples: VecDeque::new(),
            minima: VecDeque::new(),
            window,
            capacity: capacity.max(1),
        }
    }

    /// Record `sample` taken at `now`, expiring old samples first.
    pub(super) fn sample(&mut self, now: Instant, sample: u32) {
        self.expire(now);
        if self.samples.len() >= self.capacity {
            self.pop_oldest();
        }
        self.samples.push_back((now, sample));
        while self.minima.back().is_some_and(|&(_, back)| back >= sample) {
            self.minima.pop_back();
        }
        self.minima.push_back((now, sample));
    }

    /// Drop the oldest sample, keeping the minima queue in step.
    fn pop_oldest(&mut self) {
        let Some((at, _)) = self.samples.pop_front() else {
            return;
        };
        if self.minima.front().is_some_and(|&(min_at, _)| min_at == at) {
            self.minima.pop_front();
        }
    }

    /// Drop samples older than the window.
    fn expire(&mut self, now: Instant) {
        while let Some(&(at, _)) = self.samples.front() {
            if now.saturating_duration_since(at) > self.window {
                self.pop_oldest();
            } else {
                break;
            }
        }
    }

    /// Smallest delay still inside the window, if any.
    pub(super) fn min(&self) -> Option<u32> {
        self.minima.front().map(|&(_, sample)| sample)
    }
}

/// The per-connection congestion window and its LEDBAT state.
pub(super) struct Congestion {
    cwnd: u32,
    slow_start: bool,
    base_delay: DelayWindow,
    our_delay: u32,
}

impl Congestion {
    pub(super) fn new() -> Self {
        Self {
            cwnd: INITIAL_CWND,
            slow_start: true,
            base_delay: DelayWindow::new(BASE_DELAY_WINDOW, MAX_DELAY_SAMPLES),
            our_delay: 0,
        }
    }

    pub(super) fn cwnd(&self) -> u32 {
        self.cwnd
    }

    /// Feed a raw one-way delay sample (µs) observed at `now`.
    ///
    /// Updates the sliding baseline and recomputes the queueing delay.
    pub(super) fn observe_delay(&mut self, now: Instant, sample: u32) {
        self.base_delay.sample(now, sample);
        let base = self.base_delay.min().unwrap_or(sample);
        self.our_delay = sample.saturating_sub(base);
    }

    /// Account for one ACKed packet; `acked` and `outstanding` are bytes.
    pub(super) fn on_ack(&mut self, acked: u32, outstanding: u32) {
        if self.our_delay >= TARGET_DELAY_US {
            // The first delay signal ends slow start for good.
            self.slow_start = false;
        }
        if self.slow_start {
            // No congestion signal yet: grow like TCP slow start.
            self.cwnd = self.cwnd.saturating_add(acked).min(MAX_CWND);
            return;
        }

        let delay_factor =
            (TARGET_DELAY_US as f64 - self.our_delay as f64) / TARGET_DELAY_US as f64;
        let window_factor = outstanding as f64 / self.cwnd.max(1) as f64;
        let gain = MAX_CWND_INCREASE * delay_factor * window_factor;
        self.cwnd = ((self.cwnd as f64 + gain).round() as i64)
            .clamp(MIN_CWND as i64, MAX_CWND as i64) as u32;
    }

    /// A packet was lost or timed out: TCP-like multiplicative decrease.
    pub(super) fn on_loss(&mut self) {
        self.slow_start = false;
        self.cwnd = (self.cwnd / 2).max(MIN_CWND);
    }
}
