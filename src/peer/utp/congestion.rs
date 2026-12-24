//! LEDBAT congestion control for a uTP connection (BEP 29).
//!
//! The controller mirrors libtorrent's `do_ledbat` (see its `utp_stream.cpp`)
//! rather than the prose formula alone, because the details matter for
//! fairness against TCP:
//!
//! * `base_delay` is the sliding minimum one-way delay over the last two
//!   minutes. Subtracting it from the current sample removes the fixed
//!   propagation and clock-offset component, leaving the queueing delay
//!   (`our_delay`) that the controller reacts to.
//! * The window is kept in 16.16 fixed point bytes, so a gain smaller than
//!   one byte per ACK is not rounded away.
//! * The window is only adjusted when the sender is actually filling it
//!   (`cwnd_saturated`). If the application is not pushing enough data to be
//!   window-limited, an ACK says nothing about the path and growing the
//!   window would just inflate it.
//! * A delay sample above the target ends slow start and records half the
//!   window in `ssthresh`.
//! * Slow start adds `max(acked_bytes, linear_gain)`, mimicking TCP's
//!   exponential ramp while never growing slower than LEDBAT would.
//! * Loss or a timeout multiplies the window by a documented percentage.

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

/// Fractional bits of the fixed-point window and gain arithmetic.
const FRAC_BITS: u32 = 16;
/// 1.0 in the fixed-point representation.
const ONE: i64 = 1 << FRAC_BITS;

/// libtorrent's default `utp_gain_factor`, applied to the product of the
/// window and delay factors. It is dimensionless: with a full window
/// (`window_factor == 1`) and zero queueing delay (`delay_factor == 1`) one
/// ACK adds this many bytes to the window.
const GAIN_FACTOR: i64 = 3000;

/// Percentage of the window kept on loss or timeout, matching libtorrent's
/// default `utp_loss_multiplier` of 50 (halve the window).
const LOSS_MULTIPLIER: i64 = 50;

/// Sliding-window minimum of one-way delay samples.
///
/// Samples older than `window` are dropped and the number retained is capped
/// at `capacity`, so memory is bounded even on a fast link.
pub(super) struct DelayWindow {
    /// Every retained sample, oldest first, for time and capacity expiry.
    samples: VecDeque<Sample>,
    /// Candidate minima in non-decreasing order; the front is the minimum.
    ///
    /// A sample that is followed by a smaller one can never be the minimum
    /// again, so it is dropped from here even though it stays in `samples`
    /// until it expires. This keeps `min` cheap without unbounded memory.
    /// Entries are matched to samples by `id`, never by timestamp, because
    /// several samples can share one `Instant`.
    minima: VecDeque<(u64, u32)>,
    /// Identifier for the next sample, unique for the life of the window.
    next_id: u64,
    window: Duration,
    capacity: usize,
}

/// One delay sample with its unique identifier.
struct Sample {
    id: u64,
    at: Instant,
}

impl DelayWindow {
    pub(super) fn new(window: Duration, capacity: usize) -> Self {
        Self {
            samples: VecDeque::new(),
            minima: VecDeque::new(),
            next_id: 0,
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
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.samples.push_back(Sample { id, at: now });
        while self.minima.back().is_some_and(|&(_, back)| back >= sample) {
            self.minima.pop_back();
        }
        self.minima.push_back((id, sample));
    }

    /// Drop the oldest sample, keeping the minima queue in step.
    fn pop_oldest(&mut self) {
        let Some(sample) = self.samples.pop_front() else {
            return;
        };
        if self.minima.front().is_some_and(|&(id, _)| id == sample.id) {
            self.minima.pop_front();
        }
    }

    /// Drop samples older than the window.
    fn expire(&mut self, now: Instant) {
        while let Some(sample) = self.samples.front() {
            if now.saturating_duration_since(sample.at) > self.window {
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
    /// Congestion window in 16.16 fixed point bytes.
    cwnd: i64,
    /// Slow-start threshold in whole bytes; `0` means "no threshold yet".
    ssthresh: u32,
    slow_start: bool,
    base_delay: DelayWindow,
    our_delay: u32,
}

impl Congestion {
    pub(super) fn new() -> Self {
        Self {
            cwnd: (INITIAL_CWND as i64) << FRAC_BITS,
            ssthresh: 0,
            slow_start: true,
            base_delay: DelayWindow::new(BASE_DELAY_WINDOW, MAX_DELAY_SAMPLES),
            our_delay: 0,
        }
    }

    /// Current window in whole bytes.
    pub(super) fn cwnd(&self) -> u32 {
        (self.cwnd >> FRAC_BITS) as u32
    }

    /// Slow-start threshold in whole bytes (`0` until one is set).
    #[cfg(test)]
    pub(super) fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    /// Whether the controller is still in slow start.
    #[cfg(test)]
    pub(super) fn is_slow_start(&self) -> bool {
        self.slow_start
    }

    /// Feed a raw one-way delay sample (µs) observed at `now`.
    ///
    /// Updates the sliding baseline and recomputes the queueing delay.
    pub(super) fn observe_delay(&mut self, now: Instant, sample: u32) {
        self.base_delay.sample(now, sample);
        let base = self.base_delay.min().unwrap_or(sample);
        self.our_delay = sample.saturating_sub(base);
    }

    /// Account for ACKed packets; `acked` and `outstanding` are bytes.
    ///
    /// `outstanding` is the number of bytes still in flight *after* the ACKed
    /// packets were removed, as the driver tracks it in `cur_window`.
    pub(super) fn on_ack(&mut self, acked: u32, outstanding: u32) {
        let acked = acked.max(1) as i64;
        let target = TARGET_DELAY_US.max(1) as i64;
        // Bytes in flight before this ACK; libtorrent's `prev_bytes_in_flight`.
        let in_flight = (outstanding as i64).saturating_add(acked).max(1);
        let cwnd_bytes = self.cwnd >> FRAC_BITS;

        // Only steer the window when the sender is filling it. A starved
        // sender's ACK does not reflect the path, so leave the window alone.
        // Same test as libtorrent: no room for another MTU in the window.
        let cwnd_saturated = outstanding as i64 + acked + MTU as i64 > cwnd_bytes;

        let window_factor = (acked * ONE) / in_flight;
        let delay_factor = (target - self.our_delay as i64) * ONE / target;

        if self.our_delay >= TARGET_DELAY_US && self.slow_start {
            // Delay over target ends slow start for good and remembers half
            // the window so a later slow start stops earlier.
            self.ssthresh = (cwnd_bytes / 2).max(1) as u32;
            self.slow_start = false;
        }

        // 16.16 product, scaled by the gain factor.
        let linear_gain = ((window_factor * delay_factor) >> FRAC_BITS) * GAIN_FACTOR;

        let scaled_gain = if cwnd_saturated {
            if self.slow_start {
                let exponential_gain = acked * ONE;
                if self.ssthresh != 0
                    && ((self.cwnd + exponential_gain) >> FRAC_BITS) > self.ssthresh as i64
                {
                    // Growing exponentially would overshoot the threshold:
                    // switch to LEDBAT's linear gain instead.
                    self.slow_start = false;
                    linear_gain
                } else {
                    exponential_gain.max(linear_gain)
                }
            } else {
                linear_gain
            }
        } else {
            0
        };

        let min_cwnd = (MIN_CWND as i64) << FRAC_BITS;
        let max_cwnd = (MAX_CWND as i64) << FRAC_BITS;
        self.cwnd = (self.cwnd + scaled_gain).clamp(min_cwnd, max_cwnd);
    }

    /// A packet was lost or timed out: multiplicative decrease.
    pub(super) fn on_loss(&mut self) {
        self.cwnd = (self.cwnd * LOSS_MULTIPLIER / 100).max((MIN_CWND as i64) << FRAC_BITS);
        if self.slow_start {
            // Same order as libtorrent: threshold is half the *reduced* window.
            self.ssthresh = ((self.cwnd >> FRAC_BITS) as u32).max(1);
            self.slow_start = false;
        }
    }
}
