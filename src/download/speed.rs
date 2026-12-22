use super::*;

/// Sliding-window transfer speed meter.
///
/// Samples are `(time, cumulative bytes)`; the reported speed covers only the
/// last few seconds, so it reflects current throughput rather than a lifetime
/// average.
pub(super) struct SpeedMeter {
    pub(super) samples: VecDeque<(Instant, u64)>,
    pub(super) window: Duration,
}

impl SpeedMeter {
    pub(super) fn new(now: Instant, total: u64) -> Self {
        let mut samples = VecDeque::new();
        samples.push_back((now, total));
        Self {
            samples,
            window: Duration::from_secs(5),
        }
    }

    pub(super) fn record(&mut self, now: Instant, total: u64) {
        self.samples.push_back((now, total));
        while self.samples.len() > 2 {
            let Some(&(at, _)) = self.samples.front() else {
                break;
            };
            if now.duration_since(at) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Bytes per second over the sliding window; zero if samples are stale.
    pub(super) fn speed(&self, now: Instant) -> f64 {
        let Some(&(last_at, last_total)) = self.samples.back() else {
            return 0.0;
        };
        let Some(&(first_at, first_total)) = self.samples.front() else {
            return 0.0;
        };
        let elapsed = last_at.duration_since(first_at).as_secs_f64();
        if elapsed <= 0.0 || now.duration_since(last_at).as_secs_f64() > self.window.as_secs_f64() {
            return 0.0;
        }
        last_total.saturating_sub(first_total) as f64 / elapsed
    }
}
