use crate::model::Performance;
use contracts::agent::IoTelemetryCounters;
use std::time::Instant;

pub struct Window {
    at: Instant,
    counters: IoTelemetryCounters,
}
impl Window {
    pub fn new(counters: IoTelemetryCounters) -> Self {
        Self {
            at: Instant::now(),
            counters,
        }
    }
    pub fn sample(&mut self, next: IoTelemetryCounters) -> Performance {
        let now = Instant::now();
        let seconds = now.duration_since(self.at).as_secs_f64().max(0.001);
        let delta = |a: u64, b: u64| a.saturating_sub(b) as f64 / seconds;
        let histogram: [u64; 64] =
            std::array::from_fn(|i| next.latency[i].saturating_sub(self.counters.latency[i]));
        let performance = Performance {
            read_iops: Some(delta(next.reads, self.counters.reads)),
            write_iops: Some(delta(next.writes, self.counters.writes)),
            read_bytes_per_second: Some(delta(next.read_bytes, self.counters.read_bytes)),
            write_bytes_per_second: Some(delta(next.write_bytes, self.counters.write_bytes)),
            errors_per_second: Some(delta(next.errors, self.counters.errors)),
            p50_ms: quantile(&histogram, 50),
            p95_ms: quantile(&histogram, 95),
            p99_ms: quantile(&histogram, 99),
            ..Performance::default()
        };
        self.at = now;
        self.counters = next;
        performance
    }
}
fn quantile(histogram: &[u64; 64], percentile: u64) -> Option<f64> {
    let count: u64 = histogram.iter().sum();
    if count == 0 {
        return None;
    }
    let target = (count as u128 * percentile as u128).div_ceil(100) as u64;
    let mut seen = 0;
    for (i, count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= target {
            return Some((1u64 << i) as f64 / 1_000_000.0);
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quantiles_are_upper_bounds_and_idle_is_unknown() {
        let mut h = [0; 64];
        assert_eq!(quantile(&h, 99), None);
        h[10] = 99;
        h[20] = 1;
        assert_eq!(quantile(&h, 99), Some(0.001024));
        assert_eq!(quantile(&h, 100), Some(1.048576));
    }
}
