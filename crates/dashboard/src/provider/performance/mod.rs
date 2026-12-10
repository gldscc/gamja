use crate::model::Performance;
use contracts::{
    agent::{AgentTelemetry, IoCounterEpoch, IoTelemetryCounters},
    replication::ReplicaId,
};
use std::time::Instant;

/// Identity of the telemetry producer and the lifetime of its cumulative I/O
/// counters. Stable agent identities alone cannot distinguish restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetrySource {
    pub pool_id: String,
    pub node_id: String,
    pub replica_id: ReplicaId,
    pub io_counter_epoch: IoCounterEpoch,
}

impl TelemetrySource {
    pub fn new(
        pool_id: impl Into<String>,
        node_id: impl Into<String>,
        replica_id: ReplicaId,
        io_counter_epoch: IoCounterEpoch,
    ) -> Self {
        Self {
            pool_id: pool_id.into(),
            node_id: node_id.into(),
            replica_id,
            io_counter_epoch,
        }
    }

    pub fn from_telemetry(telemetry: &AgentTelemetry) -> Self {
        let status = &telemetry.status;
        Self::new(
            &status.pool_id,
            &status.node_id,
            status.replica_id,
            telemetry.io_counter_epoch,
        )
    }
}

struct Baseline {
    source: TelemetrySource,
    uptime_secs: u64,
    at: Instant,
    counters: IoTelemetryCounters,
}

#[derive(Default)]
pub struct Window {
    baseline: Option<Baseline>,
}

impl Window {
    pub fn new() -> Self {
        Self { baseline: None }
    }

    pub fn sample(
        &mut self,
        source: TelemetrySource,
        uptime_secs: u64,
        next: IoTelemetryCounters,
    ) -> Performance {
        self.sample_at(source, uptime_secs, next, Instant::now())
    }

    pub fn sample_at(
        &mut self,
        source: TelemetrySource,
        uptime_secs: u64,
        next: IoTelemetryCounters,
        at: Instant,
    ) -> Performance {
        let performance = match self.baseline.as_ref() {
            Some(prev)
                if prev.source == source
                    && uptime_secs >= prev.uptime_secs
                    && !counters_regressed(&prev.counters, &next) =>
            {
                let seconds = at
                    .saturating_duration_since(prev.at)
                    .as_secs_f64()
                    .max(0.001);
                let delta = |a: u64, b: u64| (a - b) as f64 / seconds;
                let histogram: [u64; 64] =
                    std::array::from_fn(|i| next.latency[i] - prev.counters.latency[i]);
                Performance {
                    read_iops: Some(delta(next.reads, prev.counters.reads)),
                    write_iops: Some(delta(next.writes, prev.counters.writes)),
                    read_bytes_per_second: Some(delta(next.read_bytes, prev.counters.read_bytes)),
                    write_bytes_per_second: Some(delta(
                        next.write_bytes,
                        prev.counters.write_bytes,
                    )),
                    errors_per_second: Some(delta(next.errors, prev.counters.errors)),
                    p50_ms: quantile(&histogram, 50),
                    p95_ms: quantile(&histogram, 95),
                    p99_ms: quantile(&histogram, 99),
                    ..Performance::default()
                }
            }
            _ => Performance::default(),
        };
        self.baseline = Some(Baseline {
            source,
            uptime_secs,
            at,
            counters: next,
        });
        performance
    }
}

fn counters_regressed(prev: &IoTelemetryCounters, next: &IoTelemetryCounters) -> bool {
    next.reads < prev.reads
        || next.writes < prev.writes
        || next.read_bytes < prev.read_bytes
        || next.write_bytes < prev.write_bytes
        || next.errors < prev.errors
        || next
            .latency
            .iter()
            .zip(prev.latency.iter())
            .any(|(n, p)| n < p)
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
    use crate::{history::History, model::Sample};
    use std::time::Duration;

    fn source(pool: &str, node: &str, replica_byte: u8) -> TelemetrySource {
        TelemetrySource::new(
            pool,
            node,
            ReplicaId([replica_byte; 16]),
            IoCounterEpoch([1; 16]),
        )
    }

    fn assert_unknown(perf: &Performance) {
        assert!(perf.read_iops.is_none());
        assert!(perf.write_iops.is_none());
        assert!(perf.read_bytes_per_second.is_none());
        assert!(perf.write_bytes_per_second.is_none());
        assert!(perf.errors_per_second.is_none());
        assert!(perf.p50_ms.is_none());
        assert!(perf.p95_ms.is_none());
        assert!(perf.p99_ms.is_none());
    }

    #[test]
    fn quantiles_are_upper_bounds_and_idle_is_unknown() {
        let mut h = [0; 64];
        assert_eq!(quantile(&h, 99), None);
        h[10] = 99;
        h[20] = 1;
        assert_eq!(quantile(&h, 99), Some(0.001024));
        assert_eq!(quantile(&h, 100), Some(1.048576));
    }

    #[test]
    fn same_source_continuity_preserves_rates_and_quantiles() {
        let mut window = Window::new();
        let src = source("pool-1", "agent-a", 1);
        let t0 = Instant::now();

        let c0 = IoTelemetryCounters {
            reads: 1_000,
            writes: 500,
            read_bytes: 10_000,
            write_bytes: 5_000,
            errors: 4,
            latency: [0; 64],
        };
        assert_unknown(&window.sample_at(src.clone(), 100, c0, t0));

        // Unchanged counters on the same source yield 0.0 rates and unknown latency.
        let idle = window.sample_at(src.clone(), 102, c0, t0 + Duration::from_secs(2));
        assert_eq!(idle.read_iops, Some(0.0));
        assert_eq!(idle.write_iops, Some(0.0));
        assert_eq!(idle.read_bytes_per_second, Some(0.0));
        assert_eq!(idle.write_bytes_per_second, Some(0.0));
        assert_eq!(idle.errors_per_second, Some(0.0));
        assert!(idle.p50_ms.is_none());
        assert!(idle.p95_ms.is_none());
        assert!(idle.p99_ms.is_none());

        // Advancing counters compute exact deltas over the 2s interval.
        let mut c1 = c0;
        c1.reads += 100;
        c1.writes += 40;
        c1.read_bytes += 2_048;
        c1.write_bytes += 1_024;
        c1.errors += 2;
        c1.latency[10] = 50;
        c1.latency[20] = 50;

        let active = window.sample_at(src, 104, c1, t0 + Duration::from_secs(4));
        assert_eq!(active.read_iops, Some(50.0));
        assert_eq!(active.write_iops, Some(20.0));
        assert_eq!(active.read_bytes_per_second, Some(1_024.0));
        assert_eq!(active.write_bytes_per_second, Some(512.0));
        assert_eq!(active.errors_per_second, Some(1.0));
        assert_eq!(active.p50_ms, Some(0.001024));
        assert_eq!(active.p95_ms, Some(1.048576));
        assert_eq!(active.p99_ms, Some(1.048576));
    }

    #[test]
    fn source_switch_rebaselines_without_cross_source_zeros_or_spikes() {
        let mut window = Window::new();
        let agent_a = source("pool-1", "agent-a", 1);
        let agent_b = source("pool-1", "agent-b", 2);
        let t0 = Instant::now();

        let mut a1 = IoTelemetryCounters {
            reads: 10_000,
            writes: 4_000,
            read_bytes: 1_000_000,
            write_bytes: 500_000,
            errors: 3,
            latency: [0; 64],
        };
        a1.latency[12] = 1_000;
        assert_unknown(&window.sample_at(agent_a.clone(), 500, a1, t0));

        // Failover A (high counters) -> B (lower counters): must emit unknown, not 0.0.
        let mut b1 = IoTelemetryCounters {
            reads: 200,
            writes: 100,
            read_bytes: 8_192,
            write_bytes: 4_096,
            errors: 0,
            latency: [0; 64],
        };
        b1.latency[10] = 10;
        assert_unknown(&window.sample_at(agent_b.clone(), 200, b1, t0 + Duration::from_secs(2)));

        // Second consecutive reading from B produces accurate B-only rates.
        let mut b2 = b1;
        b2.reads += 60;
        b2.writes += 20;
        b2.latency[10] += 60;
        let b_rate = window.sample_at(agent_b.clone(), 202, b2, t0 + Duration::from_secs(4));
        assert_eq!(b_rate.read_iops, Some(30.0));
        assert_eq!(b_rate.write_iops, Some(10.0));
        assert_eq!(b_rate.p99_ms, Some(0.001024));

        // Failback B (low counters) -> A (high counters): must emit unknown, not a spike.
        let a2 = IoTelemetryCounters {
            reads: 50_000,
            writes: 20_000,
            ..a1
        };
        assert_unknown(&window.sample_at(agent_a.clone(), 506, a2, t0 + Duration::from_secs(6)));

        // Switching only replica_id or pool_id also rebaselines.
        let diff_replica = source("pool-1", "agent-a", 9);
        assert_unknown(&window.sample_at(diff_replica, 508, a2, t0 + Duration::from_secs(8)));
        let diff_pool = source("pool-2", "agent-a", 9);
        assert_unknown(&window.sample_at(diff_pool, 510, a2, t0 + Duration::from_secs(10)));
    }

    #[test]
    fn counter_reset_and_uptime_regression_rebaseline_cleanly() {
        let src = source("pool-1", "agent-a", 1);
        let t0 = Instant::now();
        let mut base = IoTelemetryCounters {
            reads: 1_000,
            writes: 500,
            read_bytes: 8_192,
            write_bytes: 4_096,
            errors: 10,
            latency: [0; 64],
        };
        base.latency[14] = 200;

        // Test regression in every counter field individually.
        let mutations: [fn(&mut IoTelemetryCounters); 6] = [
            |c| c.reads = 50,
            |c| c.writes = 50,
            |c| c.read_bytes = 512,
            |c| c.write_bytes = 512,
            |c| c.errors = 1,
            |c| c.latency[14] = 10,
        ];
        for mutate in mutations {
            let mut window = Window::new();
            assert_unknown(&window.sample_at(src.clone(), 500, base, t0));
            let mut reset = base;
            mutate(&mut reset);
            assert_unknown(&window.sample_at(src.clone(), 502, reset, t0 + Duration::from_secs(2)));

            let mut after = reset;
            after.reads += 40;
            let rate = window.sample_at(src.clone(), 504, after, t0 + Duration::from_secs(4));
            assert_eq!(rate.read_iops, Some(20.0));
        }

        // Uptime regression triggers rebaseline even when counters are higher than before.
        let mut window = Window::new();
        assert_unknown(&window.sample_at(src.clone(), 500, base, t0));
        let restarted_higher = IoTelemetryCounters {
            reads: base.reads + 5_000,
            ..base
        };
        assert_unknown(&window.sample_at(
            src.clone(),
            3,
            restarted_higher,
            t0 + Duration::from_secs(2),
        ));

        let next = IoTelemetryCounters {
            reads: restarted_higher.reads + 80,
            ..restarted_higher
        };
        let rate = window.sample_at(src, 5, next, t0 + Duration::from_secs(4));
        assert_eq!(rate.read_iops, Some(40.0));
    }

    #[test]
    fn same_source_restart_rebaselines_even_when_all_counters_and_uptime_increase() {
        let mut window = Window::new();
        let original = source("pool-1", "agent-a", 1);
        let restarted = TelemetrySource {
            io_counter_epoch: IoCounterEpoch([2; 16]),
            ..original.clone()
        };
        let t0 = Instant::now();
        let before = IoTelemetryCounters {
            reads: 100,
            writes: 50,
            read_bytes: 1_024,
            write_bytes: 512,
            errors: 1,
            latency: [2; 64],
        };
        assert_unknown(&window.sample_at(original, 2, before, t0));

        // A restart during a long sampling gap can catch up on every counter,
        // including every histogram bucket, and exceed the previous uptime.
        let caught_up = IoTelemetryCounters {
            reads: 200,
            writes: 100,
            read_bytes: 2_048,
            write_bytes: 1_024,
            errors: 2,
            latency: [3; 64],
        };
        let after_restart = t0 + Duration::from_secs(20);
        assert_unknown(&window.sample_at(restarted.clone(), 15, caught_up, after_restart));

        let mut next = caught_up;
        next.reads += 40;
        next.writes += 20;
        next.read_bytes += 4_096;
        next.write_bytes += 2_048;
        next.errors += 2;
        next.latency[10] += 60;
        let rate = window.sample_at(restarted, 17, next, after_restart + Duration::from_secs(2));
        assert_eq!(rate.read_iops, Some(20.0));
        assert_eq!(rate.write_iops, Some(10.0));
        assert_eq!(rate.read_bytes_per_second, Some(2_048.0));
        assert_eq!(rate.write_bytes_per_second, Some(1_024.0));
        assert_eq!(rate.errors_per_second, Some(1.0));
        assert_eq!(rate.p50_ms, Some(0.001024));
        assert_eq!(rate.p95_ms, Some(0.001024));
        assert_eq!(rate.p99_ms, Some(0.001024));
    }

    #[test]
    fn history_ignores_rebaseline_unknown_samples_during_failover() {
        let mut window = Window::new();
        let mut history = History::new(60);
        let agent_a = source("pool-1", "agent-a", 1);
        let agent_b = source("pool-1", "agent-b", 2);
        let t0 = Instant::now();

        let push = |history: &mut History, at_ms: u64, perf: &Performance| {
            history.push(Sample {
                at_ms,
                read_iops: perf.read_iops,
                write_iops: perf.write_iops,
                p99_ms: perf.p99_ms,
                rss_bytes: None,
                accounted_bytes: 1_024,
            });
        };

        let a0 = IoTelemetryCounters {
            reads: 10_000,
            ..IoTelemetryCounters::default()
        };
        let p0 = window.sample_at(agent_a.clone(), 100, a0, t0);
        push(&mut history, 15_000, &p0);

        let a1 = IoTelemetryCounters {
            reads: 10_100,
            ..a0
        };
        let p1 = window.sample_at(agent_a, 102, a1, t0 + Duration::from_secs(2));
        push(&mut history, 16_000, &p1);

        // Failover to Agent B in a new bucket emits null rather than a bogus rate.
        let b0 = IoTelemetryCounters {
            reads: 50,
            ..IoTelemetryCounters::default()
        };
        let p_failover = window.sample_at(agent_b.clone(), 20, b0, t0 + Duration::from_secs(4));
        push(&mut history, 30_000, &p_failover);

        // Next reading from Agent B in a third bucket records B's true rate.
        let b1 = IoTelemetryCounters { reads: 110, ..b0 };
        let p_b = window.sample_at(agent_b, 22, b1, t0 + Duration::from_secs(6));
        push(&mut history, 45_000, &p_b);

        let series = history.series(0);
        assert_eq!(series.len(), 3);
        assert_eq!(series[0].read_iops, Some(50.0));
        assert_eq!(series[1].read_iops, None);
        assert_eq!(series[1].write_iops, None);
        assert_eq!(series[1].p99_ms, None);
        assert_eq!(series[2].read_iops, Some(30.0));
    }
}
