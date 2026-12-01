use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Reserved internal ops namespace in data `volume::Store` (never Raft `controller.img`).
pub const OPS_KEY_PREFIX: &[u8] = b"\x82ops/";
pub const ROLLUP_1M_PREFIX: &[u8] = b"\x82ops/1m/";
pub const ROLLUP_5M_PREFIX: &[u8] = b"\x82ops/5m/";
pub const ROLLUP_1H_PREFIX: &[u8] = b"\x82ops/1h/";

pub const ROLLUP_1M_BUCKET_MS: u64 = 60_000;
pub const ROLLUP_5M_BUCKET_MS: u64 = 300_000;
pub const ROLLUP_1H_BUCKET_MS: u64 = 3_600_000;

/// Retention TTLs: 1m -> 24h, 5m -> 7d, 1h -> 30d.
pub const ROLLUP_1M_TTL_SECS: u64 = 86_400;
pub const ROLLUP_5M_TTL_SECS: u64 = 604_800;
pub const ROLLUP_1H_TTL_SECS: u64 = 2_592_000;

const MAX_METRIC_NAME_BYTES: usize = 128;
pub(super) const MAX_PENDING_BUCKETS: usize = 4096;

/// Resolution tier for `_gamja_ops` telemetry rollups under `b"\x82ops/"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RollupResolution {
    OneMinute,
    FiveMinutes,
    OneHour,
}

impl RollupResolution {
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::OneMinute => ROLLUP_1M_PREFIX,
            Self::FiveMinutes => ROLLUP_5M_PREFIX,
            Self::OneHour => ROLLUP_1H_PREFIX,
        }
    }
    pub const fn bucket_ms(self) -> u64 {
        match self {
            Self::OneMinute => ROLLUP_1M_BUCKET_MS,
            Self::FiveMinutes => ROLLUP_5M_BUCKET_MS,
            Self::OneHour => ROLLUP_1H_BUCKET_MS,
        }
    }
    pub const fn ttl_ms(self) -> u64 {
        match self {
            Self::OneMinute => ROLLUP_1M_TTL_SECS * 1000,
            Self::FiveMinutes => ROLLUP_5M_TTL_SECS * 1000,
            Self::OneHour => ROLLUP_1H_TTL_SECS * 1000,
        }
    }
    pub const fn align_ts(self, timestamp_ms: u64) -> u64 {
        (timestamp_ms / self.bucket_ms()) * self.bucket_ms()
    }
}

/// Raw sample fed into [`super::TelemetryRollupStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub metric: String,
    pub timestamp_ms: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub last: u64,
}

impl TelemetrySample {
    pub fn point(metric: impl Into<String>, timestamp_ms: u64, value: u64) -> Self {
        Self {
            metric: metric.into(),
            timestamp_ms,
            count: 1,
            sum: value,
            min: value,
            max: value,
            last: value,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.metric.is_empty()
            || self.metric.len() > MAX_METRIC_NAME_BYTES
            || self.metric.contains('\0')
        {
            return Err(Error::InvalidArgument("invalid telemetry metric name"));
        }
        if self.count == 0 {
            return Err(Error::InvalidArgument(
                "telemetry sample count must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Aggregated rollup bucket stored under `b"\x82ops/{1m,5m,1h}/..."`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupBucket {
    pub metric: String,
    pub resolution: RollupResolution,
    pub bucket_start_ms: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub last: u64,
}

impl RollupBucket {
    pub fn from_sample(resolution: RollupResolution, sample: &TelemetrySample) -> Self {
        Self {
            metric: sample.metric.clone(),
            resolution,
            bucket_start_ms: resolution.align_ts(sample.timestamp_ms),
            count: sample.count,
            sum: sample.sum,
            min: sample.min,
            max: sample.max,
            last: sample.last,
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        self.sum = self.sum.saturating_add(other.sum);
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
        self.last = other.last;
    }

    pub const fn mean(&self) -> Option<u64> {
        self.sum.checked_div(self.count)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    pub flushed_to_store: usize,
    pub spilled_to_ring: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownsampleReport {
    pub flushed_1m: usize,
    pub written_5m: usize,
    pub written_1h: usize,
    pub pruned_1m: usize,
    pub pruned_5m: usize,
    pub pruned_1h: usize,
    pub spilled_to_ring: usize,
}

#[derive(Serialize, Deserialize)]
pub(super) struct RingRollupEnvelope {
    pub(super) kind: u8,
    pub(super) bucket: RollupBucket,
}

pub fn encode_rollup_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Vec<u8> {
    let prefix = resolution.prefix();
    let mut key = Vec::with_capacity(prefix.len() + 8 + 1 + metric.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(&bucket_start_ms.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(metric.as_bytes());
    key
}

pub fn decode_rollup_key(resolution: RollupResolution, key: &[u8]) -> Option<(u64, String)> {
    let rest = key.strip_prefix(resolution.prefix())?;
    if rest.len() < 10 || rest[8] != b'/' {
        return None;
    }
    let ts = u64::from_be_bytes(rest[0..8].try_into().ok()?);
    let metric = std::str::from_utf8(&rest[9..]).ok()?.to_owned();
    Some((ts, metric))
}

pub(super) fn decode_bucket(bytes: &[u8]) -> Result<RollupBucket> {
    serde_json::from_slice(bytes)
        .map_err(|_| Error::Corruption("corrupt rollup bucket record".into()))
}

pub(super) fn is_expired(resolution: RollupResolution, bucket_start_ms: u64, now_ms: u64) -> bool {
    now_ms
        .checked_sub(resolution.ttl_ms())
        .is_some_and(|cutoff| bucket_start_ms <= cutoff)
}

pub(super) fn is_transient_store_unavailable(err: &Error) -> bool {
    matches!(
        err,
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_) | Error::Io(_)
    )
}
