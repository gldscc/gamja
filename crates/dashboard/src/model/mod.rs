//! Bounded read-only telemetry. Missing measurements remain null rather than fabricated zeros.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub source: String,
    pub captured_at_ms: u64,
    pub runtime: Runtime,
    pub volume: Volume,
    pub memory: Memory,
    pub performance: Performance,
    pub devices: Vec<Device>,
    pub services: Vec<Service>,
    pub jobs: Vec<Job>,
    pub notices: Vec<Notice>,
    #[serde(default)]
    pub history: Vec<Sample>,
    #[serde(default)]
    pub history_hour: Vec<Sample>,
    #[serde(default)]
    pub history_six_hours: Vec<Sample>,
    #[serde(default)]
    pub analysis: Option<CapacityAnalysis>,
    #[serde(default)]
    pub management: Vec<String>,
    #[serde(default)]
    pub candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_states: Vec<CandidateState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unapproved_devices: Vec<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    NewImagePath,
    ActiveMember,
    MatchingMember,
    InactiveMember,
    ForeignPool,
    PendingTransfer,
    Retired,
    Nonblank,
    UnverifiedDevice,
    UnverifiedImage,
    Unavailable,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapacityAnalysis {
    pub allocated_extent_bytes: u64,
    pub reusable_extent_bytes: u64,
    pub unallocated_extent_bytes: u64,
    pub reserved_bytes: u64,
    pub captured_at_ms: u64,
    pub generation: u64,
    pub unique_logical_bytes: u64,
    pub stored_payload_bytes: u64,
    pub manifest_references: u64,
    pub unique_chunks: u64,
    pub referenced_logical_bytes: u64,
    pub metadata_record_bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Runtime {
    #[serde(default)]
    pub started_at_ms: u64,
    pub name: String,
    pub version: String,
    pub uptime_seconds: u64,
    pub state: String,
    pub transactions: usize,
    pub read_views: usize,
    pub write_waiters: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    pub id: String,
    pub generation: u64,
    pub capacity_bytes: u64,
    pub committed_bytes: u64,
    pub append_only: bool,
    pub buffered_io: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Memory {
    pub accounted_bytes: u64,
    pub cache_bytes: u64,
    pub budget_bytes: u64,
    pub rss_bytes: Option<u64>,
    pub idle_target_bytes: u64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Performance {
    pub read_iops: Option<f64>,
    pub write_iops: Option<f64>,
    pub read_bytes_per_second: Option<f64>,
    pub write_bytes_per_second: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub errors_per_second: Option<f64>,
    pub compression_ratio: Option<f64>,
    pub dedup_ratio: Option<f64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    pub id: u32,
    pub uuid: String,
    pub kind: String,
    pub state: String,
    pub capacity_bytes: u64,
    pub observed_capacity_bytes: u64,
    pub committed_bytes: u64,
    pub pending_bytes: u64,
    pub logical_sector_bytes: u32,
    pub physical_sector_bytes: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub state: String,
    pub endpoint: Option<String>,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    pub name: String,
    pub state: String,
    pub progress: Option<f64>,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notice {
    pub level: String,
    pub title: String,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub at_ms: u64,
    pub read_iops: Option<f64>,
    pub write_iops: Option<f64>,
    pub p99_ms: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub accounted_bytes: u64,
}

impl Snapshot {
    pub fn validate(&self) -> ::model::Result<()> {
        use ::model::Error;
        if self.devices.len() > 32
            || self.services.len() > 8
            || self.jobs.len() > 16
            || self.notices.len() > 8
            || self.history.len() > 120
            || self.history_hour.len() > 120
            || self.history_six_hours.len() > 120
            || self.management.len() > 8
            || self.management.iter().any(|s| s.len() > 64)
            || self.candidates.len() > 32
            || (!self.candidate_states.is_empty()
                && self.candidate_states.len() != self.candidates.len())
            || self.candidates.iter().any(|s| s.len() > 2048)
            || self.unapproved_devices.len() > 32
            || self.unapproved_devices.iter().any(|s| s.len() > 255)
        {
            return Err(Error::ResourceExhausted(
                "dashboard telemetry count bound exceeded".into(),
            ));
        }
        if self.source.len() > 32
            || self.runtime.name.len() > 128
            || self.runtime.version.len() > 64
            || self.runtime.state.len() > 64
            || self.volume.id.len() > 128
            || self.devices.iter().any(|d| {
                d.uuid.len() > 128
                    || d.kind.len() > 32
                    || d.state.len() > 64
                    || d.path.as_ref().is_some_and(|p| p.len() > 2048)
                    || d.error.as_ref().is_some_and(|e| e.len() > 2048)
            })
            || self.services.iter().any(|s| {
                s.name.len() > 128
                    || s.state.len() > 64
                    || s.detail.len() > 1024
                    || s.endpoint.as_ref().is_some_and(|e| e.len() > 2048)
            })
            || self
                .jobs
                .iter()
                .any(|j| j.name.len() > 128 || j.state.len() > 64 || j.detail.len() > 1024)
            || self
                .notices
                .iter()
                .any(|n| n.level.len() > 32 || n.title.len() > 256 || n.detail.len() > 2048)
        {
            return Err(Error::InvalidArgument(
                "dashboard text exceeds field bounds",
            ));
        }
        let p = &self.performance;
        let numbers = [
            p.read_iops,
            p.write_iops,
            p.read_bytes_per_second,
            p.write_bytes_per_second,
            p.p50_ms,
            p.p95_ms,
            p.p99_ms,
            p.errors_per_second,
            p.compression_ratio,
            p.dedup_ratio,
        ];
        if numbers
            .into_iter()
            .flatten()
            .any(|v| !v.is_finite() || v < 0.0)
            || self
                .history
                .iter()
                .chain(&self.history_hour)
                .chain(&self.history_six_hours)
                .any(|s| {
                    [s.read_iops, s.write_iops, s.p99_ms]
                        .into_iter()
                        .flatten()
                        .any(|v| !v.is_finite() || v < 0.0)
                })
            || self.jobs.iter().any(|j| {
                j.progress
                    .is_some_and(|v| !v.is_finite() || !(0.0..=1.0).contains(&v))
            })
        {
            return Err(Error::InvalidArgument("invalid dashboard measurement"));
        }
        let bytes = serde_json::to_vec(self).map_err(|e| Error::Backend(Box::new(e)))?;
        if bytes.len() > 60 * 1024 {
            return Err(Error::ResourceExhausted(
                "dashboard snapshot exceeds60KiB".into(),
            ));
        }
        Ok(())
    }
}
