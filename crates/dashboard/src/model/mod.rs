//! Bounded read-only telemetry. Missing measurements remain null rather than fabricated zeros.
use contracts::agent::{CapacityAnalysisDto, DeviceTelemetry};
pub use contracts::usage::{
    MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage, StorageUsageSummary,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub source: String,
    pub captured_at_ms: u64,
    pub runtime: Runtime,
    pub volume: Volume,
    pub memory: Memory,
    pub performance: Performance,
    pub devices: Vec<DeviceTelemetry>,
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
    pub analysis: Option<CapacityAnalysisDto>,
    #[serde(default)]
    pub management: Vec<String>,
    #[serde(default)]
    pub candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_states: Vec<CandidateState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unapproved_devices: Vec<String>,
    #[serde(default)]
    pub storage_usage: Vec<StorageSpaceUsage>,
    #[serde(default)]
    pub storage_usage_summary: Option<StorageUsageSummary>,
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
            || self.storage_usage.len() > MAX_USAGE_SPACES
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
            || self.storage_usage.iter().any(|u| {
                u.id.len() > 256
                    || u.name.len() > 256
                    || u.owner.as_ref().is_some_and(|o| o.len() > 256)
            })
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_snapshot() -> Snapshot {
        serde_json::from_str(include_str!("../../examples/fixtures/overview.json")).unwrap()
    }

    #[test]
    fn legacy_snapshot_fixture_deserializes_with_default_storage_usage() {
        let snap = fixture_snapshot();
        assert!(snap.storage_usage.is_empty());
        assert!(snap.storage_usage_summary.is_none());
        snap.validate().unwrap();
    }

    #[test]
    fn snapshot_storage_usage_round_trips_and_enforces_bounds() {
        let mut snap = fixture_snapshot();
        let spaces = vec![
            StorageSpaceUsage {
                kind: StorageSpaceKind::Bucket,
                id: "analytics".into(),
                name: "analytics".into(),
                dataset: Some(10),
                logical_bytes: Some(8192),
                stored_bytes: None,
                item_count: Some(12),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: Some(1_794_582_000_000),
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Share,
                id: "share-media".into(),
                name: "media".into(),
                dataset: Some(20),
                logical_bytes: None,
                stored_bytes: None,
                item_count: None,
                truncated: true,
                read_only: true,
                owner: Some("ops".into()),
                updated_at_ms: None,
            },
        ];
        let summary = StorageUsageSummary::from_spaces(&spaces, false, 1_794_582_000_000);
        snap.storage_usage = spaces;
        snap.storage_usage_summary = Some(summary);
        snap.validate().unwrap();

        let encoded = serde_json::to_value(&snap).unwrap();
        assert_eq!(encoded["storage_usage"][0]["kind"], "bucket");
        assert!(encoded["storage_usage"][0]["stored_bytes"].is_null());
        assert!(encoded["storage_usage"][1]["logical_bytes"].is_null());
        assert_eq!(
            encoded["storage_usage_summary"]["total_logical_bytes"],
            8192
        );
        assert!(encoded["storage_usage_summary"]["total_stored_bytes"].is_null());
        assert_eq!(encoded["storage_usage_summary"]["truncated"], true);

        let decoded: Snapshot = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.storage_usage.len(), 2);
        assert_eq!(decoded.storage_usage_summary, snap.storage_usage_summary);

        // Exceeding 128 storage usage items must fail validation.
        let mut too_many = fixture_snapshot();
        too_many.history.clear();
        too_many.storage_usage = (0..=MAX_USAGE_SPACES)
            .map(|i| StorageSpaceUsage {
                kind: StorageSpaceKind::Bucket,
                id: format!("b{i}"),
                name: format!("b{i}"),
                dataset: Some(i as u64),
                logical_bytes: Some(0),
                stored_bytes: None,
                item_count: Some(0),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            })
            .collect();
        assert!(matches!(
            too_many.validate(),
            Err(::model::Error::ResourceExhausted(_))
        ));

        // Oversized text field must fail validation.
        let mut bad_text = fixture_snapshot();
        bad_text.storage_usage = vec![StorageSpaceUsage {
            kind: StorageSpaceKind::Bucket,
            id: "x".repeat(257),
            name: "ok".into(),
            dataset: None,
            logical_bytes: Some(0),
            stored_bytes: None,
            item_count: Some(0),
            truncated: false,
            read_only: false,
            owner: None,
            updated_at_ms: None,
        }];
        assert!(matches!(
            bad_text.validate(),
            Err(::model::Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn device_telemetry_and_capacity_analysis_preserve_dashboard_web_wire_json() {
        let mut snap = fixture_snapshot();
        // Fixture devices omit optional path/error; DeviceTelemetry must accept both omitted and explicit null.
        assert_eq!(snap.devices.len(), 3);
        assert_eq!(snap.devices[0].id, 0);
        assert_eq!(snap.devices[0].kind, "block");
        assert!(snap.devices[0].path.is_none());
        assert!(snap.devices[0].error.is_none());

        let with_explicit_nulls: DeviceTelemetry = serde_json::from_value(serde_json::json!({
            "path": null,
            "error": null,
            "id": 7,
            "uuid": "dev-uuid-7",
            "kind": "nvme",
            "state": "ready",
            "capacity_bytes": 1000,
            "observed_capacity_bytes": 1000,
            "committed_bytes": 250,
            "pending_bytes": 10,
            "logical_sector_bytes": 4096,
            "physical_sector_bytes": 4096,
        }))
        .unwrap();
        assert_eq!(with_explicit_nulls.id, 7);
        assert!(with_explicit_nulls.path.is_none());

        snap.devices.push(DeviceTelemetry {
            path: Some("/dev/nvme0n1".into()),
            error: Some("smart-warn".into()),
            ..with_explicit_nulls
        });
        snap.analysis = Some(CapacityAnalysisDto {
            allocated_extent_bytes: 1_000,
            reusable_extent_bytes: 200,
            unallocated_extent_bytes: 3_000,
            reserved_bytes: 128,
            captured_at_ms: 1_794_582_000_000,
            generation: 42,
            unique_logical_bytes: 900,
            stored_payload_bytes: 450,
            manifest_references: 12,
            unique_chunks: 34,
            referenced_logical_bytes: 1_800,
            metadata_record_bytes: 64,
        });
        snap.validate().unwrap();

        let encoded = serde_json::to_value(&snap).unwrap();
        let last_dev = encoded["devices"].as_array().unwrap().last().unwrap();
        assert_eq!(last_dev["id"], 7);
        assert_eq!(last_dev["uuid"], "dev-uuid-7");
        assert_eq!(last_dev["path"], "/dev/nvme0n1");
        assert_eq!(last_dev["error"], "smart-warn");
        assert_eq!(last_dev["logical_sector_bytes"], 4096);
        assert_eq!(last_dev["physical_sector_bytes"], 4096);
        // Optional fields omitted when None (matches TypeScript `path?: string | null`).
        assert!(encoded["devices"][0].get("path").is_none());
        assert!(encoded["devices"][0].get("error").is_none());

        let analysis_obj = encoded["analysis"].as_object().unwrap();
        for key in [
            "allocated_extent_bytes",
            "reusable_extent_bytes",
            "unallocated_extent_bytes",
            "reserved_bytes",
            "captured_at_ms",
            "generation",
            "unique_logical_bytes",
            "stored_payload_bytes",
            "manifest_references",
            "unique_chunks",
            "referenced_logical_bytes",
            "metadata_record_bytes",
        ] {
            assert!(
                analysis_obj.contains_key(key),
                "missing CapacityAnalysis key {key}"
            );
        }
        assert_eq!(analysis_obj.len(), 12);

        let decoded: Snapshot = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.analysis, snap.analysis);
        assert_eq!(decoded.devices, snap.devices);
    }
}
