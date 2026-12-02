//! `P2` background idle bit-rot scrubber across local physical payload extents and Tier 2
//! erasure-coded [`contracts::replication::StripeManifest`] shards.
#![forbid(unsafe_code)]

mod extents;
mod tier2;

#[cfg(test)]
mod tests;

use crate::{IntoPoolStorageAccess, PoolStorageAccess};
use contracts::{
    events::{CloudEvent, EventSeverity},
    replication::{ReplicaId, ShardStore},
};
use model::{Error, Result, io};
use parking_lot::Mutex;
use replication::ManifestStore;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const DEFAULT_MAX_EXTENTS_PER_TICK: usize = 1024;
const DEFAULT_MAX_STRIPES_PER_TICK: usize = 64;
const MAX_IN_MEMORY_REPAIR_BYTES: u64 = 2 * 1024 * 1024;

/// Configuration bounds for [`BitRotScrubber`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubConfig {
    pub source: String,
    pub max_extents_per_tick: usize,
    pub max_stripes_per_tick: usize,
    pub verify_payload_read: bool,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        Self {
            source: "gamja-pool/scrub".to_owned(),
            max_extents_per_tick: DEFAULT_MAX_EXTENTS_PER_TICK,
            max_stripes_per_tick: DEFAULT_MAX_STRIPES_PER_TICK,
            verify_payload_read: true,
        }
    }
}

impl ScrubConfig {
    pub fn validate(&self) -> Result<()> {
        if self.source.is_empty()
            || self.source.len() > contracts::events::MAX_EVENT_FIELD_BYTES
            || self.max_extents_per_tick == 0
            || self.max_stripes_per_tick == 0
        {
            return Err(Error::InvalidArgument("invalid BitRotScrubber config"));
        }
        Ok(())
    }
}

/// Scope and summary counters for a completed bounded bit-rot scrub pass.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ScrubPassSummary {
    Extents {
        extents_checked: u64,
        corruptions_detected: u64,
    },
    Tier2Stripes {
        shards_checked: u64,
        corruptions_detected: u64,
        corruptions_repaired: u64,
    },
}

/// Strongly typed diagnostic finding emitted by [`BitRotScrubber`].
///
/// Serializes into the canonical CloudEvents `data` JSON object while keeping internal scrub
/// reporting type-safe.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ScrubFinding {
    ExtentCorruption {
        device: u32,
        segment: u64,
        generation: u64,
        offset: u32,
        bytes: u64,
        detail: String,
    },
    LocatorCorruption {
        dataset: u64,
        handle: u64,
        hash: String,
        detail: String,
    },
    Tier2ShardRepaired {
        segment: String,
        shard_index: u8,
        replica: String,
        node: String,
        digest: String,
        shard_bytes: u64,
    },
    PassCompleted(ScrubPassSummary),
}

impl ScrubFinding {
    /// CloudEvents `type` string for this scrub finding.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::ExtentCorruption { .. } | Self::LocatorCorruption { .. } => {
                "scrub.corruption_detected"
            }
            Self::Tier2ShardRepaired { .. } => "scrub.corruption_repaired",
            Self::PassCompleted(_) => "scrub.pass_completed",
        }
    }

    /// CloudEvents severity classification for this scrub finding.
    pub const fn severity(&self) -> EventSeverity {
        match self {
            Self::ExtentCorruption { .. }
            | Self::LocatorCorruption { .. }
            | Self::Tier2ShardRepaired { .. } => EventSeverity::Warning,
            Self::PassCompleted(_) => EventSeverity::Info,
        }
    }

    /// CloudEvents `subject` string identifying the scrubbed target.
    pub fn subject(&self) -> String {
        match self {
            Self::ExtentCorruption {
                device,
                segment,
                offset,
                ..
            } => format!("extent:{device}:{segment}:{offset}"),
            Self::LocatorCorruption {
                dataset, handle, ..
            } => format!("locator:{dataset}:{handle}"),
            Self::Tier2ShardRepaired {
                segment,
                shard_index,
                ..
            } => format!("{segment}:{shard_index}"),
            Self::PassCompleted(ScrubPassSummary::Extents { .. }) => "local-extents".to_owned(),
            Self::PassCompleted(ScrubPassSummary::Tier2Stripes { .. }) => {
                "tier2-stripes".to_owned()
            }
        }
    }

    /// Serialize this finding into the external JSON payload carried by [`CloudEvent::data`].
    pub fn to_json_value(&self) -> Result<serde_json::Value> {
        serde_json::to_value(self)
            .map_err(|err| Error::Corruption(format!("failed to serialize ScrubFinding: {err}")))
    }
}

/// Summary returned by one bounded [`BitRotScrubber`] tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    pub extents_checked: u64,
    pub shards_checked: u64,
    pub corruptions_detected: u64,
    pub corruptions_repaired: u64,
    pub findings: Vec<ScrubFinding>,
    pub events: Vec<CloudEvent>,
}

#[derive(Default)]
struct ScrubCursors {
    extent_offset: usize,
    locator_after: Option<Vec<u8>>,
    stripe_after: Option<contracts::replication::SegmentId>,
}

/// Bounded `P2` idle bit-rot scrubber decoupled behind [`PoolStorageAccess`],
/// verifying committed payload extents and Tier 2 shards.
pub struct BitRotScrubber {
    storage: Arc<dyn PoolStorageAccess>,
    config: ScrubConfig,
    cursors: Mutex<ScrubCursors>,
    event_seq: AtomicU64,
}

impl BitRotScrubber {
    /// Construct a scrubber using any [`PoolStorageAccess`] implementation (e.g. `Arc<Pool>` or `Arc<volume::Store>`).
    pub fn new(storage: impl IntoPoolStorageAccess) -> Result<Self> {
        Self::with_config(storage, ScrubConfig::default())
    }

    /// Construct a scrubber with an explicit [`ScrubConfig`] over a [`PoolStorageAccess`] port.
    pub fn with_config(storage: impl IntoPoolStorageAccess, config: ScrubConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            storage: storage.into_storage_access(),
            config,
            cursors: Mutex::new(ScrubCursors::default()),
            event_seq: AtomicU64::new(1),
        })
    }

    /// Borrow the underlying [`PoolStorageAccess`] port.
    pub fn storage(&self) -> &Arc<dyn PoolStorageAccess> {
        &self.storage
    }

    pub fn config(&self) -> &ScrubConfig {
        &self.config
    }

    /// Run one bounded `P2` scrub pass over committed local payload extents (`b"\x82ext/"` +
    /// native Blob locators via `visit_group_payloads_checked`).
    pub fn scrub_extents(&self) -> Result<ScrubReport> {
        io::with_class(io::Class::Background, || self.scrub_extents_inner())
    }

    /// Run one bounded `P2` scrub pass over Tier 2 [`contracts::replication::StripeManifest`] shards, repairing any
    /// silently bit-rotted shard via [`replication::ErasureReader::read_shard_repaired`] + [`ShardStore::put_shard`].
    pub fn scrub_tier2_stripes(
        &self,
        manifests: &dyn ManifestStore,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    ) -> Result<ScrubReport> {
        io::with_class(io::Class::Background, || {
            self.scrub_tier2_stripes_inner(manifests, stores)
        })
    }

    /// Run both local extent scrubbing and (when provided) Tier 2 stripe scrubbing in one tick.
    pub fn scrub_once(
        &self,
        manifests: Option<&dyn ManifestStore>,
        stores: Option<&BTreeMap<ReplicaId, Arc<dyn ShardStore>>>,
    ) -> Result<ScrubReport> {
        let mut combined = self.scrub_extents()?;
        if let (Some(manifests), Some(stores)) = (manifests, stores) {
            let tier2 = self.scrub_tier2_stripes(manifests, stores)?;
            combined.extents_checked = combined
                .extents_checked
                .saturating_add(tier2.extents_checked);
            combined.shards_checked = combined.shards_checked.saturating_add(tier2.shards_checked);
            combined.corruptions_detected = combined
                .corruptions_detected
                .saturating_add(tier2.corruptions_detected);
            combined.corruptions_repaired = combined
                .corruptions_repaired
                .saturating_add(tier2.corruptions_repaired);
            combined.findings.extend(tier2.findings);
            combined.events.extend(tier2.events);
        }
        Ok(combined)
    }

    pub(super) fn record_finding(
        &self,
        report: &mut ScrubReport,
        finding: ScrubFinding,
    ) -> Result<()> {
        report.events.push(self.make_event(&finding)?);
        report.findings.push(finding);
        Ok(())
    }

    fn make_event(&self, finding: &ScrubFinding) -> Result<CloudEvent> {
        let now_ms = current_unix_ms();
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        Ok(CloudEvent::new(
            format!("scrub-{now_ms}-{seq}"),
            self.config.source.clone(),
            finding.event_type(),
            now_ms,
            finding.subject(),
            finding.severity(),
            finding.to_json_value()?,
        ))
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
