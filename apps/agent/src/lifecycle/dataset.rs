#![forbid(unsafe_code)]
//! Shared dataset resolution and constants for `gamja-agent` ILM & snapshot lifecycle workers.

use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    ops::SnapshotSchedule,
};
use model::{DatasetId, Result};
use pool::SnapshotSchedulePolicy;
use std::collections::BTreeMap;

/// Sealed-by identity written on scheduled snapshots so retention pruning and ILM WORM-lock checks
/// cleanly distinguish scheduled point-in-time snapshots from compliance/security WORM locks.
pub(crate) const SCHEDULED_SNAPSHOT_SEALED_BY: &str = "gamja-snapshot-scheduler";

/// Resolved local catalog container targeted by an `IlmPolicy` or `SnapshotSchedule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedDataset {
    pub(crate) name: String,
    pub(crate) dataset_id: DatasetId,
}

/// Resolve a controller policy `dataset` selector against active local `Catalog` containers.
///
/// Supported selector forms:
/// - `"*"`: every active local bucket
/// - `"bucket:<name>"`: active bucket matching `<name>`
/// - `"share:<name>"` / `"volume:<name>"`: active share matching `<name>`
/// - `"dataset-<id>"` / `"dataset:<id>"`: active container with numeric dataset `<id>`
/// - plain `"<name>"`: matching bucket, else matching share, else numeric dataset `<id>`
pub(crate) fn resolve_target_datasets(
    catalog: &(impl Directory + ?Sized),
    selector: &str,
) -> Result<Vec<ResolvedDataset>> {
    let buckets = catalog.containers(ContainerKind::Bucket)?;
    let shares = catalog.containers(ContainerKind::Share)?;
    Ok(resolve_from_containers(&buckets, &shares, selector))
}

pub(crate) fn resolve_from_containers(
    buckets: &[Container],
    shares: &[Container],
    selector: &str,
) -> Vec<ResolvedDataset> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut by_dataset: BTreeMap<u64, ResolvedDataset> = BTreeMap::new();

    if trimmed == "*" {
        for c in buckets {
            by_dataset
                .entry(c.dataset)
                .or_insert_with(|| ResolvedDataset {
                    name: c.name.clone(),
                    dataset_id: DatasetId(c.dataset),
                });
        }
        return by_dataset.into_values().collect();
    }

    if let Some(bucket) = trimmed.strip_prefix("bucket:") {
        insert_matching_name(&mut by_dataset, buckets, bucket);
        return by_dataset.into_values().collect();
    }

    if let Some(share) = trimmed
        .strip_prefix("share:")
        .or_else(|| trimmed.strip_prefix("volume:"))
    {
        insert_matching_name(&mut by_dataset, shares, share);
        return by_dataset.into_values().collect();
    }

    if let Some(raw_id) = trimmed
        .strip_prefix("dataset-")
        .or_else(|| trimmed.strip_prefix("dataset:"))
        && let Ok(id) = raw_id.parse::<u64>()
    {
        insert_matching_dataset(&mut by_dataset, buckets, shares, id);
        return by_dataset.into_values().collect();
    }

    insert_matching_name(&mut by_dataset, buckets, trimmed);
    if by_dataset.is_empty() {
        insert_matching_name(&mut by_dataset, shares, trimmed);
    }
    if by_dataset.is_empty()
        && let Ok(id) = trimmed.parse::<u64>()
    {
        insert_matching_dataset(&mut by_dataset, buckets, shares, id);
    }
    by_dataset.into_values().collect()
}

fn insert_matching_name(
    out: &mut BTreeMap<u64, ResolvedDataset>,
    containers: &[Container],
    name: &str,
) {
    if name.is_empty() {
        return;
    }
    for c in containers {
        if c.name == name {
            out.entry(c.dataset).or_insert_with(|| ResolvedDataset {
                name: c.name.clone(),
                dataset_id: DatasetId(c.dataset),
            });
        }
    }
}

fn insert_matching_dataset(
    out: &mut BTreeMap<u64, ResolvedDataset>,
    buckets: &[Container],
    shares: &[Container],
    dataset_id: u64,
) {
    for c in buckets.iter().chain(shares.iter()) {
        if c.dataset == dataset_id {
            out.entry(c.dataset).or_insert_with(|| ResolvedDataset {
                name: c.name.clone(),
                dataset_id: DatasetId(c.dataset),
            });
            return;
        }
    }
}

/// Internal durable KV prefix (`\x82ops/snap_sched/<schedule_key>`) storing `[last_run_ms:8][last_window_id:8]`.
const SNAP_SCHED_STATE_PREFIX: &[u8] = b"\x82ops/snap_sched/";

/// Deterministically derive a path-safe, collision-resistant snapshot/lock ID (`<= 128` bytes)
/// for `(schedule_key, window_id)`.
pub fn scheduled_snapshot_id(schedule_key: &str, window_id: u64) -> String {
    let prefix: String = schedule_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let digest = blake3::hash(schedule_key.as_bytes()).to_hex();
    let tag = &digest.as_str()[..16];
    format!("sched-{prefix}-{tag}-w{window_id}")
}

pub(crate) fn snap_sched_state_key(schedule_key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(SNAP_SCHED_STATE_PREFIX.len() + schedule_key.len());
    out.extend_from_slice(SNAP_SCHED_STATE_PREFIX);
    out.extend_from_slice(schedule_key.as_bytes());
    out
}

pub(crate) fn scheduled_principal_id(schedule_key: &str) -> String {
    if schedule_key.len() <= 100 {
        format!("schedule:{schedule_key}")
    } else {
        let prefix: String = schedule_key.chars().take(72).collect();
        let digest = blake3::hash(schedule_key.as_bytes()).to_hex();
        format!("schedule:{prefix}..{}", &digest.as_str()[..16])
    }
}

pub(crate) fn bounded_scope(target: &ResolvedDataset) -> String {
    let candidate = format!("bucket:{}", target.name);
    if candidate.len() <= 256 {
        candidate
    } else {
        format!("dataset:{}", target.dataset_id.0)
    }
}

pub(crate) fn bounded_reason(schedule_id: &str) -> String {
    let candidate = format!("scheduled snapshot ({schedule_id})");
    if candidate.len() <= 256 {
        candidate
    } else {
        let prefix: String = schedule_id.chars().take(180).collect();
        format!("scheduled snapshot ({prefix})")
    }
}

pub(crate) fn to_pool_schedule_policy(
    schedule: &SnapshotSchedule,
    dataset_id: DatasetId,
) -> SnapshotSchedulePolicy {
    let max_age_secs = (schedule.max_age_secs > 0).then_some(schedule.max_age_secs);
    let keep_last = if schedule.keep_last == 0 {
        usize::MAX
    } else {
        schedule.keep_last
    };
    SnapshotSchedulePolicy {
        policy_id: schedule.schedule_id.clone(),
        dataset_id: dataset_id.0,
        interval_secs: schedule.interval_secs,
        keep_last,
        max_age_secs,
        enabled: schedule.enabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_container(kind: ContainerKind, name: &str, dataset: u64) -> Container {
        Container {
            kind,
            name: name.into(),
            id: name.into(),
            dataset,
            revision: 1,
            slot: 0,
            read_only: false,
            creation_token: None,
        }
    }

    #[test]
    fn dataset_selector_resolves_buckets_shares_numeric_and_wildcard() {
        let buckets = vec![
            mk_container(ContainerKind::Bucket, "logs", 10),
            mk_container(ContainerKind::Bucket, "archive", 20),
        ];
        let shares = vec![mk_container(ContainerKind::Share, "docs", 30)];

        assert_eq!(
            resolve_from_containers(&buckets, &shares, "logs"),
            vec![ResolvedDataset {
                name: "logs".into(),
                dataset_id: DatasetId(10),
            }]
        );
        assert_eq!(
            resolve_from_containers(&buckets, &shares, "bucket:archive"),
            vec![ResolvedDataset {
                name: "archive".into(),
                dataset_id: DatasetId(20),
            }]
        );
        assert_eq!(
            resolve_from_containers(&buckets, &shares, "share:docs"),
            vec![ResolvedDataset {
                name: "docs".into(),
                dataset_id: DatasetId(30),
            }]
        );
        assert_eq!(
            resolve_from_containers(&buckets, &shares, "dataset-10"),
            vec![ResolvedDataset {
                name: "logs".into(),
                dataset_id: DatasetId(10),
            }]
        );
        assert_eq!(
            resolve_from_containers(&buckets, &shares, "30"),
            vec![ResolvedDataset {
                name: "docs".into(),
                dataset_id: DatasetId(30),
            }]
        );
        assert_eq!(resolve_from_containers(&buckets, &shares, "*").len(), 2);
        assert!(resolve_from_containers(&buckets, &shares, "missing").is_empty());
    }

    #[test]
    fn scheduled_snapshot_id_is_deterministic_path_safe_and_bounded() {
        let a = scheduled_snapshot_id("hourly-logs", 42);
        let b = scheduled_snapshot_id("hourly-logs", 42);
        let c = scheduled_snapshot_id("hourly-logs", 43);
        let d = scheduled_snapshot_id("hourly/logs", 42);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert!(a.len() <= 128);
        assert!(
            a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        );

        let long_id = "s".repeat(128);
        let long_snap = scheduled_snapshot_id(&long_id, u64::MAX);
        assert!(long_snap.len() <= 128);
        assert!(scheduled_principal_id(&long_id).len() <= 128);
        assert!(bounded_reason(&long_id).len() <= 256);
    }

    struct StubDirectory {
        buckets: std::result::Result<Vec<Container>, &'static str>,
        shares: std::result::Result<Vec<Container>, &'static str>,
    }

    impl Directory for StubDirectory {
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
            let res = match kind {
                ContainerKind::Bucket => &self.buckets,
                ContainerKind::Share => &self.shares,
            };
            res.clone()
                .map_err(|msg| model::Error::Corruption(msg.into()))
        }

        fn create(&self, _: contracts::containers::Create) -> Result<Container> {
            Err(model::Error::InvalidArgument("unused in stub".into()))
        }

        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
            Err(model::Error::InvalidArgument("unused in stub".into()))
        }

        fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Err(model::Error::InvalidArgument("unused in stub".into()))
        }
    }

    #[test]
    fn resolve_target_datasets_propagates_bucket_and_share_errors_and_preserves_valid_empty() {
        let bucket_fail = StubDirectory {
            buckets: Err("bucket catalog corrupted"),
            shares: Ok(vec![mk_container(ContainerKind::Share, "docs", 30)]),
        };
        assert!(matches!(
            resolve_target_datasets(&bucket_fail, "*"),
            Err(model::Error::Corruption(ref msg)) if msg.contains("bucket catalog corrupted")
        ));
        assert!(matches!(
            resolve_target_datasets(&bucket_fail, "share:docs"),
            Err(model::Error::Corruption(ref msg)) if msg.contains("bucket catalog corrupted")
        ));

        let share_fail = StubDirectory {
            buckets: Ok(vec![mk_container(ContainerKind::Bucket, "logs", 10)]),
            shares: Err("share catalog corrupted"),
        };
        assert!(matches!(
            resolve_target_datasets(&share_fail, "*"),
            Err(model::Error::Corruption(ref msg)) if msg.contains("share catalog corrupted")
        ));
        assert!(matches!(
            resolve_target_datasets(&share_fail, "bucket:logs"),
            Err(model::Error::Corruption(ref msg)) if msg.contains("share catalog corrupted")
        ));

        let healthy = StubDirectory {
            buckets: Ok(vec![mk_container(ContainerKind::Bucket, "logs", 10)]),
            shares: Ok(vec![]),
        };
        assert_eq!(
            resolve_target_datasets(&healthy, "missing").unwrap(),
            vec![]
        );
        assert_eq!(
            resolve_target_datasets(&healthy, "bucket:logs").unwrap(),
            vec![ResolvedDataset {
                name: "logs".into(),
                dataset_id: DatasetId(10),
            }]
        );
    }
}
