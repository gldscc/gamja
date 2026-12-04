use super::MAX_ID_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Metadata record describing an existing committed snapshot for schedule/retention evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub dataset_id: u64,
    pub created_at_ms: u64,
    pub generation: u64,
    pub size_bytes: u64,
}

/// Deterministic snapshot schedule and retention policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSchedulePolicy {
    pub policy_id: String,
    pub dataset_id: u64,
    pub interval_secs: u64,
    /// Maximum number of most-recent snapshots to retain.
    pub keep_last: usize,
    /// Optional maximum snapshot age in seconds; snapshots at or older than `max_age_secs` are pruned.
    pub max_age_secs: Option<u64>,
    pub enabled: bool,
}

impl SnapshotSchedulePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.policy_id.is_empty() || self.policy_id.len() > MAX_ID_BYTES {
            return Err(Error::InvalidArgument("invalid snapshot policy_id".into()));
        }
        if self.interval_secs == 0 {
            return Err(Error::InvalidArgument(
                "snapshot interval_secs must be >= 1".into(),
            ));
        }
        if self.keep_last == 0 && self.max_age_secs.is_none() {
            return Err(Error::InvalidArgument(
                "snapshot retention requires keep_last >= 1 or max_age_secs".into(),
            ));
        }
        Ok(())
    }
}

/// Output of [`SnapshotScheduleEvaluator::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleEvaluation {
    pub due: bool,
    pub next_due_at_ms: u64,
    pub overdue_ms: u64,
    pub retain_ids: Vec<String>,
    pub prune_ids: Vec<String>,
}

/// Pure deterministic snapshot schedule due calculator and retention pruner.
pub struct SnapshotScheduleEvaluator;

impl SnapshotScheduleEvaluator {
    /// Compute whether a scheduled snapshot is due at `now_ms`, and the next due timestamp.
    pub fn is_due(
        policy: &SnapshotSchedulePolicy,
        last_snapshot_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<(bool, u64)> {
        policy.validate()?;
        if !policy.enabled {
            return Ok((false, u64::MAX));
        }
        let interval_ms = policy.interval_secs.saturating_mul(1000);
        match last_snapshot_at_ms {
            None => Ok((true, now_ms)),
            Some(last_ms) => {
                let next_due = last_ms.saturating_add(interval_ms);
                Ok((now_ms >= next_due, next_due))
            }
        }
    }

    /// Deterministically partition snapshots for `policy.dataset_id` into `(retain_ids, prune_ids)`.
    /// Retains at most `keep_last` newest snapshots that are also younger than `max_age_secs`.
    pub fn plan_retention(
        policy: &SnapshotSchedulePolicy,
        snapshots: &[SnapshotRecord],
        now_ms: u64,
    ) -> Result<(Vec<String>, Vec<String>)> {
        policy.validate()?;
        let mut matching: Vec<&SnapshotRecord> = snapshots
            .iter()
            .filter(|s| s.dataset_id == policy.dataset_id)
            .collect();
        // Newest first, deterministic tie-breakers.
        matching.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| b.generation.cmp(&a.generation))
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });

        let age_cutoff = policy
            .max_age_secs
            .and_then(|secs| now_ms.checked_sub(secs.saturating_mul(1000)));

        let mut retain_ids = Vec::new();
        let mut prune_ids = Vec::new();
        for (rank, snap) in matching.into_iter().enumerate() {
            let within_count = rank < policy.keep_last;
            let expired_by_age = age_cutoff.is_some_and(|cutoff| snap.created_at_ms <= cutoff);
            if within_count && !expired_by_age {
                retain_ids.push(snap.snapshot_id.clone());
            } else {
                prune_ids.push(snap.snapshot_id.clone());
            }
        }
        Ok((retain_ids, prune_ids))
    }

    /// Evaluate both schedule due status and retention pruning deterministically.
    pub fn evaluate(
        policy: &SnapshotSchedulePolicy,
        snapshots: &[SnapshotRecord],
        now_ms: u64,
    ) -> Result<ScheduleEvaluation> {
        policy.validate()?;
        let last_ts = snapshots
            .iter()
            .filter(|s| s.dataset_id == policy.dataset_id)
            .map(|s| s.created_at_ms)
            .max();
        let (due, next_due_at_ms) = Self::is_due(policy, last_ts, now_ms)?;
        let overdue_ms = if due {
            now_ms.saturating_sub(next_due_at_ms)
        } else {
            0
        };
        let (retain_ids, prune_ids) = Self::plan_retention(policy, snapshots, now_ms)?;
        Ok(ScheduleEvaluation {
            due,
            next_due_at_ms,
            overdue_ms,
            retain_ids,
            prune_ids,
        })
    }
}
