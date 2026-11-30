//! Grace-delayed orphan shard deletion scheduling for relocated stripes.

use super::{
    super::{OrphanReason, PendingShardDelete, ReplState},
    repair::HealAssignment,
};
use contracts::replication::{ShardKey, StripeManifest};
use model::{Error, Result};
use std::sync::Arc;
use volume::Store;

const MAX_ORPHAN_DELETE_GRACE_MS: u64 = 86_400_000;

/// Default grace window before deleting relocated obsolete shards (`5 minutes = 300_000 ms`).
pub const DEFAULT_ORPHAN_DELETE_GRACE_MS: u64 = 300_000;

pub(super) fn validate_orphan_delete_grace_ms(grace_ms: u64) -> Result<u64> {
    if grace_ms > MAX_ORPHAN_DELETE_GRACE_MS {
        return Err(Error::InvalidArgument(
            "orphan shard delete grace window exceeds 24 hours",
        ));
    }
    Ok(grace_ms)
}

/// Durably record relocated obsolete `(ShardKey, old_replica)` copies into
/// `\x80repl/pending-shard-delete/v1/` with the configured grace window so
/// in-flight readers referencing prior manifest epochs complete cleanly.
pub(super) fn enqueue_relocated_orphans(
    store: &Arc<Store>,
    old_manifest: &StripeManifest,
    assignments: &[HealAssignment],
    enqueue_ms: u64,
    orphan_delete_grace_ms: u64,
) -> Result<()> {
    let grace_until_ms = enqueue_ms.saturating_add(orphan_delete_grace_ms);
    let mut relocated = Vec::new();
    for assignment in assignments {
        let old_replica = old_manifest.shards[usize::from(assignment.shard_idx)].replica;
        if assignment.replica != old_replica {
            relocated.push((
                PendingShardDelete {
                    key: ShardKey {
                        segment: old_manifest.segment,
                        shard_index: assignment.shard_idx,
                    },
                    target_replica: old_replica,
                    enqueued_at_ms: enqueue_ms,
                    grace_until_ms,
                    reason: OrphanReason::HealerRelocated,
                },
                old_manifest.shard_bytes,
            ));
        }
    }
    if !relocated.is_empty() {
        ReplState::new(store.clone()).enqueue_pending_shard_deletes_with_bytes(&relocated)?;
    }
    Ok(())
}
