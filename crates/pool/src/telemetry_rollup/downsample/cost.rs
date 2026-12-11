//! Write-cost estimators for sizing pure-KV rollup batches within Store limits.

use super::{PRUNED_5M_PREFIX, parent_resolution};
use crate::telemetry_rollup::{
    RollupResolution,
    types::{MAX_ENCODED_BUCKET_BYTES, MAX_METRIC_NAME_BYTES},
};
use volume::budget::WriteCost;

// Logical cost estimate used to size pure-KV batches within Store write limits.
pub(in super::super) fn rollup_cost(operations: usize, puts: usize) -> WriteCost {
    let key_bytes = PRUNED_5M_PREFIX.len() + 9 + MAX_METRIC_NAME_BYTES;
    WriteCost {
        operations,
        bytes: operations * key_bytes + puts * MAX_ENCODED_BUCKET_BYTES,
    }
}

pub(in super::super) fn slots(source: RollupResolution, target: RollupResolution) -> usize {
    (target.bucket_ms() / source.bucket_ms()) as usize
}

fn base_check_cost() -> WriteCost {
    // Base get plus parent get when confirming no pre-accounting parent exists.
    rollup_cost(2, 0)
}

pub(super) fn base_init_cost(source: RollupResolution, target: RollupResolution) -> WriteCost {
    // Base get, historical parent get, child gets, base put.
    rollup_cost(3 + slots(source, target), 1)
}

pub(in super::super) fn merge_cost() -> WriteCost {
    // Staged-base check for the 5m parent, minute get/put, and dirty marker put.
    base_check_cost() + rollup_cost(3, 1)
}

pub(in super::super) fn recompute_cost(
    source: RollupResolution,
    target: RollupResolution,
) -> WriteCost {
    // Child gets, staged-base check, optional empty-base put, parent put,
    // dirty marker delete/put, plus staged-base check for the next tier.
    let upper = parent_resolution(target).map_or(WriteCost::default(), |_| base_check_cost());
    rollup_cost(slots(source, target) + 5, 2) + upper
}
