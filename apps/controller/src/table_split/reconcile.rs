//! Deterministic reconciliation, conditional unfencing, and paginated purge drain for
//! durable [`TableSplitOp`] records (B5, B6, P2).

use super::build_table_client;
use crate::{
    admin_proxy::parse_agent_addr,
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, ControllerStore, TableSplitOp, TableSplitPhase},
};
use contracts::{
    controller::ReplicaGroupRecord,
    replication::ReplicaId,
    table::{SplitPurgeReq, SplitSealReq, TableId},
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::BTreeSet, sync::LazyLock};
use transport::{TableClient, TableSplitPort};

static IN_FLIGHT_SPLITS: LazyLock<Mutex<BTreeSet<TableId>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));

/// RAII guard marking a table's split as actively driven by this controller process so the
/// background reconciler does not race with a live in-flight `execute_split_partition`.
pub(crate) struct InFlightSplitGuard(TableId);

impl InFlightSplitGuard {
    pub(crate) fn try_acquire(table_id: TableId) -> Result<Self> {
        let mut guard = IN_FLIGHT_SPLITS.lock();
        if !guard.insert(table_id) {
            return Err(Error::Conflict(
                format!("table {table_id} already has an in-flight split on this controller")
                    .into(),
            ));
        }
        Ok(Self(table_id))
    }
}

impl Drop for InFlightSplitGuard {
    fn drop(&mut self) {
        IN_FLIGHT_SPLITS.lock().remove(&self.0);
    }
}

/// Resolve all target replica clients for a split, failing closed if the target group is empty
/// or overlaps `source_leader` (B6).
pub(crate) fn resolve_independent_target_clients(
    consensus: &ConsensusEngine,
    store: &ControllerStore,
    group: &ReplicaGroupRecord,
    source_leader: ReplicaId,
) -> Result<Vec<TableClient>> {
    if group.members.is_empty() {
        return Err(Error::Conflict(
            "partition split target group has no replicas".into(),
        ));
    }
    let mut clients = Vec::with_capacity(group.members.len());
    for replica_id in &group.members {
        if *replica_id == source_leader {
            return Err(Error::Conflict(
                "partition split target group must not include the source leader replica".into(),
            ));
        }
        let agent = store
            .find_agent_by_replica_id(*replica_id)?
            .ok_or(Error::NotFound)?;
        let addr = parse_agent_addr(&agent.rpc_addr)?;
        clients.push(build_table_client(consensus, addr)?);
    }
    Ok(clients)
}

/// Drain all out-of-range keys on `source_client` across bounded write-budget continuation pages
/// until `complete == true` (P2).
pub(crate) fn drain_split_purge(
    source_client: &TableClient,
    table_id: TableId,
    op_id: u64,
    keep_start_pk: &[u8],
    keep_end_pk: Option<&[u8]>,
) -> Result<u64> {
    let mut total = 0u64;
    let mut after_row_key: Option<Vec<u8>> = None;
    loop {
        let page = source_client.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id,
            keep_start_pk: keep_start_pk.to_vec(),
            keep_end_pk: keep_end_pk.map(<[u8]>::to_vec),
            after_row_key,
            op_id,
        })?;
        total = total.saturating_add(page.purged);
        if page.complete {
            return Ok(total);
        }
        after_row_key = page.next_cursor;
    }
}

/// Abort a non-committed split op in Raft first, then conditionally unfence source using
/// `op.owner_token`, then delete the completed op record.
pub(crate) fn abort_and_unfence_split(
    consensus: &ConsensusEngine,
    op: &TableSplitOp,
    source_client: &TableClient,
) -> std::result::Result<(), ProposeError> {
    if op.phase != TableSplitPhase::Aborting {
        let abort_outcome = consensus.propose(ControllerCommand::AbortTableSplit {
            table_id: op.table_id,
            op_id: op.op_id,
        })?;
        abort_outcome.into_result()?;
    }

    // Only unfence if source is still owned by `op.owner_token` (or unfenced on the same range),
    // advancing `retired_op_watermark` to `op.op_id` so delayed first seals from a former leader
    // are rejected fail-closed.
    source_client.seal_split_range(
        &SplitSealReq::conditional(
            op.table_id,
            op.source_partition.start_key.clone(),
            op.source_partition.end_key.clone(),
            op.owner_token,
            0,
        )
        .with_op_id(op.op_id),
    )?;

    let complete_outcome = consensus.propose(ControllerCommand::CompleteTableSplit {
        table_id: op.table_id,
        op_id: op.op_id,
    })?;
    complete_outcome.into_result()?;
    Ok(())
}

/// Finish a committed split op (`Purging` phase): ensure targets are sealed, drain paginated
/// source purge, clear source `owner_token` while keeping `[start_key, split_key)`, and delete
/// the split op record from Raft.
pub(crate) fn finalize_committed_split(
    consensus: &ConsensusEngine,
    op: &TableSplitOp,
    source_client: &TableClient,
    target_clients: &[TableClient],
    ensure_targets_sealed: bool,
) -> std::result::Result<(), ProposeError> {
    if ensure_targets_sealed {
        for client in target_clients {
            client.seal_split_range(&SplitSealReq::target_seal(
                op.table_id,
                op.split_key.clone(),
                op.source_partition.end_key.clone(),
                op.op_id,
            ))?;
        }
    }

    drain_split_purge(
        source_client,
        op.table_id,
        op.op_id,
        &op.source_partition.start_key,
        Some(&op.split_key),
    )?;

    // Clear owner_token to 0 and advance retired_op_watermark while keeping [start_key, split_key),
    // permanently blocking any stale delayed unfence or purge for `op.op_id`.
    source_client.seal_split_range(
        &SplitSealReq::conditional(
            op.table_id,
            op.source_partition.start_key.clone(),
            Some(op.split_key.clone()),
            op.owner_token,
            0,
        )
        .with_op_id(op.op_id),
    )?;

    let complete_outcome = consensus.propose(ControllerCommand::CompleteTableSplit {
        table_id: op.table_id,
        op_id: op.op_id,
    })?;
    complete_outcome.into_result()?;
    Ok(())
}

/// Deterministically reconcile an in-flight [`TableSplitOp`] for `table_id` after `OutcomeUnknown`
/// or controller failover (B5).
///
/// Returns `Ok(true)` if an active split op was reconciled, or `Ok(false)` if none existed.
pub fn reconcile_table_split(
    consensus: &ConsensusEngine,
    table_id: TableId,
) -> std::result::Result<bool, ProposeError> {
    let _ = consensus.require_leader()?;
    let store = consensus.store();
    let Some(op) = store.get_table_split_op(table_id) else {
        return Ok(false);
    };

    let source_agent = store
        .find_agent_by_replica_id(op.source_leader_replica)?
        .ok_or(Error::NotFound)?;
    let source_addr = parse_agent_addr(&source_agent.rpc_addr)?;
    let source_client = build_table_client(consensus, source_addr)?;

    match op.phase {
        TableSplitPhase::Purging => {
            let target_clients = resolve_independent_target_clients(
                consensus,
                store,
                &op.target_group,
                op.source_leader_replica,
            )?;
            finalize_committed_split(consensus, &op, &source_client, &target_clients, true)?;
        }
        TableSplitPhase::Preparing | TableSplitPhase::Aborting => {
            // In Preparing/Aborting, FlipPartitionDirectory has NOT committed in Raft.
            // Commit AbortTableSplit (blocking any stale flip) and conditionally unfence source.
            abort_and_unfence_split(consensus, &op, &source_client)?;
        }
    }
    Ok(true)
}

/// Deterministically reconcile all persisted in-flight [`TableSplitOp`] records on the leader
/// that are not actively driven by this controller process.
pub fn reconcile_all_table_splits(
    consensus: &ConsensusEngine,
) -> std::result::Result<usize, ProposeError> {
    let _ = consensus.require_leader()?;
    let ops = consensus.store().list_table_split_ops();
    let mut reconciled = 0usize;
    for op in ops {
        let Ok(_guard) = InFlightSplitGuard::try_acquire(op.table_id) else {
            continue;
        };
        if reconcile_table_split(consensus, op.table_id)? {
            reconciled += 1;
        }
    }
    Ok(reconciled)
}
