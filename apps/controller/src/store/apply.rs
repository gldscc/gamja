use super::{
    COMMAND_MUTATION_TAG, StoreInner,
    apply_agents::{apply_commit_failover_update, apply_upsert_agent},
    apply_autopilot::{
        apply_admin_audit_and_state, apply_advance_cluster_epoch, apply_record_promotion_audit,
        apply_set_agents_state, apply_upsert_placement_policy,
    },
    apply_autorag::apply_autorag_command,
    apply_branches::apply_branches_command,
    apply_cluster::{apply_create_placement, apply_register_owner, apply_upsert_replica_group},
    apply_ops::apply_ops_command,
    apply_pki::apply_pki_command,
    apply_projections::apply_projections_command,
    apply_shield::apply_shield_command,
    apply_tables::apply_tables_command,
    catchup::batch_entry_term,
    commands::{ApplyOutcome, CommandDomain, ControllerCommand, RaftMeta, RejectedKind},
    save_raft_meta,
    snapshot::{ControllerReadSnapshot, SnapshotDelta},
};
use arc_swap::ArcSwap;
use contracts::events::OutboxEventRecord;
use kv::Database;
use model::{Error, Result};
use std::sync::Arc;

pub(super) fn apply_locked(
    db: &Database,
    snapshot: &ArcSwap<ControllerReadSnapshot>,
    outbox_tx: &tokio::sync::broadcast::Sender<OutboxEventRecord>,
    guard: &mut StoreInner,
    target_commit: u64,
) -> Result<Vec<(u64, ApplyOutcome)>> {
    let mut results = Vec::new();
    if target_commit > guard.meta.committed_order {
        guard.meta.committed_order = target_commit;
    }
    while guard.meta.applied_order < target_commit {
        let next_order = guard.meta.applied_order + 1;
        let batch = guard.log.get(next_order).cloned().ok_or_else(|| {
            Error::Corruption(format!(
                "missing committed batch at order {next_order} in catchup.log"
            ))
        })?;
        let entry = batch.entries.first().ok_or_else(|| {
            Error::Corruption("empty ReplicatedBatch in controller catchup.log".into())
        })?;
        if entry.mutation.as_slice() != COMMAND_MUTATION_TAG {
            return Err(Error::Corruption(
                "unexpected mutation tag in controller catchup.log".into(),
            ));
        }
        let cmd: ControllerCommand = serde_json::from_slice(&entry.payload)
            .map_err(|_| Error::Corruption("corrupt ControllerCommand JSON".into()))?;

        let tx = db.begin_write()?;
        let mut next_meta = guard.meta.clone();
        next_meta.committed_order = next_meta.committed_order.max(target_commit);
        next_meta.applied_order = next_order;
        next_meta.applied_term = batch_entry_term(&batch).0;

        let (outcome, delta) = apply_command_in_tx(&tx, &mut next_meta, cmd)?;
        let outbox_events = delta.ops.outbox_events.clone();
        save_raft_meta(&tx, &next_meta)?;
        tx.commit()?;
        guard.meta = next_meta;
        let next_snap = snapshot.load().apply_delta(&guard.meta, &guard.log, delta);
        snapshot.store(Arc::new(next_snap));
        for evt in outbox_events {
            let _ = outbox_tx.send(evt);
        }
        results.push((next_order, outcome));
    }
    Ok(results)
}

fn apply_command_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    // Batch sub-commands carry independent outcomes, so validate only leaf commands upfront.
    if !matches!(cmd, ControllerCommand::Batch { .. })
        && let Err((kind, message)) = cmd.validate_payload()
    {
        return Ok((
            ApplyOutcome::Rejected { kind, message },
            SnapshotDelta::default(),
        ));
    }

    match cmd.domain() {
        CommandDomain::Control => apply_control_command(tx, meta, cmd),
        CommandDomain::Pki => apply_pki_command(tx, meta, cmd),
        CommandDomain::Topology => apply_topology_command(tx, meta, cmd),
        CommandDomain::Tables => apply_tables_command(tx, meta, cmd),
        CommandDomain::Ops => apply_ops_command(tx, meta, cmd),
        CommandDomain::Branches => apply_branches_command(tx, meta, cmd),
        CommandDomain::Projections => apply_projections_command(tx, meta, cmd),
        CommandDomain::AutoRag => apply_autorag_command(tx, meta, cmd),
        CommandDomain::Shield => apply_shield_command(tx, meta, cmd),
    }
}

fn apply_control_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::Noop => Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        )),
        ControllerCommand::Batch { commands: cmds } => {
            let mut outcomes = Vec::with_capacity(cmds.len());
            let mut combined_delta = SnapshotDelta::default();
            for sub in cmds {
                let (outcome, sub_delta) = apply_command_in_tx(tx, meta, sub)?;
                outcomes.push(outcome);
                combined_delta.merge(sub_delta);
            }
            Ok((ApplyOutcome::Batch(outcomes), combined_delta))
        }
        _ => Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: "unexpected non-control command".into(),
            },
            SnapshotDelta::default(),
        )),
    }
}

fn apply_topology_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::UpsertAgent { record } => apply_upsert_agent(tx, meta, record),
        ControllerCommand::UpsertReplicaGroup { record } => {
            apply_upsert_replica_group(tx, meta, record)
        }
        ControllerCommand::RegisterOwner { owner, audit } => {
            apply_register_owner(tx, meta, owner, audit)
        }
        ControllerCommand::CreatePlacement { placement, audit } => {
            apply_create_placement(tx, meta, placement, audit)
        }
        ControllerCommand::AdminAuditAndState {
            audit,
            agent_state_update,
            group_update,
        } => apply_admin_audit_and_state(tx, meta, audit, agent_state_update, group_update),
        ControllerCommand::CommitFailoverUpdate {
            group_update,
            agent_updates,
            audit,
        } => apply_commit_failover_update(tx, meta, group_update, agent_updates, audit),
        ControllerCommand::AdvanceClusterEpoch {
            failed_agents,
            reason,
            now_ms,
            audit,
        } => apply_advance_cluster_epoch(tx, meta, failed_agents, reason, now_ms, audit),
        ControllerCommand::RecordPromotionAudit {
            epoch,
            reporter_node_id: _,
            promotions,
            reported_at_ms,
            audit,
        } => apply_record_promotion_audit(tx, meta, epoch, promotions, reported_at_ms, audit),
        ControllerCommand::UpsertPlacementPolicy { policy, audit } => {
            apply_upsert_placement_policy(tx, meta, policy, audit)
        }
        ControllerCommand::SetAgentsState { updates, audit } => {
            apply_set_agents_state(tx, meta, updates, audit)
        }
        _ => Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: "unexpected non-topology command".into(),
            },
            SnapshotDelta::default(),
        )),
    }
}
