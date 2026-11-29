use super::{
    COMMAND_MUTATION_TAG, StoreInner,
    apply_agents::{apply_commit_failover_update, apply_upsert_agent},
    apply_autopilot::{
        apply_admin_audit_and_state, apply_advance_cluster_epoch, apply_gc_expired_state,
        apply_record_promotion_audit, apply_set_agents_state, apply_upsert_placement_policy,
    },
    apply_autorag::{
        apply_delete_autorag_policy, apply_record_autorag_status, apply_replay_autorag_dlq,
        apply_upsert_autorag_policy,
    },
    apply_branches::{apply_create_branch, apply_delete_branch, apply_merge_branch},
    apply_cluster::{apply_create_placement, apply_register_owner, apply_upsert_replica_group},
    apply_ops::{
        apply_delete_hook, apply_record_outbox_event, apply_remove_hook_dlq,
        apply_rotate_scim_token, apply_set_rebalance_throttle, apply_set_scrub_iops,
        apply_update_feature_gate, apply_upsert_external_auth, apply_upsert_hook,
        apply_upsert_hook_dlq, apply_upsert_ilm_policy, apply_upsert_snapshot_schedule,
        apply_upsert_tenant_quota,
    },
    apply_pki::{
        apply_enroll_cert, apply_init_ca, apply_issue_join_token, apply_renew_cert,
        apply_revoke_join_token,
    },
    apply_projections::{apply_create_projection, apply_delete_projection},
    apply_shield::apply_shield_command,
    apply_tables::{apply_create_table, apply_delete_table, apply_flip_partition_directory},
    catchup::batch_entry_term,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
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
    match cmd {
        ControllerCommand::Noop => Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        )),
        ControllerCommand::InitCa { root } => apply_init_ca(tx, meta, root),
        ControllerCommand::IssueJoinToken { record, audit } => {
            apply_issue_join_token(tx, meta, record, audit)
        }
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            apply_revoke_join_token(tx, meta, token_id, audit)
        }
        ControllerCommand::EnrollCert {
            token_id,
            now_ms,
            cert_record,
            audit,
        } => apply_enroll_cert(tx, meta, token_id, now_ms, cert_record, audit),
        ControllerCommand::RenewCert { cert_record, audit } => {
            apply_renew_cert(tx, meta, cert_record, audit)
        }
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
        ControllerCommand::CreateTable {
            schema,
            directory,
            replica_groups,
            audit,
        } => apply_create_table(tx, meta, *schema, directory, replica_groups, audit),
        ControllerCommand::DeleteTable { table_name, audit } => {
            apply_delete_table(tx, meta, table_name, audit)
        }
        ControllerCommand::FlipPartitionDirectory {
            table_id,
            expected_epoch,
            directory,
            replica_groups,
            audit,
        } => apply_flip_partition_directory(
            tx,
            meta,
            table_id,
            expected_epoch,
            directory,
            replica_groups,
            audit,
        ),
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
        ControllerCommand::GcExpiredState { now_ms } => apply_gc_expired_state(tx, meta, now_ms),
        ControllerCommand::RecordOutboxEvent {
            event,
            created_at_ms,
        } => apply_record_outbox_event(tx, meta, event, created_at_ms),
        ControllerCommand::UpsertHook { hook, audit } => apply_upsert_hook(tx, meta, hook, audit),
        ControllerCommand::DeleteHook { hook_id, audit } => {
            apply_delete_hook(tx, meta, hook_id, audit)
        }
        ControllerCommand::UpsertHookDlq { entry } => apply_upsert_hook_dlq(tx, meta, entry),
        ControllerCommand::RemoveHookDlq { entry_id } => apply_remove_hook_dlq(tx, meta, entry_id),
        ControllerCommand::UpsertTenantQuota { quota, audit } => {
            apply_upsert_tenant_quota(tx, meta, quota, audit)
        }
        ControllerCommand::UpsertIlmPolicy { policy, audit } => {
            apply_upsert_ilm_policy(tx, meta, policy, audit)
        }
        ControllerCommand::UpsertSnapshotSchedule { schedule, audit } => {
            apply_upsert_snapshot_schedule(tx, meta, schedule, audit)
        }
        ControllerCommand::UpdateFeatureGate { gate, audit } => {
            apply_update_feature_gate(tx, meta, gate, audit)
        }
        ControllerCommand::UpsertExternalAuth { config, audit } => {
            apply_upsert_external_auth(tx, meta, config, audit)
        }
        ControllerCommand::RotateScimToken {
            token_hash,
            token_masked,
            updated_at_ms,
            audit,
        } => apply_rotate_scim_token(tx, meta, token_hash, token_masked, updated_at_ms, audit),
        ControllerCommand::CreateBranch { req, now_ms, audit } => {
            apply_create_branch(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::MergeBranch { req, now_ms, audit } => {
            apply_merge_branch(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteBranch { req, audit } => apply_delete_branch(tx, meta, req, audit),
        ControllerCommand::CreateProjection { req, now_ms, audit } => {
            apply_create_projection(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteProjection { req, audit } => {
            apply_delete_projection(tx, meta, req, audit)
        }
        ControllerCommand::UpsertAutoRagPolicy { req, now_ms, audit } => {
            apply_upsert_autorag_policy(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteAutoRagPolicy { policy_id, audit } => {
            apply_delete_autorag_policy(tx, meta, policy_id, audit)
        }
        ControllerCommand::RecordAutoRagStatus {
            stats,
            upsert_dlq,
            audit,
        } => apply_record_autorag_status(tx, meta, stats, upsert_dlq, audit),
        ControllerCommand::ReplayAutoRagDlq {
            policy_id,
            entry_id,
            limit,
            now_ms,
            audit,
        } => apply_replay_autorag_dlq(tx, meta, policy_id, entry_id, limit, now_ms, audit),
        cmd @ (ControllerCommand::UpsertShieldPolicy { .. }
        | ControllerCommand::SealWormSnapshot { .. }
        | ControllerCommand::DeleteWormSnapshot { .. }
        | ControllerCommand::RestoreWormSnapshot { .. }
        | ControllerCommand::QuarantinePrincipal { .. }
        | ControllerCommand::UnquarantinePrincipal { .. }) => apply_shield_command(tx, meta, cmd),
        ControllerCommand::SetScrubIops { config, audit } => {
            apply_set_scrub_iops(tx, meta, config, audit)
        }
        ControllerCommand::SetRebalanceThrottle { config, audit } => {
            apply_set_rebalance_throttle(tx, meta, config, audit)
        }
    }
}
