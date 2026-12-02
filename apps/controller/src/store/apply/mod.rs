mod agents;
mod autopilot;
pub(in crate::store) mod autorag;
pub(in crate::store) mod branches;
mod cluster;
pub(in crate::store) mod ops;
mod pki;
pub(in crate::store) mod projections;
pub(in crate::store) mod shield;
mod tables;

use self::{
    agents::{apply_commit_failover_update, apply_upsert_agent},
    autopilot::{
        apply_admin_audit_and_state, apply_advance_cluster_epoch, apply_record_promotion_audit,
        apply_set_agents_state, apply_upsert_placement_policy,
    },
    autorag::apply_autorag_command,
    branches::apply_branches_command,
    cluster::{apply_create_placement, apply_register_owner, apply_upsert_replica_group},
    ops::apply_ops_command,
    pki::apply_pki_command,
    projections::apply_projections_command,
    shield::apply_shield_command,
    tables::apply_tables_command,
};
use super::{
    COMMAND_MUTATION_TAG, StoreInner,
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

impl ApplyOutcome {
    pub(super) fn rejected(
        kind: RejectedKind,
        message: impl Into<String>,
    ) -> (Self, SnapshotDelta) {
        (
            Self::Rejected {
                kind,
                message: message.into(),
            },
            SnapshotDelta::default(),
        )
    }

    pub(super) fn invalid_arg(message: impl Into<String>) -> (Self, SnapshotDelta) {
        Self::rejected(RejectedKind::InvalidArgument, message)
    }

    pub(super) fn from_model_error(err: Error) -> (Self, SnapshotDelta) {
        let rejection = ApplyRejection::from_model_error(err);
        Self::rejected(rejection.kind, rejection.message)
    }
}

pub(super) struct ApplyRejection {
    pub(super) kind: RejectedKind,
    pub(super) message: String,
}

impl ApplyRejection {
    pub(super) fn new(kind: RejectedKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(super) fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::InvalidArgument, message)
    }

    pub(super) fn invalid(err: impl std::fmt::Display) -> Self {
        Self::invalid_arg(err.to_string())
    }

    pub(super) fn not_found(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::NotFound, message)
    }

    pub(super) fn conflict(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::Conflict, message)
    }

    pub(super) fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::Unauthorized, message)
    }

    pub(super) fn resource_exhausted(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::ResourceExhausted, message)
    }

    pub(super) fn from_model_error(err: Error) -> Self {
        match err {
            Error::NotFound => Self::not_found("not found"),
            Error::Unauthorized => Self::unauthorized("unauthorized"),
            Error::Conflict(msg) => Self::conflict(msg),
            Error::ResourceExhausted(msg) => Self::resource_exhausted(msg),
            other => Self::invalid_arg(other.to_string()),
        }
    }
}

pub(super) enum ApplyError {
    Fatal(Error),
    Rejected(ApplyRejection),
}

impl From<Error> for ApplyError {
    fn from(err: Error) -> Self {
        Self::Fatal(err)
    }
}

impl From<ApplyRejection> for ApplyError {
    fn from(rej: ApplyRejection) -> Self {
        Self::Rejected(rej)
    }
}

pub(super) type ApplyResult<T = (ApplyOutcome, SnapshotDelta)> = std::result::Result<T, ApplyError>;

fn finish_apply(res: ApplyResult) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match res {
        Ok(ok) => Ok(ok),
        Err(ApplyError::Fatal(err)) => Err(err),
        Err(ApplyError::Rejected(rej)) => Ok(ApplyOutcome::rejected(rej.kind, rej.message)),
    }
}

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
        return Ok(ApplyOutcome::rejected(kind, message));
    }

    match cmd.domain() {
        CommandDomain::Control => apply_control_command(tx, meta, cmd),
        CommandDomain::Pki => finish_apply(apply_pki_command(tx, meta, cmd)),
        CommandDomain::Topology => finish_apply(apply_topology_command(tx, meta, cmd)),
        CommandDomain::Tables => finish_apply(apply_tables_command(tx, meta, cmd)),
        CommandDomain::Ops => finish_apply(apply_ops_command(tx, meta, cmd)),
        CommandDomain::Branches => finish_apply(apply_branches_command(tx, meta, cmd)),
        CommandDomain::Projections => finish_apply(apply_projections_command(tx, meta, cmd)),
        CommandDomain::AutoRag => finish_apply(apply_autorag_command(tx, meta, cmd)),
        CommandDomain::Shield => finish_apply(apply_shield_command(tx, meta, cmd)),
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
        _ => Ok(ApplyOutcome::invalid_arg("unexpected non-control command")),
    }
}

fn apply_topology_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    match cmd {
        ControllerCommand::UpsertAgent { record } => apply_upsert_agent(tx, meta, record),
        ControllerCommand::UpsertReplicaGroup { record } => {
            apply_upsert_replica_group(tx, meta, *record)
        }
        ControllerCommand::RegisterOwner { owner, audit } => {
            apply_register_owner(tx, meta, *owner, *audit)
        }
        ControllerCommand::CreatePlacement { placement, audit } => {
            apply_create_placement(tx, meta, *placement, *audit)
        }
        ControllerCommand::AdminAuditAndState {
            audit,
            agent_state_update,
            group_update,
        } => apply_admin_audit_and_state(
            tx,
            meta,
            *audit,
            agent_state_update,
            group_update.map(|g| *g),
        ),
        ControllerCommand::CommitFailoverUpdate {
            group_update,
            agent_updates,
            audit,
        } => apply_commit_failover_update(
            tx,
            meta,
            group_update.map(|g| *g),
            agent_updates,
            audit.map(|a| *a),
        ),
        ControllerCommand::AdvanceClusterEpoch(cmd) => apply_advance_cluster_epoch(
            tx,
            meta,
            cmd.failed_agents,
            cmd.reason,
            cmd.now_ms,
            cmd.audit,
        ),
        ControllerCommand::RecordPromotionAudit(cmd) => apply_record_promotion_audit(
            tx,
            meta,
            cmd.epoch,
            cmd.promotions,
            cmd.reported_at_ms,
            cmd.audit,
        ),
        ControllerCommand::UpsertPlacementPolicy { policy, audit } => {
            apply_upsert_placement_policy(tx, meta, *policy, *audit)
        }
        ControllerCommand::SetAgentsState { updates, audit } => {
            apply_set_agents_state(tx, meta, updates, audit.map(|a| *a))
        }
        _ => Err(ApplyRejection::invalid_arg("unexpected non-topology command").into()),
    }
}
