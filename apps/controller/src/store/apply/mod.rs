mod agents;
mod autopilot;
pub(in crate::store) mod autorag;
pub(in crate::store) mod branches;
mod cluster;
mod dedup;
mod events;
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
    dedup::apply_deduplicated_command,
    ops::apply_ops_command,
    pki::apply_pki_command,
    projections::apply_projections_command,
    shield::apply_shield_command,
    tables::apply_tables_command,
};
use super::{
    COMMAND_CODEC, COMMAND_MUTATION_TAG, StoreInner,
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
}

pub(super) enum ApplyError {
    Fatal(Error),
    Rejected(ApplyRejection),
}

impl ApplyError {
    /// Single classifier for a domain error raised while applying a command.
    ///
    /// Rejectable kinds (see [`RejectedKind::from_error_kind`]) become a
    /// deterministic `Rejected` outcome that carries the error's message
    /// (`"not found"` / `"unauthorized"` for the fieldless kinds). Infrastructure
    /// kinds (`Corruption`, `OutcomeUnknown`, `Io`, `Backend`) are `Fatal`: the
    /// apply transaction is dropped and the entry is retried, exactly like a
    /// `?` on a KV call, so a local storage fault is never committed as a
    /// replicated user-facing rejection.
    pub(super) fn classify(err: Error) -> Self {
        match RejectedKind::from_error_kind(err.kind()) {
            Some(kind) => {
                let message = err.message().map_or_else(|| err.to_string(), str::to_owned);
                Self::Rejected(ApplyRejection::new(kind, message))
            }
            None => Self::Fatal(err),
        }
    }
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

#[derive(Clone, Copy)]
pub(super) struct ApplyContext {
    pub(super) allow_loopback_hooks: bool,
    pub(super) max_dedup_entries: usize,
}

pub(super) fn apply_locked(
    db: &Database,
    snapshot: &ArcSwap<ControllerReadSnapshot>,
    outbox_tx: &tokio::sync::broadcast::Sender<OutboxEventRecord>,
    guard: &mut StoreInner,
    target_commit: u64,
) -> Result<Vec<(u64, ApplyOutcome)>> {
    let mut results = Vec::new();
    let ctx = ApplyContext {
        allow_loopback_hooks: guard.allow_loopback_hooks,
        max_dedup_entries: guard.max_dedup_entries,
    };
    if target_commit > guard.meta.committed_order {
        guard.meta.committed_order = target_commit;
    }
    while guard.meta.applied_order < target_commit {
        let next_order = guard.meta.applied_order + 1;
        let batch = guard.log.get(next_order).cloned().ok_or_else(|| {
            Error::Corruption(
                format!("missing committed batch at order {next_order} in catchup.log").into(),
            )
        })?;
        let entry = batch.entries.first().ok_or_else(|| {
            Error::Corruption("empty ReplicatedBatch in controller catchup.log".into())
        })?;
        if entry.mutation.as_slice() != COMMAND_MUTATION_TAG {
            return Err(Error::Corruption(
                "unexpected mutation tag in controller catchup.log".into(),
            ));
        }
        let cmd = COMMAND_CODEC.decode(&entry.payload)?;

        let tx = db.begin_write()?;
        let pre_apply_meta = guard.meta.clone();
        let mut next_meta = pre_apply_meta.clone();
        next_meta.committed_order = next_meta.committed_order.max(target_commit);
        next_meta.applied_order = next_order;
        next_meta.applied_term = batch.entry_term.0;

        let is_top_level_leaf = !matches!(
            cmd,
            ControllerCommand::Batch { .. } | ControllerCommand::Deduplicated(_)
        );
        let (outcome, delta) = apply_command_in_tx(&tx, &mut next_meta, cmd, ctx)?;
        let outbox_events = delta.ops.outbox_events.clone();
        if is_top_level_leaf && matches!(outcome, ApplyOutcome::Rejected { .. }) {
            // Structural rollback guarantee: discard any staged writes in `tx` and commit only
            // the advanced Raft applied cursor with unmodified state-machine metadata.
            drop(tx);
            let mut clean_meta = pre_apply_meta;
            clean_meta.committed_order = next_meta.committed_order;
            clean_meta.applied_order = next_order;
            clean_meta.applied_term = batch.entry_term.0;
            let meta_tx = db.begin_write()?;
            save_raft_meta(&meta_tx, &clean_meta)?;
            meta_tx.commit()?;
            next_meta = clean_meta;
        } else {
            save_raft_meta(&tx, &next_meta)?;
            tx.commit()?;
        }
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
    ctx: ApplyContext,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    // Batch sub-commands carry independent outcomes, so validate only leaf commands upfront.
    if !matches!(cmd, ControllerCommand::Batch { .. })
        && let Err((kind, message)) = cmd.validate_payload_with_loopback(ctx.allow_loopback_hooks)
    {
        return Ok(ApplyOutcome::rejected(kind, message));
    }

    let saved_meta = meta.clone();
    let (outcome, delta) = match cmd.domain() {
        CommandDomain::Control => apply_control_command(tx, meta, cmd, ctx),
        CommandDomain::Pki => finish_apply(apply_pki_command(tx, meta, cmd)),
        CommandDomain::Topology => finish_apply(apply_topology_command(tx, meta, cmd)),
        CommandDomain::Tables => finish_apply(apply_tables_command(tx, meta, cmd)),
        CommandDomain::Ops => {
            finish_apply(apply_ops_command(tx, meta, cmd, ctx.allow_loopback_hooks))
        }
        CommandDomain::Branches => finish_apply(apply_branches_command(tx, meta, cmd)),
        CommandDomain::Projections => finish_apply(apply_projections_command(tx, meta, cmd)),
        CommandDomain::AutoRag => finish_apply(apply_autorag_command(tx, meta, cmd)),
        CommandDomain::Shield => finish_apply(apply_shield_command(tx, meta, cmd)),
    }?;
    if matches!(outcome, ApplyOutcome::Rejected { .. }) {
        *meta = saved_meta;
        return Ok((outcome, SnapshotDelta::default()));
    }
    Ok((outcome, delta))
}

fn apply_control_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
    ctx: ApplyContext,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::Noop => Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        )),
        ControllerCommand::Deduplicated(dedup) => apply_deduplicated_command(tx, meta, *dedup, ctx),
        ControllerCommand::Batch { commands: cmds } => {
            let mut outcomes = Vec::with_capacity(cmds.len());
            let mut combined_delta = SnapshotDelta::default();
            for sub in cmds {
                let (outcome, sub_delta) = apply_command_in_tx(tx, meta, sub, ctx)?;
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

#[cfg(test)]
mod classify_tests {
    use super::*;
    use model::ErrorKind;

    #[test]
    fn rejected_kind_error_kind_table_round_trips() {
        for kind in RejectedKind::ALL {
            assert_eq!(RejectedKind::from_error_kind(kind.error_kind()), Some(kind));
        }
        let rejectable = ErrorKind::ALL
            .iter()
            .filter(|k| RejectedKind::from_error_kind(**k).is_some())
            .count();
        assert_eq!(rejectable, RejectedKind::ALL.len());
    }

    #[test]
    fn classify_rejects_domain_kinds_with_their_message() {
        let cases = [
            (Error::NotFound, RejectedKind::NotFound, "not found"),
            (
                Error::Unauthorized,
                RejectedKind::Unauthorized,
                "unauthorized",
            ),
            (Error::conflict("dup"), RejectedKind::Conflict, "dup"),
            (
                Error::InvalidArgument("bad".into()),
                RejectedKind::InvalidArgument,
                "bad",
            ),
            (
                Error::resource_exhausted("full"),
                RejectedKind::ResourceExhausted,
                "full",
            ),
        ];
        for (err, kind, message) in cases {
            match ApplyError::classify(err) {
                ApplyError::Rejected(rej) => {
                    assert_eq!(rej.kind, kind);
                    assert_eq!(rej.message, message);
                    let back = rej.kind.into_error(rej.message);
                    assert_eq!(back.kind(), kind.error_kind());
                }
                ApplyError::Fatal(err) => panic!("unexpected fatal {err}"),
            }
        }
    }

    #[test]
    fn classify_keeps_infrastructure_faults_fatal() {
        for err in [
            Error::corruption("torn"),
            Error::outcome_unknown("?"),
            Error::Io(std::io::Error::other("eio")),
            Error::backend_message("kv"),
        ] {
            let kind = err.kind();
            assert!(matches!(ApplyError::classify(err), ApplyError::Fatal(e) if e.kind() == kind));
        }
    }

    #[test]
    fn rejected_outcome_preserves_message_on_the_way_back() {
        let (outcome, _) = ApplyOutcome::invalid_arg("bad scope");
        assert!(matches!(
            outcome.into_result(),
            Err(Error::InvalidArgument(m)) if m == "bad scope"
        ));
    }
}
