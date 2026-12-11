//! Per-node execution helpers for `apply` (create, update, adopt, replace, prune).

use crate::engine::driver::DriverRegistry;
use crate::engine::error::EngineError;
use crate::engine::state::{
    InventoryItem, JournalEntry, Lease, Pending, PendingOp, StackStatePort, StackTarget,
};
use crate::engine::types::{
    AppliedChange, ChangeAction, FailedChange, FieldDiff, PhysicalId, ReplaceStrategy,
    ResourceAddr, ResourceNode,
};
use parking_lot::Mutex;

/// Deferred old-resource deletion for a `CreateBeforeDelete` replacement, executed after
/// all dependent levels finish updating.
pub(crate) struct DeferredOldDelete {
    pub(crate) addr: ResourceAddr,
    pub(crate) old_id: PhysicalId,
    pub(crate) new_id: PhysicalId,
    pub(crate) node: ResourceNode,
}

/// Internal per-task result from a single resource mutation.
pub(crate) struct TaskSuccess {
    pub(crate) applied: Option<AppliedChange>,
    pub(crate) deferred_delete: Option<DeferredOldDelete>,
    pub(crate) metadata_synced: bool,
}

/// Shared execution references passed into per-node apply tasks.
pub(crate) struct ExecContext<'a, S: StackStatePort + ?Sized> {
    pub(crate) target: &'a StackTarget,
    pub(crate) state: &'a S,
    pub(crate) drivers: &'a DriverRegistry,
    pub(crate) lease_slot: &'a Mutex<Lease>,
}

impl<S: StackStatePort + ?Sized> Clone for ExecContext<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: StackStatePort + ?Sized> Copy for ExecContext<'_, S> {}

impl<'a, S: StackStatePort + ?Sized> ExecContext<'a, S> {
    pub(crate) fn current_lease(&self) -> Lease {
        self.lease_slot.lock().clone()
    }
}

/// Inputs for executing a single graph node action in Phase 1.
pub(crate) struct NodeExecInput<'a, S: StackStatePort + ?Sized> {
    pub(crate) ctx: ExecContext<'a, S>,
    pub(crate) node: &'a ResourceNode,
    pub(crate) action: ChangeAction,
    pub(crate) existing_id: Option<PhysicalId>,
    pub(crate) diff: FieldDiff,
    pub(crate) inv_item: Option<InventoryItem>,
}

fn pending_for_node(node: &ResourceNode, op: PendingOp) -> Pending {
    Pending {
        addr: node.addr.clone(),
        op,
        physical: node.physical.clone(),
        desired_digest: node.desired_digest.clone(),
        deletion: node.deletion,
        deps: node.deps.clone(),
    }
}

fn committed_for_node(node: &ResourceNode, id: PhysicalId) -> JournalEntry {
    JournalEntry::Committed {
        addr: node.addr.clone(),
        id,
        digest: node.desired_digest.clone(),
        physical: node.physical.clone(),
        deletion: node.deletion,
        deps: node.deps.clone(),
    }
}

pub(crate) async fn execute_node_change<S: StackStatePort + ?Sized>(
    input: NodeExecInput<'_, S>,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let NodeExecInput {
        ctx,
        node,
        action,
        existing_id,
        diff,
        inv_item,
    } = input;

    match action {
        ChangeAction::NoOp => execute_noop(ctx, node, inv_item).await,
        ChangeAction::Create => execute_create(ctx, node).await,
        ChangeAction::Update => execute_update(ctx, node, existing_id, &diff).await,
        ChangeAction::Adopt => execute_adopt(ctx, node, existing_id, &diff).await,
        ChangeAction::Replace => execute_replace(ctx, node, existing_id).await,
        ChangeAction::Delete | ChangeAction::Orphan => Ok(Ok(TaskSuccess {
            applied: None,
            deferred_delete: None,
            metadata_synced: false,
        })),
    }
}

async fn execute_noop<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    node: &ResourceNode,
    inv_item: Option<InventoryItem>,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let needs_meta_sync = inv_item.as_ref().is_some_and(|inv| {
        inv.deletion != node.deletion
            || inv.deps != node.deps
            || inv.physical != node.physical
            || inv.digest != node.desired_digest
    });
    if needs_meta_sync && let Some(inv) = inv_item {
        let lease = ctx.current_lease();
        ctx.state
            .journal(ctx.target, &lease, committed_for_node(node, inv.id))
            .await?;
        return Ok(Ok(TaskSuccess {
            applied: None,
            deferred_delete: None,
            metadata_synced: true,
        }));
    }
    Ok(Ok(TaskSuccess {
        applied: None,
        deferred_delete: None,
        metadata_synced: false,
    }))
}

async fn execute_create<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    node: &ResourceNode,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let driver = ctx.drivers.get(node.addr.kind)?;
    let lease = ctx.current_lease();
    ctx.state
        .journal(
            ctx.target,
            &lease,
            JournalEntry::Pending(pending_for_node(node, PendingOp::Create)),
        )
        .await?;

    let id = match driver.create(node).await {
        Ok(id) => id,
        Err(err) => {
            return Ok(Err(FailedChange {
                addr: node.addr.clone(),
                error: err.to_string(),
            }));
        }
    };

    let lease = ctx.current_lease();
    ctx.state
        .journal(ctx.target, &lease, committed_for_node(node, id.clone()))
        .await?;

    Ok(Ok(TaskSuccess {
        applied: Some(AppliedChange {
            addr: node.addr.clone(),
            action: ChangeAction::Create,
            id: Some(id),
        }),
        deferred_delete: None,
        metadata_synced: false,
    }))
}

async fn execute_update<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    node: &ResourceNode,
    existing_id: Option<PhysicalId>,
    diff: &FieldDiff,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let driver = ctx.drivers.get(node.addr.kind)?;
    let Some(id) = existing_id else {
        return Ok(Err(FailedChange {
            addr: node.addr.clone(),
            error: "missing physical id for update".to_owned(),
        }));
    };
    let lease = ctx.current_lease();
    ctx.state
        .journal(
            ctx.target,
            &lease,
            JournalEntry::Pending(pending_for_node(node, PendingOp::Update)),
        )
        .await?;

    if let Err(err) = driver.update(node, &id, diff).await {
        return Ok(Err(FailedChange {
            addr: node.addr.clone(),
            error: err.to_string(),
        }));
    }

    let lease = ctx.current_lease();
    ctx.state
        .journal(ctx.target, &lease, committed_for_node(node, id.clone()))
        .await?;

    Ok(Ok(TaskSuccess {
        applied: Some(AppliedChange {
            addr: node.addr.clone(),
            action: ChangeAction::Update,
            id: Some(id),
        }),
        deferred_delete: None,
        metadata_synced: false,
    }))
}

async fn execute_adopt<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    node: &ResourceNode,
    existing_id: Option<PhysicalId>,
    diff: &FieldDiff,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let driver = ctx.drivers.get(node.addr.kind)?;
    let Some(id) = existing_id else {
        return Ok(Err(FailedChange {
            addr: node.addr.clone(),
            error: "missing physical id for adopt".to_owned(),
        }));
    };
    if diff.has_immutable() {
        return execute_replace(ctx, node, Some(id)).await;
    }

    let lease = ctx.current_lease();
    ctx.state
        .journal(
            ctx.target,
            &lease,
            JournalEntry::Pending(pending_for_node(node, PendingOp::Adopt)),
        )
        .await?;

    if !diff.is_empty()
        && let Err(err) = driver.update(node, &id, diff).await
    {
        return Ok(Err(FailedChange {
            addr: node.addr.clone(),
            error: err.to_string(),
        }));
    }

    let lease = ctx.current_lease();
    ctx.state
        .journal(ctx.target, &lease, committed_for_node(node, id.clone()))
        .await?;

    Ok(Ok(TaskSuccess {
        applied: Some(AppliedChange {
            addr: node.addr.clone(),
            action: ChangeAction::Adopt,
            id: Some(id),
        }),
        deferred_delete: None,
        metadata_synced: false,
    }))
}

async fn execute_replace<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    node: &ResourceNode,
    existing_id: Option<PhysicalId>,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let driver = ctx.drivers.get(node.addr.kind)?;
    let Some(old_id) = existing_id else {
        return Ok(Err(FailedChange {
            addr: node.addr.clone(),
            error: "missing physical id for replace".to_owned(),
        }));
    };
    let strategy = driver.replace_strategy();
    match strategy {
        ReplaceStrategy::CreateBeforeDelete => {
            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Pending(pending_for_node(
                        node,
                        PendingOp::Replace {
                            old_id: old_id.clone(),
                            new_id: None,
                            strategy,
                        },
                    )),
                )
                .await?;

            let new_id = match driver.create(node).await {
                Ok(id) => id,
                Err(err) => {
                    return Ok(Err(FailedChange {
                        addr: node.addr.clone(),
                        error: err.to_string(),
                    }));
                }
            };

            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Pending(pending_for_node(
                        node,
                        PendingOp::Replace {
                            old_id: old_id.clone(),
                            new_id: Some(new_id.clone()),
                            strategy,
                        },
                    )),
                )
                .await?;

            Ok(Ok(TaskSuccess {
                applied: Some(AppliedChange {
                    addr: node.addr.clone(),
                    action: ChangeAction::Replace,
                    id: Some(new_id.clone()),
                }),
                deferred_delete: Some(DeferredOldDelete {
                    addr: node.addr.clone(),
                    old_id,
                    new_id,
                    node: node.clone(),
                }),
                metadata_synced: false,
            }))
        }
        ReplaceStrategy::DeleteBeforeCreate => {
            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Pending(pending_for_node(
                        node,
                        PendingOp::Replace {
                            old_id: old_id.clone(),
                            new_id: None,
                            strategy,
                        },
                    )),
                )
                .await?;

            if let Err(err) = driver.delete(&old_id).await {
                return Ok(Err(FailedChange {
                    addr: node.addr.clone(),
                    error: err.to_string(),
                }));
            }

            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Removed {
                        addr: node.addr.clone(),
                    },
                )
                .await?;
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Pending(pending_for_node(node, PendingOp::Create)),
                )
                .await?;

            let new_id = match driver.create(node).await {
                Ok(id) => id,
                Err(err) => {
                    return Ok(Err(FailedChange {
                        addr: node.addr.clone(),
                        error: err.to_string(),
                    }));
                }
            };

            let lease = ctx.current_lease();
            ctx.state
                .journal(ctx.target, &lease, committed_for_node(node, new_id.clone()))
                .await?;

            Ok(Ok(TaskSuccess {
                applied: Some(AppliedChange {
                    addr: node.addr.clone(),
                    action: ChangeAction::Replace,
                    id: Some(new_id),
                }),
                deferred_delete: None,
                metadata_synced: false,
            }))
        }
    }
}

pub(crate) async fn execute_prune_item<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    addr: ResourceAddr,
    action: ChangeAction,
    item: InventoryItem,
) -> Result<Result<AppliedChange, FailedChange>, EngineError> {
    match action {
        ChangeAction::Delete => {
            let driver = ctx.drivers.get(addr.kind)?;
            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Pending(Pending {
                        addr: addr.clone(),
                        op: PendingOp::Delete {
                            id: item.id.clone(),
                        },
                        physical: item.physical.clone(),
                        desired_digest: item.digest.clone(),
                        deletion: item.deletion,
                        deps: item.deps.clone(),
                    }),
                )
                .await?;

            if let Err(err) = driver.delete(&item.id).await {
                return Ok(Err(FailedChange {
                    addr,
                    error: err.to_string(),
                }));
            }

            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Removed { addr: addr.clone() },
                )
                .await?;

            Ok(Ok(AppliedChange {
                addr,
                action: ChangeAction::Delete,
                id: Some(item.id),
            }))
        }
        ChangeAction::Orphan => {
            let lease = ctx.current_lease();
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Pending(Pending {
                        addr: addr.clone(),
                        op: PendingOp::Orphan,
                        physical: item.physical.clone(),
                        desired_digest: item.digest.clone(),
                        deletion: item.deletion,
                        deps: item.deps.clone(),
                    }),
                )
                .await?;
            ctx.state
                .journal(
                    ctx.target,
                    &lease,
                    JournalEntry::Removed { addr: addr.clone() },
                )
                .await?;

            Ok(Ok(AppliedChange {
                addr,
                action: ChangeAction::Orphan,
                id: Some(item.id),
            }))
        }
        other => Ok(Ok(AppliedChange {
            addr,
            action: other,
            id: Some(item.id),
        })),
    }
}
