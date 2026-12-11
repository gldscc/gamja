//! Crash-resume resolution of unresolved `Pending` journal entries before new mutations.

use crate::engine::driver::{Driver, DriverRegistry};
use crate::engine::error::EngineError;
use crate::engine::graph::ResourceGraph;
use crate::engine::state::{
    DeploymentRecord, InventoryItem, JournalEntry, Lease, Pending, PendingOp, StackStatePort,
    StackTarget,
};
use crate::engine::types::{Live, PhysicalId, ReplaceStrategy, ResourceNode};
use serde_json::Value;
use std::sync::Arc;

/// Resolves every [`Pending`] entry recorded by an interrupted apply via `describe` before
/// planning or applying any new mutations.
///
/// Returns the number of pending entries resolved.
pub(crate) async fn resolve_pending<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    lease: Lease,
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    state: &S,
    drivers: &DriverRegistry,
) -> Result<usize, EngineError> {
    if record.pending.is_empty() {
        return Ok(0);
    }

    let mut pending_entries = record.pending.clone();
    pending_entries.sort_by(|a, b| a.addr.cmp(&b.addr));

    let mut resolved = 0usize;
    for entry in &pending_entries {
        resolve_one(target, &lease, graph, record, entry, state, drivers).await?;
        resolved += 1;
    }

    Ok(resolved)
}

async fn resolve_one<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    lease: &Lease,
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    pending: &Pending,
    state: &S,
    drivers: &DriverRegistry,
) -> Result<(), EngineError> {
    let driver = drivers.get(pending.addr.kind)?;
    let probe = graph
        .node(&pending.addr)
        .cloned()
        .unwrap_or_else(|| ResourceNode {
            addr: pending.addr.clone(),
            physical: pending.physical.clone(),
            desired: Value::Null,
            desired_digest: pending.desired_digest.clone(),
            deps: pending.deps.clone(),
            deletion: pending.deletion,
            adopt: false,
        });
    let existing = record.inventory.get(&pending.addr);

    match &pending.op {
        PendingOp::Create | PendingOp::Adopt => {
            let live = driver
                .describe(&probe, existing.map(|i| &i.id))
                .await
                .map_err(|source| EngineError::Driver {
                    addr: pending.addr.clone(),
                    source,
                })?;
            match live {
                Live::Present { id, .. } => {
                    state
                        .journal(
                            target,
                            lease,
                            JournalEntry::Committed {
                                addr: pending.addr.clone(),
                                id,
                                digest: pending.desired_digest.clone(),
                                physical: pending.physical.clone(),
                                deletion: pending.deletion,
                                deps: pending.deps.clone(),
                            },
                        )
                        .await?;
                }
                Live::Absent => {
                    state
                        .journal(
                            target,
                            lease,
                            JournalEntry::Removed {
                                addr: pending.addr.clone(),
                            },
                        )
                        .await?;
                }
            }
        }
        PendingOp::Update => {
            let live = driver
                .describe(&probe, existing.map(|i| &i.id))
                .await
                .map_err(|source| EngineError::Driver {
                    addr: pending.addr.clone(),
                    source,
                })?;
            match live {
                Live::Present { id, observed, .. } => {
                    let committed_digest = if graph.node(&pending.addr).is_some()
                        && driver.diff(&probe, &observed).is_empty()
                    {
                        pending.desired_digest.clone()
                    } else {
                        existing.map(|i| i.digest.clone()).unwrap_or_default()
                    };
                    state
                        .journal(
                            target,
                            lease,
                            JournalEntry::Committed {
                                addr: pending.addr.clone(),
                                id,
                                digest: committed_digest,
                                physical: pending.physical.clone(),
                                deletion: pending.deletion,
                                deps: pending.deps.clone(),
                            },
                        )
                        .await?;
                }
                Live::Absent => {
                    state
                        .journal(
                            target,
                            lease,
                            JournalEntry::Removed {
                                addr: pending.addr.clone(),
                            },
                        )
                        .await?;
                }
            }
        }
        PendingOp::Replace {
            old_id,
            new_id,
            strategy,
        } => {
            let ctx = ReplaceResumeCtx {
                target,
                lease,
                probe: &probe,
                existing,
                pending,
                old_id,
                new_id: new_id.as_ref(),
                strategy: *strategy,
            };
            resolve_replace_inner(&ctx, state, driver).await?;
        }
        PendingOp::Delete { id } => {
            let live =
                driver
                    .describe(&probe, Some(id))
                    .await
                    .map_err(|source| EngineError::Driver {
                        addr: pending.addr.clone(),
                        source,
                    })?;
            match live {
                Live::Absent => {
                    state
                        .journal(
                            target,
                            lease,
                            JournalEntry::Removed {
                                addr: pending.addr.clone(),
                            },
                        )
                        .await?;
                }
                Live::Present { id: live_id, .. } => {
                    let prev_digest = existing.map(|i| i.digest.clone()).unwrap_or_default();
                    let prev_deletion = existing.map_or(pending.deletion, |i| i.deletion);
                    let prev_deps =
                        existing.map_or_else(|| pending.deps.clone(), |i| i.deps.clone());
                    state
                        .journal(
                            target,
                            lease,
                            JournalEntry::Committed {
                                addr: pending.addr.clone(),
                                id: live_id,
                                digest: prev_digest,
                                physical: pending.physical.clone(),
                                deletion: prev_deletion,
                                deps: prev_deps,
                            },
                        )
                        .await?;
                }
            }
        }
        PendingOp::Orphan => {
            state
                .journal(
                    target,
                    lease,
                    JournalEntry::Removed {
                        addr: pending.addr.clone(),
                    },
                )
                .await?;
        }
    }

    Ok(())
}

struct ReplaceResumeCtx<'a> {
    target: &'a StackTarget,
    lease: &'a Lease,
    probe: &'a ResourceNode,
    existing: Option<&'a InventoryItem>,
    pending: &'a Pending,
    old_id: &'a PhysicalId,
    new_id: Option<&'a PhysicalId>,
    strategy: ReplaceStrategy,
}

async fn resolve_replace_inner<S: StackStatePort + ?Sized>(
    ctx: &ReplaceResumeCtx<'_>,
    state: &S,
    driver: &Arc<dyn Driver>,
) -> Result<(), EngineError> {
    // 1. If a replacement ID was already recorded (CreateBeforeDelete after create), verify it.
    if let Some(nid) = ctx.new_id {
        let live = driver
            .describe(ctx.probe, Some(nid))
            .await
            .map_err(|source| EngineError::Driver {
                addr: ctx.pending.addr.clone(),
                source,
            })?;
        if let Live::Present { id, .. } = live {
            if id != *ctx.old_id {
                driver
                    .delete(ctx.old_id)
                    .await
                    .map_err(|source| EngineError::Driver {
                        addr: ctx.pending.addr.clone(),
                        source,
                    })?;
            }
            state
                .journal(
                    ctx.target,
                    ctx.lease,
                    JournalEntry::Committed {
                        addr: ctx.pending.addr.clone(),
                        id,
                        digest: ctx.pending.desired_digest.clone(),
                        physical: ctx.pending.physical.clone(),
                        deletion: ctx.pending.deletion,
                        deps: ctx.pending.deps.clone(),
                    },
                )
                .await?;
            return Ok(());
        }
    }

    // 2. For CreateBeforeDelete, check whether a replacement was created right before crashing.
    if ctx.strategy == ReplaceStrategy::CreateBeforeDelete {
        let by_name =
            driver
                .describe(ctx.probe, None)
                .await
                .map_err(|source| EngineError::Driver {
                    addr: ctx.pending.addr.clone(),
                    source,
                })?;
        if let Live::Present { id, observed, .. } = by_name
            && (id != *ctx.old_id || driver.diff(ctx.probe, &observed).is_empty())
        {
            if id != *ctx.old_id {
                driver
                    .delete(ctx.old_id)
                    .await
                    .map_err(|source| EngineError::Driver {
                        addr: ctx.pending.addr.clone(),
                        source,
                    })?;
            }
            state
                .journal(
                    ctx.target,
                    ctx.lease,
                    JournalEntry::Committed {
                        addr: ctx.pending.addr.clone(),
                        id,
                        digest: ctx.pending.desired_digest.clone(),
                        physical: ctx.pending.physical.clone(),
                        deletion: ctx.pending.deletion,
                        deps: ctx.pending.deps.clone(),
                    },
                )
                .await?;
            return Ok(());
        }
    }

    // 3. Otherwise inspect the old resource: if still present, restore ownership so re-plan retries;
    //    if absent (DeleteBeforeCreate completed delete), remove so re-plan creates the replacement.
    let old_live = driver
        .describe(ctx.probe, Some(ctx.old_id))
        .await
        .map_err(|source| EngineError::Driver {
            addr: ctx.pending.addr.clone(),
            source,
        })?;
    match old_live {
        Live::Present { id, .. } => {
            let prev_digest = ctx.existing.map(|i| i.digest.clone()).unwrap_or_default();
            state
                .journal(
                    ctx.target,
                    ctx.lease,
                    JournalEntry::Committed {
                        addr: ctx.pending.addr.clone(),
                        id,
                        digest: prev_digest,
                        physical: ctx.pending.physical.clone(),
                        deletion: ctx.pending.deletion,
                        deps: ctx.pending.deps.clone(),
                    },
                )
                .await?;
        }
        Live::Absent => {
            state
                .journal(
                    ctx.target,
                    ctx.lease,
                    JournalEntry::Removed {
                        addr: ctx.pending.addr.clone(),
                    },
                )
                .await?;
        }
    }
    Ok(())
}
