//! Lease-fenced, DAG-ordered, crash-resumable reconcile `apply` execution.

use crate::engine::driver::DriverRegistry;
use crate::engine::error::EngineError;
use crate::engine::execute::{
    DeferredOldDelete, ExecContext, NodeExecInput, execute_node_change, execute_prune_item,
};
use crate::engine::graph::ResourceGraph;
use crate::engine::plan::plan_with_record;
use crate::engine::resume::resolve_pending;
use crate::engine::state::{
    DeploymentRecord, InventoryItem, JournalEntry, StackStatePort, StackTarget,
};
use crate::engine::types::{
    AppliedChange, ApplyOptions, ApplyReport, Change, ChangeAction, FailedChange, ReplaceStrategy,
    ResourceAddr,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Applies `graph` to `target` under an exclusive lease with background renewal, crash-resume
/// journal recovery, stale-plan fencing, level-by-level parallel creates/updates, replace
/// strategies, and reverse-topological pruning.
pub async fn apply<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &ApplyOptions,
) -> Result<ApplyReport, EngineError> {
    let initial_lease = state
        .acquire_lease(target, &opts.holder, opts.lease_ttl)
        .await?;
    let lease_slot = Mutex::new(initial_lease);
    let ctx = ExecContext {
        target,
        state,
        drivers,
        lease_slot: &lease_slot,
    };

    let renew_interval = opts.lease_renew_interval;
    let lease_ttl = opts.lease_ttl;

    let body = apply_under_lease(ctx, graph, opts);
    let renew = async {
        loop {
            tokio::time::sleep(renew_interval).await;
            let current = lease_slot.lock().clone();
            match state.renew_lease(target, &current, lease_ttl).await {
                Ok(updated) => {
                    *lease_slot.lock() = updated;
                }
                Err(err) => return EngineError::from(err),
            }
        }
    };

    let outcome = tokio::select! {
        biased;
        res = body => res,
        err = renew => Err(err),
    };

    // Always release the lease cleanly on normal return or error (never on task abort/crash).
    let final_lease = lease_slot.lock().clone();
    let _ = state.release_lease(target, &final_lease).await;

    outcome
}

async fn apply_under_lease<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    graph: &ResourceGraph,
    opts: &ApplyOptions,
) -> Result<ApplyReport, EngineError> {
    let concurrency = opts.concurrency.max(1);

    // 1. Load record and resolve any unresolved Pending entries from a crashed prior run.
    let mut record = ctx.state.load(ctx.target).await?;
    let resumed_pending = if !record.pending.is_empty() {
        let lease = ctx.current_lease();
        let count =
            resolve_pending(ctx.target, lease, graph, &record, ctx.state, ctx.drivers).await?;
        record = ctx.state.load(ctx.target).await?;
        count
    } else {
        0
    };

    // 2. Re-plan under the lease and check staleness / blocking errors before any mutation.
    let evaluated = plan_with_record(graph, &record, ctx.drivers, concurrency).await?;
    let plan = evaluated.plan;

    if let Some(expected) = &opts.expected_plan_digest
        && *expected != plan.plan_digest
    {
        return Err(EngineError::PlanStale {
            expected: expected.clone(),
            actual: plan.plan_digest,
        });
    }
    if !plan.errors.is_empty() {
        return Err(EngineError::PlanErrors(plan.errors));
    }

    let mut applied: Vec<AppliedChange> = Vec::new();
    let mut metadata_synced = false;
    let mut action_overrides: BTreeMap<ResourceAddr, ChangeAction> = BTreeMap::new();
    let mut already_deleted: BTreeSet<ResourceAddr> = BTreeSet::new();

    let change_map: BTreeMap<ResourceAddr, &Change> =
        plan.changes.iter().map(|c| (c.addr.clone(), c)).collect();

    // 3. Phase 0: detach live dependents of DeleteBeforeCreate replacements in reverse topo order.
    let detach_waves = compute_detach_waves(graph, &record, &plan.changes, ctx.drivers)?;
    for wave in detach_waves {
        if let Some(failed) =
            run_delete_wave(ctx, &wave, &record.inventory, concurrency, &mut applied).await?
        {
            return Ok(ApplyReport {
                generation: record.generation,
                plan_digest: plan.plan_digest,
                applied,
                failed: Some(failed),
                resumed_pending,
            });
        }
        for addr in wave {
            if graph.nodes().contains_key(&addr) {
                action_overrides.insert(addr, ChangeAction::Create);
            } else {
                already_deleted.insert(addr);
            }
        }
    }

    // 4. Phase 1: Creates, Updates, Adopts, and Replaces — level by level in parallel.
    let mut deferred_old_deletes: Vec<DeferredOldDelete> = Vec::new();
    for level in graph.levels() {
        let mut queue: VecDeque<&ResourceAddr> = level.iter().collect();
        let mut active = FuturesUnordered::new();
        let mut first_failure: Option<FailedChange> = None;

        while !queue.is_empty() || !active.is_empty() {
            while first_failure.is_none()
                && active.len() < concurrency
                && let Some(addr) = queue.pop_front()
            {
                let Some(node) = graph.node(addr) else {
                    continue;
                };
                let effective_action = action_overrides
                    .get(addr)
                    .copied()
                    .or_else(|| change_map.get(addr).map(|c| c.action))
                    .unwrap_or(ChangeAction::NoOp);
                let existing_id = evaluated
                    .observed_ids
                    .get(addr)
                    .or_else(|| record.inventory.get(addr).map(|i| &i.id))
                    .cloned();
                let diff = evaluated.diffs.get(addr).cloned().unwrap_or_default();
                let inv_item = record.inventory.get(addr).cloned();

                active.push(execute_node_change(NodeExecInput {
                    ctx,
                    node,
                    action: effective_action,
                    existing_id,
                    diff,
                    inv_item,
                }));
            }

            if let Some(result) = active.next().await {
                match result {
                    Ok(Ok(success)) => {
                        if let Some(ch) = success.applied {
                            applied.push(ch);
                        }
                        if let Some(def) = success.deferred_delete {
                            deferred_old_deletes.push(def);
                        }
                        metadata_synced |= success.metadata_synced;
                    }
                    Ok(Err(failed)) => {
                        if first_failure.is_none() {
                            first_failure = Some(failed);
                        }
                    }
                    Err(fatal) => return Err(fatal),
                }
            }
        }

        if let Some(failed) = first_failure {
            return Ok(ApplyReport {
                generation: record.generation,
                plan_digest: plan.plan_digest,
                applied,
                failed: Some(failed),
                resumed_pending,
            });
        }
    }

    // 5. Phase 1.5: Delete old resources for CreateBeforeDelete replacements after dependents updated.
    for def in deferred_old_deletes.into_iter().rev() {
        let driver = ctx.drivers.get(def.addr.kind)?;
        if let Err(err) = driver.delete(&def.old_id).await {
            return Ok(ApplyReport {
                generation: record.generation,
                plan_digest: plan.plan_digest,
                applied,
                failed: Some(FailedChange {
                    addr: def.addr,
                    error: err.to_string(),
                }),
                resumed_pending,
            });
        }
        let lease = ctx.current_lease();
        ctx.state
            .journal(
                ctx.target,
                &lease,
                JournalEntry::Committed {
                    addr: def.addr,
                    id: def.new_id,
                    digest: def.node.desired_digest,
                    physical: def.node.physical,
                    deletion: def.node.deletion,
                    deps: def.node.deps,
                },
            )
            .await?;
    }

    // 6. Phase 2: Prune deletes and orphans in reverse topological order.
    let prune_changes: BTreeMap<ResourceAddr, ChangeAction> = plan
        .changes
        .iter()
        .filter(|c| {
            matches!(c.action, ChangeAction::Delete | ChangeAction::Orphan)
                && !already_deleted.contains(&c.addr)
        })
        .map(|c| (c.addr.clone(), c.action))
        .collect();

    let prune_waves = compute_reverse_prune_waves(&prune_changes, &record.inventory);
    for wave in prune_waves {
        if let Some(failed) = run_prune_wave(
            ctx,
            wave,
            &prune_changes,
            &record.inventory,
            concurrency,
            &mut applied,
        )
        .await?
        {
            return Ok(ApplyReport {
                generation: record.generation,
                plan_digest: plan.plan_digest,
                applied,
                failed: Some(failed),
                resumed_pending,
            });
        }
    }

    // 7. Final commit: advance generation if anything changed or this is the first commit.
    let needs_commit = !applied.is_empty()
        || resumed_pending > 0
        || metadata_synced
        || record.generation == 0
        || record.spec_digest != *graph.spec_digest();

    let final_generation = if needs_commit {
        let lease = ctx.current_lease();
        let next_gen = record.generation.saturating_add(1);
        let committed = ctx
            .state
            .commit(ctx.target, &lease, next_gen, graph.spec_digest())
            .await?;
        committed.generation
    } else {
        record.generation
    };

    Ok(ApplyReport {
        generation: final_generation,
        plan_digest: plan.plan_digest,
        applied,
        failed: None,
        resumed_pending,
    })
}

async fn run_delete_wave<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    wave: &[ResourceAddr],
    inventory: &BTreeMap<ResourceAddr, InventoryItem>,
    concurrency: usize,
    applied: &mut Vec<AppliedChange>,
) -> Result<Option<FailedChange>, EngineError> {
    let delete_map: BTreeMap<ResourceAddr, ChangeAction> = wave
        .iter()
        .cloned()
        .map(|a| (a, ChangeAction::Delete))
        .collect();
    run_prune_wave(
        ctx,
        wave.to_vec(),
        &delete_map,
        inventory,
        concurrency,
        applied,
    )
    .await
}

async fn run_prune_wave<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    wave: Vec<ResourceAddr>,
    actions: &BTreeMap<ResourceAddr, ChangeAction>,
    inventory: &BTreeMap<ResourceAddr, InventoryItem>,
    concurrency: usize,
    applied: &mut Vec<AppliedChange>,
) -> Result<Option<FailedChange>, EngineError> {
    let mut queue: VecDeque<ResourceAddr> = wave.into_iter().collect();
    let mut active = FuturesUnordered::new();
    let mut first_failure: Option<FailedChange> = None;

    while !queue.is_empty() || !active.is_empty() {
        while first_failure.is_none()
            && active.len() < concurrency
            && let Some(addr) = queue.pop_front()
        {
            let action = actions.get(&addr).copied().unwrap_or(ChangeAction::Orphan);
            let Some(item) = inventory.get(&addr).cloned() else {
                continue;
            };
            active.push(execute_prune_item(ctx, addr, action, item));
        }

        if let Some(result) = active.next().await {
            match result {
                Ok(Ok(ch)) => applied.push(ch),
                Ok(Err(failed)) => {
                    if first_failure.is_none() {
                        first_failure = Some(failed);
                    }
                }
                Err(fatal) => return Err(fatal),
            }
        }
    }

    Ok(first_failure)
}

/// Computes reverse-topological detach waves for live dependents of `DeleteBeforeCreate` replacements.
fn compute_detach_waves(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    changes: &[Change],
    drivers: &DriverRegistry,
) -> Result<Vec<Vec<ResourceAddr>>, EngineError> {
    let mut to_detach: BTreeSet<ResourceAddr> = BTreeSet::new();

    for ch in changes {
        if ch.action != ChangeAction::Replace {
            continue;
        }
        let driver = drivers.get(ch.addr.kind)?;
        if driver.replace_strategy() != ReplaceStrategy::DeleteBeforeCreate {
            continue;
        }
        for dep_addr in graph.transitive_dependents(&ch.addr) {
            if record.inventory.contains_key(&dep_addr) {
                to_detach.insert(dep_addr);
            }
        }
        for (inv_addr, inv_item) in &record.inventory {
            if !graph.nodes().contains_key(inv_addr) && inv_item.deps.contains(&ch.addr) {
                to_detach.insert(inv_addr.clone());
            }
        }
    }

    if to_detach.is_empty() {
        return Ok(Vec::new());
    }

    let detach_map: BTreeMap<ResourceAddr, ChangeAction> = to_detach
        .into_iter()
        .map(|a| (a, ChangeAction::Delete))
        .collect();
    Ok(compute_reverse_prune_waves(&detach_map, &record.inventory))
}

/// Computes reverse topological waves over `prune_set` using stored `InventoryItem::deps`:
/// dependents are always deleted/orphaned in earlier waves than the resources they depended on.
fn compute_reverse_prune_waves(
    prune_set: &BTreeMap<ResourceAddr, ChangeAction>,
    inventory: &BTreeMap<ResourceAddr, InventoryItem>,
) -> Vec<Vec<ResourceAddr>> {
    if prune_set.is_empty() {
        return Vec::new();
    }

    let mut waiting_on_dependents: BTreeMap<ResourceAddr, usize> =
        prune_set.keys().map(|a| (a.clone(), 0)).collect();
    let mut deps_in_set: BTreeMap<ResourceAddr, Vec<ResourceAddr>> = BTreeMap::new();

    for addr in prune_set.keys() {
        let mut local_deps = Vec::new();
        if let Some(item) = inventory.get(addr) {
            for dep in &item.deps {
                if dep != addr && prune_set.contains_key(dep) {
                    local_deps.push(dep.clone());
                    if let Some(cnt) = waiting_on_dependents.get_mut(dep) {
                        *cnt += 1;
                    }
                }
            }
        }
        local_deps.sort();
        local_deps.dedup();
        deps_in_set.insert(addr.clone(), local_deps);
    }

    let mut current: BTreeSet<ResourceAddr> = waiting_on_dependents
        .iter()
        .filter(|&(_, &cnt)| cnt == 0)
        .map(|(a, _)| a.clone())
        .collect();
    let mut waves: Vec<Vec<ResourceAddr>> = Vec::new();
    let mut placed: BTreeSet<ResourceAddr> = BTreeSet::new();

    while !current.is_empty() {
        let wave: Vec<ResourceAddr> = current.iter().cloned().collect();
        let mut next: BTreeSet<ResourceAddr> = BTreeSet::new();
        for addr in &wave {
            placed.insert(addr.clone());
            if let Some(deps) = deps_in_set.get(addr) {
                for dep in deps {
                    if let Some(cnt) = waiting_on_dependents.get_mut(dep) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            next.insert(dep.clone());
                        }
                    }
                }
            }
        }
        waves.push(wave);
        current = next;
    }

    if placed.len() < prune_set.len() {
        let remaining: Vec<ResourceAddr> = prune_set
            .keys()
            .filter(|a| !placed.contains(*a))
            .cloned()
            .collect();
        waves.push(remaining);
    }

    waves
}
