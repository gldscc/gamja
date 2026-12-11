//! Read-only planning, pending-aware validation and drift detection.

use crate::engine::digest::canonical_json_digest;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{DriverError, EngineError, GraphError, PlanError};
use crate::engine::graph::{
    PhysicalKey, ResourceGraph, dependent_closure, old_dependency_edges, reverse_edges,
    reverse_waves,
};
use crate::engine::resume::project_pending;
use crate::engine::state::{
    DeploymentRecord, InventoryItem, JournalEntry, StackStatePort, StackTarget,
};
use crate::engine::types::{
    Change, ChangeAction, ChangeReason, DeletionPolicy, DependencyBinding, Digest, DriftReport,
    FieldDiff, Live, PLAN_FORMAT_V1, PhysicalId, Plan, PlanOptions, ReplaceStrategy, ResourceAddr,
    ResourceNode,
};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct EvaluatedPlan {
    pub(crate) plan: Plan,
    pub(crate) record: DeploymentRecord,
    pub(crate) recovery: Vec<JournalEntry>,
    pub(crate) existing: BTreeMap<ResourceAddr, InventoryItem>,
    pub(crate) diffs: BTreeMap<ResourceAddr, FieldDiff>,
    pub(crate) detach: Vec<Vec<Cleanup>>,
    pub(crate) cleanup: Vec<Vec<Cleanup>>,
}

pub(crate) struct Cleanup {
    pub(crate) addr: ResourceAddr,
    pub(crate) item: InventoryItem,
    /// None denotes an old physical identity, not the current logical inventory item.
    pub(crate) prune: Option<ChangeAction>,
}

type CleanupDigestKey<'a> = (&'a ResourceAddr, &'a PhysicalId, Option<ChangeAction>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanDigestInput<'a> {
    original: &'a DeploymentRecord,
    recovered: &'a DeploymentRecord,
    observations: Vec<(&'a ResourceAddr, &'a Live)>,
    changes: &'a [Change],
    errors: &'a [PlanError],
    detach: &'a [Vec<ResourceAddr>],
    detach_tasks: Vec<Vec<CleanupDigestKey<'a>>>,
    cleanup_tasks: Vec<Vec<CleanupDigestKey<'a>>>,
    spec_digest: &'a Digest,
}

/// Computes a deterministic reconcile plan without mutating drivers or state.
pub async fn plan<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
) -> Result<Plan, EngineError> {
    let record = state.load(target).await?;
    Ok(plan_with_record(graph, &record, drivers, opts.concurrency)
        .await?
        .plan)
}

pub async fn drift<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
) -> Result<DriftReport, EngineError> {
    let plan = plan(target, graph, state, drivers, opts).await?;
    let drifted = plan
        .changes
        .iter()
        .filter(|c| c.action != ChangeAction::NoOp)
        .cloned()
        .collect();
    let has_drift = plan.has_changes() || plan.has_errors();
    Ok(DriftReport {
        plan,
        drifted,
        has_drift,
    })
}

pub(crate) async fn plan_with_record(
    graph: &ResourceGraph,
    original: &DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
) -> Result<EvaluatedPlan, EngineError> {
    let recovery = project_pending(original, drivers).await?;
    let record = recovery.record;
    let mut errors = Vec::new();
    let mut observations = BTreeMap::new();
    let mut existing = record.inventory.clone();

    // Collect every observation before computing dependency constraints. Retained inventory-only
    // nodes require no driver, so their recorded dependencies are conservatively preserved.
    let mut probes: Vec<(ResourceNode, Option<InventoryItem>, bool)> = graph
        .nodes()
        .values()
        .map(|node| {
            (
                node.clone(),
                record.inventory.get(&node.addr).cloned(),
                true,
            )
        })
        .collect();
    for (addr, item) in &record.inventory {
        if !graph.nodes().contains_key(addr) && item.deletion == DeletionPolicy::Delete {
            probes.push((item.probe(addr.clone()), Some(item.clone()), false));
        }
    }
    let described = stream::iter(probes)
        .map(|(node, item, desired)| async move {
            let live = observe(&node, item.as_ref(), desired, drivers).await?;
            Ok::<_, EngineError>((node, item, live, desired))
        })
        .buffer_unordered(concurrency.max(1))
        .collect::<Vec<_>>()
        .await;
    for result in described {
        let (node, item, mut live, desired) = result?;
        live.normalize_bindings();
        if let Live::Present { id, bindings, .. } = &mut live {
            let owned = item.as_ref().filter(|i| i.id == *id);
            let mut metadata = owned.cloned().unwrap_or_else(|| InventoryItem {
                id: id.clone(),
                digest: Digest::default(),
                physical: node.physical.clone(),
                deletion: node.deletion,
                // Unowned live candidates must derive old detach edges strictly from observed
                // live bindings, never from future desired dependencies.
                deps: Vec::new(),
                bindings: Vec::new(),
            });
            metadata.bindings = bindings.clone();
            existing.insert(node.addr.clone(), metadata);
            if desired && owned.is_none() && !node.adopt {
                errors.push(PlanError::NotOwned {
                    addr: node.addr.clone(),
                    physical: node.physical.clone(),
                    existing_id: id.clone(),
                });
            }
            // A rename must not overwrite a separately existing resource at the incoming name.
            if desired
                && let Some(old) = owned
                && old.physical != node.physical
                && let Live::Present { id: other, .. } = drivers
                    .get(node.addr.kind)?
                    .describe(&node, None)
                    .await
                    .map_err(|source| EngineError::Driver {
                        addr: node.addr.clone(),
                        source,
                    })?
                && other != *id
            {
                errors.push(PlanError::NotOwned {
                    addr: node.addr.clone(),
                    physical: node.physical.clone(),
                    existing_id: other,
                });
            }
        } else if desired {
            existing.remove(&node.addr);
        }
        observations.insert(node.addr, live);
    }

    validate_unique_ownership(graph, &record, &existing, &mut errors);
    let (mut changes, diffs) = classify(
        graph,
        &record,
        &existing,
        &observations,
        drivers,
        &mut errors,
    )?;
    for (addr, item) in &record.inventory {
        if !graph.nodes().contains_key(addr) {
            let (action, reason) = match item.deletion {
                DeletionPolicy::Delete => (ChangeAction::Delete, ChangeReason::Pruned),
                DeletionPolicy::Retain => (ChangeAction::Orphan, ChangeReason::Retained),
            };
            changes.insert(
                addr.clone(),
                Change {
                    addr: addr.clone(),
                    physical: item.physical.clone(),
                    action,
                    reason,
                    fields: Vec::new(),
                },
            );
        }
    }
    // Retained inventory-only nodes can affect replacement or retirement safety if their live
    // bindings drifted back to a retiring or replaced physical ID. Verify them live before
    // computing detach/cleanup safety; fail closed if their live state cannot be established.
    let verify_retained = !record.retiring.is_empty()
        || changes
            .values()
            .any(|change| change.action == ChangeAction::Replace);
    if verify_retained {
        let retained_probes: Vec<_> = record
            .inventory
            .iter()
            .filter(|(addr, item)| {
                !graph.nodes().contains_key(*addr) && item.deletion == DeletionPolicy::Retain
            })
            .map(|(addr, item)| (item.probe(addr.clone()), item.clone()))
            .collect();
        let retained_described = stream::iter(retained_probes)
            .map(|(node, item)| async move {
                let live = observe(&node, Some(&item), false, drivers).await?;
                Ok::<_, EngineError>((node.addr, live))
            })
            .buffer_unordered(concurrency.max(1))
            .collect::<Vec<_>>()
            .await;
        for result in retained_described {
            let (addr, mut live) = result?;
            live.normalize_bindings();
            match &live {
                Live::Present { bindings, .. } => {
                    if let Some(entry) = existing.get_mut(&addr) {
                        entry.bindings = bindings.clone();
                    }
                }
                Live::Absent => {
                    if let Some(entry) = existing.get_mut(&addr) {
                        entry.bindings.clear();
                    }
                }
            }
            observations.insert(addr, live);
        }
    }
    let old_edges = old_dependency_edges(&existing, &record.retiring, &observations);
    let detach_waves = validate_detach(
        graph,
        &record,
        &existing,
        &old_edges,
        &mut changes,
        drivers,
        &mut errors,
    )?;
    let cleanup = cleanup_waves(
        &record,
        &existing,
        &changes,
        &detach_waves,
        drivers,
        &mut errors,
    )?;
    let detach: Vec<Vec<ResourceAddr>> = detach_waves
        .iter()
        .map(|wave| {
            wave.iter()
                .map(|task| task.addr.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .collect();
    let changes: Vec<_> = changes.into_values().collect();
    errors.sort_by(|a, b| {
        a.addr()
            .cmp(b.addr())
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });
    errors.dedup();
    fn digest_keys(waves: &[Vec<Cleanup>]) -> Vec<Vec<CleanupDigestKey<'_>>> {
        waves
            .iter()
            .map(|wave| {
                wave.iter()
                    .map(|task| (&task.addr, &task.item.id, task.prune))
                    .collect()
            })
            .collect()
    }
    let plan_digest = canonical_json_digest(&PlanDigestInput {
        original,
        recovered: &record,
        observations: observations.iter().collect(),
        changes: &changes,
        errors: &errors,
        detach: &detach,
        detach_tasks: digest_keys(&detach_waves),
        cleanup_tasks: digest_keys(&cleanup),
        spec_digest: graph.spec_digest(),
    })?;
    let plan = Plan {
        format: PLAN_FORMAT_V1.to_owned(),
        base_generation: record.generation,
        spec_digest: graph.spec_digest().clone(),
        plan_digest,
        changes,
        errors,
        detach,
        retire: record.retiring.clone(),
        recovery_entries: recovery.entries.len(),
    };
    Ok(EvaluatedPlan {
        plan,
        record,
        recovery: recovery.entries,
        existing,
        diffs,
        detach: detach_waves,
        cleanup,
    })
}

async fn observe(
    node: &ResourceNode,
    item: Option<&InventoryItem>,
    desired: bool,
    drivers: &DriverRegistry,
) -> Result<Live, EngineError> {
    let driver = drivers.get(node.addr.kind)?;
    let describe = |id| async move {
        driver
            .describe(node, id)
            .await
            .map_err(|source| EngineError::Driver {
                addr: node.addr.clone(),
                source,
            })
    };
    if let Some(item) = item {
        match describe(Some(&item.id)).await? {
            Live::Present { id, .. } if id != item.id => {
                return Err(EngineError::Driver {
                    addr: node.addr.clone(),
                    source: DriverError::failed("exact identity lookup returned a different ID"),
                });
            }
            live @ Live::Present { .. } => return Ok(live),
            Live::Absent if !desired => return Ok(Live::Absent),
            Live::Absent => {}
        }
    }
    describe(None).await
}

fn validate_unique_ownership(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    errors: &mut Vec<PlanError>,
) {
    fn claim<K: Ord>(
        claims: &mut BTreeMap<K, ResourceAddr>,
        key: K,
        addr: &ResourceAddr,
        errors: &mut Vec<PlanError>,
    ) {
        if let Some(other) = claims.get(&key) {
            if other != addr {
                errors.push(PlanError::PhysicalConflict {
                    addr: addr.clone(),
                    other: other.clone(),
                });
            }
        } else {
            claims.insert(key, addr.clone());
        }
    }
    let mut ids = BTreeMap::new();
    let mut names = BTreeMap::new();
    for (addr, item) in record
        .inventory
        .iter()
        .chain(existing)
        .chain(record.retiring.iter().map(|r| (&r.addr, &r.old)))
    {
        claim(&mut ids, (addr.kind, item.id.clone()), addr, errors);
        claim(&mut names, (addr.kind, item.physical.clone()), addr, errors);
    }
    for node in graph.nodes().values() {
        claim(
            &mut names,
            (node.addr.kind, node.physical.clone()),
            &node.addr,
            errors,
        );
    }
}

type Changes = BTreeMap<ResourceAddr, Change>;
type Diffs = BTreeMap<ResourceAddr, FieldDiff>;

fn classify(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    observations: &BTreeMap<ResourceAddr, Live>,
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<(Changes, Diffs), EngineError> {
    let mut changes = Changes::new();
    let mut diffs = Diffs::new();
    let mut changing_ids = BTreeSet::new();
    for level in graph.levels() {
        for addr in level {
            let node = &graph.nodes()[addr];
            let driver = drivers.get(addr.kind)?;
            let inv = record.inventory.get(addr);
            let (action, reason, diff) = match &observations[addr] {
                Live::Absent => (
                    ChangeAction::Create,
                    if inv.is_some() {
                        ChangeReason::DriftedDeleted
                    } else {
                        ChangeReason::Missing
                    },
                    FieldDiff::empty(),
                ),
                Live::Present {
                    id,
                    observed,
                    bindings,
                    ..
                } => {
                    let diff = FieldDiff::from_changes(driver.diff(node, observed).changes);
                    let owned = inv.is_some_and(|i| i.id == *id);
                    let physical_changed = owned && existing[addr].physical != node.physical;
                    let expected_bindings: Vec<_> = node
                        .deps
                        .iter()
                        .filter_map(|dep| {
                            existing.get(dep).map(|item| DependencyBinding {
                                addr: dep.clone(),
                                id: item.id.clone(),
                            })
                        })
                        .collect();
                    let binding_changed = *bindings != expected_bindings
                        || node.deps.iter().any(|d| changing_ids.contains(d));
                    let immutable_binding =
                        binding_changed && driver.binding_change_requires_replacement(node);
                    if diff.has_immutable() || physical_changed || immutable_binding {
                        if addr.kind.is_data_kind() {
                            let mut fields = diff.immutable_paths();
                            if physical_changed {
                                fields.push("/physical".to_owned());
                            }
                            if immutable_binding {
                                fields.push("/dependencies".to_owned());
                            }
                            errors.push(PlanError::ImmutableChange {
                                addr: addr.clone(),
                                fields,
                            });
                        }
                        (
                            ChangeAction::Replace,
                            ChangeReason::ImmutableFieldChanged,
                            diff,
                        )
                    } else if !owned {
                        (ChangeAction::Adopt, ChangeReason::Adopted, diff)
                    } else if binding_changed {
                        (ChangeAction::Update, ChangeReason::DependencyChanged, diff)
                    } else if diff.is_empty() {
                        (ChangeAction::NoOp, ChangeReason::InSync, diff)
                    } else {
                        (ChangeAction::Update, ChangeReason::FieldChanged, diff)
                    }
                }
            };
            if matches!(action, ChangeAction::Create | ChangeAction::Replace) {
                changing_ids.insert(addr.clone());
            }
            changes.insert(
                addr.clone(),
                Change {
                    addr: addr.clone(),
                    physical: node.physical.clone(),
                    action,
                    reason,
                    fields: diff.changes.clone(),
                },
            );
            diffs.insert(addr.clone(), diff);
        }
    }
    Ok((changes, diffs))
}

fn validate_detach(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    old_edges: &BTreeMap<PhysicalKey, BTreeSet<PhysicalKey>>,
    changes: &mut Changes,
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<Vec<Vec<Cleanup>>, EngineError> {
    let mut owners = BTreeMap::<PhysicalKey, Cleanup>::new();
    for retirement in &record.retiring {
        owners.insert(
            (retirement.addr.kind, retirement.old.id.clone()),
            Cleanup {
                addr: retirement.addr.clone(),
                item: retirement.old.clone(),
                prune: None,
            },
        );
    }
    for (addr, item) in existing {
        let key = (addr.kind, item.id.clone());
        if old_edges.contains_key(&key) {
            owners.insert(
                key,
                Cleanup {
                    addr: addr.clone(),
                    item: item.clone(),
                    prune: Some(ChangeAction::Delete),
                },
            );
        }
    }

    let reverse = reverse_edges(old_edges);
    let mut to_detach = BTreeSet::<PhysicalKey>::new();
    for change in changes
        .values()
        .filter(|c| c.action == ChangeAction::Replace)
    {
        let root = &change.addr;
        if drivers.get(root.kind)?.replace_strategy() != ReplaceStrategy::DeleteBeforeCreate {
            continue;
        }
        let Some(root_item) = existing.get(root) else {
            continue;
        };
        let root_key = (root.kind, root_item.id.clone());
        for dependent_key in
            dependent_closure(&root_key, |key| reverse.get(key).into_iter().flatten())
        {
            let Some(task) = owners.get(&dependent_key) else {
                continue;
            };
            if task.addr.kind.is_data_kind() {
                errors.push(PlanError::DataDependentDetach {
                    addr: root.clone(),
                    dependent: task.addr.clone(),
                });
            } else if task.prune.is_some()
                && (task.item.deletion == DeletionPolicy::Retain
                    || graph
                        .node(&task.addr)
                        .is_some_and(|node| node.deletion == DeletionPolicy::Retain))
            {
                errors.push(PlanError::RetainedDependentDetach {
                    addr: root.clone(),
                    dependent: task.addr.clone(),
                });
            } else {
                to_detach.insert(dependent_key);
            }
        }
    }

    for key in &to_detach {
        if let Some(task) = owners.get(key)
            && task.prune.is_some()
            && graph.nodes().contains_key(&task.addr)
            && let Some(change) = changes.get_mut(&task.addr)
        {
            change.action = ChangeAction::Replace;
            change.reason = ChangeReason::DependencyChanged;
        }
    }

    // Validate both old detach (including eligible retiring identities) and cleanup ordering
    // before any writes.
    let selected: BTreeMap<_, _> = old_edges
        .iter()
        .filter(|(key, _)| to_detach.contains(*key))
        .map(|(key, deps)| (key.clone(), deps.clone()))
        .collect();
    let waves = reverse_waves(&selected).ok_or_else(|| {
        let cycle_addrs = selected
            .keys()
            .filter_map(|key| owners.get(key).map(|task| task.addr.clone()))
            .collect();
        EngineError::Graph(GraphError::Cycle(cycle_addrs))
    })?;
    Ok(waves
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .filter_map(|key| owners.remove(&key))
                .collect()
        })
        .collect())
}

fn cleanup_waves(
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    changes: &Changes,
    detach: &[Vec<Cleanup>],
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<Vec<Vec<Cleanup>>, EngineError> {
    let detached_keys: BTreeSet<PhysicalKey> = detach
        .iter()
        .flatten()
        .map(|task| (task.addr.kind, task.item.id.clone()))
        .collect();
    // Physical (kind, ID) keys allow a current pruned resource and one or more old
    // replaced resources at the same logical address to participate in one ordering.
    let mut tasks = BTreeMap::new();
    for retirement in &record.retiring {
        let key = (retirement.addr.kind, retirement.old.id.clone());
        if detached_keys.contains(&key) {
            continue;
        }
        tasks.insert(
            key,
            Cleanup {
                addr: retirement.addr.clone(),
                item: retirement.old.clone(),
                prune: None,
            },
        );
    }
    for change in changes.values() {
        let prune = match change.action {
            ChangeAction::Delete | ChangeAction::Orphan => Some(change.action),
            ChangeAction::Replace
                if drivers.get(change.addr.kind)?.replace_strategy()
                    == ReplaceStrategy::CreateBeforeDelete =>
            {
                None
            }
            _ => continue,
        };
        if let Some(item) = existing.get(&change.addr) {
            let key = (change.addr.kind, item.id.clone());
            if detached_keys.contains(&key) {
                continue;
            }
            tasks.insert(
                key,
                Cleanup {
                    addr: change.addr.clone(),
                    item: item.clone(),
                    prune,
                },
            );
        }
    }
    let edges: BTreeMap<_, BTreeSet<_>> = tasks
        .iter()
        .map(|(key, task)| {
            let deps = task
                .item
                .bindings
                .iter()
                .map(|b| (b.addr.kind, b.id.clone()))
                .collect();
            (key.clone(), deps)
        })
        .collect();
    let reverse = reverse_edges(&edges);
    // Only retained resources which still refer to a retiring physical identity
    // (possibly through other cleanup tasks) prevent replacement cleanup. A
    // dependent already rebound to its successor can safely be orphaned.
    for (key, task) in tasks.iter().filter(|(_, task)| task.prune.is_none()) {
        for dependent in dependent_closure(key, |id| reverse.get(id).into_iter().flatten()) {
            if let Some(retained) = tasks.get(&dependent)
                && retained.prune == Some(ChangeAction::Orphan)
            {
                errors.push(PlanError::RetainedDependentDetach {
                    addr: task.addr.clone(),
                    dependent: retained.addr.clone(),
                });
            }
        }
    }
    if reverse_waves(&edges).is_none() {
        return Err(EngineError::Graph(GraphError::Cycle(
            tasks.values().map(|t| t.addr.clone()).collect(),
        )));
    }
    // Execute all live deletes and retirements before orphaning retained inventory entries
    // so a failed delete never removes a retained dependent's inventory record prematurely.
    let delete_edges: BTreeMap<_, _> = edges
        .into_iter()
        .filter(|(key, _)| tasks[key].prune != Some(ChangeAction::Orphan))
        .collect();
    let mut waves: Vec<Vec<Cleanup>> = reverse_waves(&delete_edges)
        .ok_or_else(|| {
            EngineError::Graph(GraphError::Cycle(
                tasks.values().map(|t| t.addr.clone()).collect(),
            ))
        })?
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .filter_map(|key| tasks.remove(&key))
                .collect()
        })
        .collect();
    let orphans: Vec<Cleanup> = tasks.into_values().collect();
    if !orphans.is_empty() {
        waves.push(orphans);
    }
    Ok(waves)
}
