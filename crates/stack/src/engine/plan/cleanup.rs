//! Detach dependency-closure validation and reverse-ordered cleanup wave scheduling.

use super::classify::Changes;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, GraphError, PlanError};
use crate::engine::graph::{
    PhysicalKey, ResourceGraph, dependent_closure, reverse_edges, reverse_waves,
};
use crate::engine::state::{DeploymentRecord, InventoryItem};
use crate::engine::types::{
    ChangeAction, ChangeReason, DeletionPolicy, ReplaceStrategy, ResourceAddr,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Cleanup {
    pub(crate) addr: ResourceAddr,
    pub(crate) item: InventoryItem,
    /// None denotes an old physical identity, not the current logical inventory item.
    pub(crate) prune: Option<ChangeAction>,
}

/// Validates and schedules the reverse-dependency detach waves required before any
/// `DeleteBeforeCreate` replacement begins.
pub(super) fn validate_detach(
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

/// Validates and schedules post-apply cleanup waves (retirements, pruned deletes,
/// `CreateBeforeDelete` old identities, and trailing `Orphan` inventory removals).
pub(super) fn cleanup_waves(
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
