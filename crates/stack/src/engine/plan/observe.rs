//! Read-only live resource observation, ownership checks, and retained-binding verification.

use crate::engine::driver::DriverRegistry;
use crate::engine::error::{DriverError, EngineError, PlanError};
use crate::engine::graph::ResourceGraph;
use crate::engine::state::{DeploymentRecord, InventoryItem};
use crate::engine::types::{DeletionPolicy, Digest, Live, ResourceAddr, ResourceNode};
use futures_util::stream::{self, StreamExt};
use std::collections::BTreeMap;

/// Observed live resource state reconciled against prior deployment inventory.
pub(super) struct ObservedState {
    pub(super) existing: BTreeMap<ResourceAddr, InventoryItem>,
    pub(super) observations: BTreeMap<ResourceAddr, Live>,
}

/// Probes desired graph nodes and deleted-policy pruned inventory items concurrently.
///
/// Retained inventory-only nodes require no driver here; their recorded dependencies are
/// conservatively preserved until [`verify_retained_bindings`] confirms them when needed.
pub(super) async fn observe_initial(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
    errors: &mut Vec<PlanError>,
) -> Result<ObservedState, EngineError> {
    let mut observations = BTreeMap::new();
    let mut existing = record.inventory.clone();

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

    Ok(ObservedState {
        existing,
        observations,
    })
}

/// Probes removed `Retain`-policy inventory items live before detach/cleanup safety checks.
///
/// Retained inventory-only nodes can affect replacement or retirement safety if their live
/// bindings drifted back to a retiring or replaced physical ID. Fails closed if live state
/// cannot be established.
pub(super) async fn verify_retained_bindings(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
    observed: &mut ObservedState,
) -> Result<(), EngineError> {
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
                if let Some(entry) = observed.existing.get_mut(&addr) {
                    entry.bindings = bindings.clone();
                }
            }
            Live::Absent => {
                if let Some(entry) = observed.existing.get_mut(&addr) {
                    entry.bindings.clear();
                }
            }
        }
        observed.observations.insert(addr, live);
    }
    Ok(())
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
