//! Read-only planning and drift detection with bounded concurrent `describe`.

use crate::engine::digest::canonical_json_digest;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, PlanError};
use crate::engine::graph::ResourceGraph;
use crate::engine::state::{DeploymentRecord, StackStatePort, StackTarget};
use crate::engine::types::{
    Change, ChangeAction, ChangeReason, DeletionPolicy, Digest, DriftReport, FieldDiff, Live,
    PLAN_FORMAT_V1, PhysicalId, Plan, PlanOptions, ReplaceStrategy, ResourceAddr, ResourceNode,
};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use std::collections::BTreeMap;

/// Internal planning output carrying live IDs and diffs so `apply` avoids duplicate `describe` calls.
pub(crate) struct EvaluatedPlan {
    pub(crate) plan: Plan,
    pub(crate) observed_ids: BTreeMap<ResourceAddr, PhysicalId>,
    pub(crate) diffs: BTreeMap<ResourceAddr, FieldDiff>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanDigestInput<'a> {
    base_generation: u64,
    changes: &'a [Change],
    spec_digest: &'a Digest,
}

/// Computes a deterministic reconcile [`Plan`] without mutating drivers or state.
pub async fn plan<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
) -> Result<Plan, EngineError> {
    let record = state.load(target).await?;
    let evaluated = plan_with_record(graph, &record, drivers, opts.concurrency).await?;
    Ok(evaluated.plan)
}

/// Detects drift by running [`plan`] and reporting every non-`NoOp` change as drift.
pub async fn drift<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
) -> Result<DriftReport, EngineError> {
    let plan = plan(target, graph, state, drivers, opts).await?;
    let drifted: Vec<Change> = plan
        .changes
        .iter()
        .filter(|c| c.action != ChangeAction::NoOp)
        .cloned()
        .collect();
    let has_drift = !drifted.is_empty() || plan.has_errors();
    Ok(DriftReport {
        plan,
        drifted,
        has_drift,
    })
}

/// Core planner operating against an already-loaded [`DeploymentRecord`].
pub(crate) async fn plan_with_record(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
) -> Result<EvaluatedPlan, EngineError> {
    // Fail closed up front if any required driver is unregistered.
    for node in graph.nodes().values() {
        drivers.get(node.addr.kind)?;
    }
    for (addr, item) in &record.inventory {
        if !graph.nodes().contains_key(addr) && item.deletion == DeletionPolicy::Delete {
            drivers.get(addr.kind)?;
        }
    }

    let bound = concurrency.max(1);
    let pending_by_addr: BTreeMap<&ResourceAddr, &crate::engine::state::Pending> =
        record.pending.iter().map(|p| (&p.addr, p)).collect();

    // Describe all graph nodes with bounded parallelism.
    let node_list: Vec<&ResourceNode> = graph.nodes().values().collect();
    let described: Vec<Result<(&ResourceNode, Live), EngineError>> =
        stream::iter(0..node_list.len())
            .map(|idx| {
                let node = node_list[idx];
                let inv_id = record.inventory.get(&node.addr).map(|i| &i.id);
                let pending_id = pending_by_addr
                    .get(&node.addr)
                    .and_then(|p| p.replacement_new_id());
                let known_id = pending_id.or(inv_id);
                describe_one_node(node, known_id, drivers)
            })
            .buffer_unordered(bound)
            .collect()
            .await;

    let mut changes: Vec<Change> = Vec::with_capacity(graph.len() + record.inventory.len());
    let mut errors: Vec<PlanError> = Vec::new();
    let mut observed_ids: BTreeMap<ResourceAddr, PhysicalId> = BTreeMap::new();
    let mut diffs: BTreeMap<ResourceAddr, FieldDiff> = BTreeMap::new();

    for entry in described {
        let (node, live) = entry?;
        let driver = drivers.get(node.addr.kind)?;
        let inv = record.inventory.get(&node.addr);
        let pending = pending_by_addr.get(&node.addr).copied();

        match live {
            Live::Absent => {
                let reason = if inv.is_some() {
                    ChangeReason::DriftedDeleted
                } else {
                    ChangeReason::Missing
                };
                changes.push(Change {
                    addr: node.addr.clone(),
                    physical: node.physical.clone(),
                    action: ChangeAction::Create,
                    fields: Vec::new(),
                    reason,
                });
            }
            Live::Present { id, observed, .. } => {
                observed_ids.insert(node.addr.clone(), id.clone());
                let is_owned = inv.is_some() || pending.is_some_and(|p| p.implies_ownership());

                if !is_owned {
                    if node.adopt {
                        let diff = normalize_diff(driver.diff(node, &observed));
                        if diff.has_immutable() && node.addr.kind.is_data_kind() {
                            errors.push(PlanError::ImmutableChange {
                                addr: node.addr.clone(),
                                fields: diff.immutable_paths(),
                            });
                        } else {
                            changes.push(Change {
                                addr: node.addr.clone(),
                                physical: node.physical.clone(),
                                action: ChangeAction::Adopt,
                                fields: diff.changes.clone(),
                                reason: ChangeReason::Adopted,
                            });
                            diffs.insert(node.addr.clone(), diff);
                        }
                    } else {
                        errors.push(PlanError::NotOwned {
                            addr: node.addr.clone(),
                            physical: node.physical.clone(),
                            existing_id: id,
                        });
                    }
                    continue;
                }

                let diff = normalize_diff(driver.diff(node, &observed));
                if diff.is_empty() {
                    changes.push(Change {
                        addr: node.addr.clone(),
                        physical: node.physical.clone(),
                        action: ChangeAction::NoOp,
                        fields: Vec::new(),
                        reason: ChangeReason::InSync,
                    });
                } else if diff.has_immutable() {
                    if node.addr.kind.is_data_kind() {
                        errors.push(PlanError::ImmutableChange {
                            addr: node.addr.clone(),
                            fields: diff.immutable_paths(),
                        });
                    } else {
                        if driver.replace_strategy() == ReplaceStrategy::DeleteBeforeCreate {
                            for dep_addr in graph.transitive_dependents(&node.addr) {
                                if dep_addr.kind.is_data_kind()
                                    && (record.inventory.contains_key(&dep_addr)
                                        || observed_ids.contains_key(&dep_addr))
                                {
                                    errors.push(PlanError::DataDependentDetach {
                                        addr: node.addr.clone(),
                                        dependent: dep_addr,
                                    });
                                }
                            }
                        }
                        changes.push(Change {
                            addr: node.addr.clone(),
                            physical: node.physical.clone(),
                            action: ChangeAction::Replace,
                            fields: diff.changes.clone(),
                            reason: ChangeReason::ImmutableFieldChanged,
                        });
                        diffs.insert(node.addr.clone(), diff);
                    }
                } else {
                    changes.push(Change {
                        addr: node.addr.clone(),
                        physical: node.physical.clone(),
                        action: ChangeAction::Update,
                        fields: diff.changes.clone(),
                        reason: ChangeReason::FieldChanged,
                    });
                    diffs.insert(node.addr.clone(), diff);
                }
            }
        }
    }

    // Inventory items absent from the desired graph become Delete or Orphan.
    for (addr, item) in &record.inventory {
        if graph.nodes().contains_key(addr) {
            continue;
        }
        let (action, reason) = match item.deletion {
            DeletionPolicy::Delete => (ChangeAction::Delete, ChangeReason::Pruned),
            DeletionPolicy::Retain => (ChangeAction::Orphan, ChangeReason::Retained),
        };
        changes.push(Change {
            addr: addr.clone(),
            physical: item.physical.clone(),
            action,
            fields: Vec::new(),
            reason,
        });
    }

    // Canonical deterministic ordering invariant to concurrent completion order.
    changes.sort_by(|a, b| a.addr.cmp(&b.addr));
    errors.sort_by(|a, b| {
        a.addr()
            .cmp(b.addr())
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });

    let plan_digest = canonical_json_digest(&PlanDigestInput {
        base_generation: record.generation,
        changes: &changes,
        spec_digest: graph.spec_digest(),
    })?;

    Ok(EvaluatedPlan {
        plan: Plan {
            format: PLAN_FORMAT_V1.to_owned(),
            base_generation: record.generation,
            spec_digest: graph.spec_digest().clone(),
            plan_digest,
            changes,
            errors,
        },
        observed_ids,
        diffs,
    })
}

fn normalize_diff(mut diff: FieldDiff) -> FieldDiff {
    diff.changes.sort_by(|a, b| a.path.cmp(&b.path));
    diff
}

async fn describe_one_node<'a>(
    node: &'a ResourceNode,
    known_id: Option<&'a PhysicalId>,
    drivers: &'a DriverRegistry,
) -> Result<(&'a ResourceNode, Live), EngineError> {
    let driver = drivers.get(node.addr.kind)?;
    let live = driver
        .describe(node, known_id)
        .await
        .map_err(|source| EngineError::Driver {
            addr: node.addr.clone(),
            source,
        })?;
    Ok((node, live))
}
