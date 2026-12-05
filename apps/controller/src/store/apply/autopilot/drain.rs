//! Failover cluster-epoch advancement and promotion audit apply handlers.

use super::super::{ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, REPLICA_GROUPS_TABLE,
    apply::events::{ClusterEpochAdvancedPayload, PromotionRecordedPayload, encode_event_data},
    commands::{ApplyOutcome, RaftMeta},
    snapshot::SnapshotDelta,
};
use contracts::{
    agent::NodeState,
    events::{CloudEvent, EventSeverity},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole, quorum_size},
};
use std::collections::{BTreeMap, BTreeSet};
use transport::control::GroupPromotionResult;

pub(in crate::store::apply) fn apply_advance_cluster_epoch(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    failed_agents: Vec<ReplicaId>,
    reason: String,
    now_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    meta.cluster_epoch = meta.cluster_epoch.saturating_add(1);
    let min_term = AuthorityTerm(meta.cluster_epoch.max(1));
    let failed_set: BTreeSet<ReplicaId> = failed_agents.iter().copied().collect();

    // 1. Mark all newly failed agents Fenced in AGENTS in one pass, and build live unavailable set.
    let mut unavailable_set = BTreeSet::new();
    {
        let mut agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
        let all_agents = AGENTS_TABLE.scan(&agents_tbl)?;
        for mut rec in all_agents {
            if failed_set.contains(&rec.replica_id) {
                if rec.node_state != NodeState::Fenced || rec.role == ReplicaRole::Primary {
                    rec.node_state = NodeState::Fenced;
                    if rec.role != ReplicaRole::Standalone {
                        rec.role = ReplicaRole::Follower;
                    }
                    if let Some(st) = rec.last_status.as_mut() {
                        st.node_state = NodeState::Fenced;
                        st.role = rec.role;
                    }
                    AGENTS_TABLE.put_into(
                        &mut agents_tbl,
                        rec.replica_id.as_bytes().as_slice(),
                        &rec,
                    )?;
                    delta.topology.agents.push(rec.clone());
                }
                unavailable_set.insert(rec.replica_id);
            } else if matches!(rec.node_state, NodeState::Fenced | NodeState::Maintenance) {
                unavailable_set.insert(rec.replica_id);
            }
        }
    }
    delta.topology.unavailable_replicas = unavailable_set.iter().copied().collect();

    // 2. Scan ALL ReplicaGroupRecords in this single transaction, updating affected groups at min_term = E+1
    //    or marking sub-quorum groups fail-closed (0 serial probes, 1 Raft commit for 50+ groups).
    {
        let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
        let groups = REPLICA_GROUPS_TABLE.scan(&grp_tbl)?;
        for mut grp in groups {
            if grp.members.len() <= 1 {
                continue;
            }
            let quorum = quorum_size(grp.members.len());
            let surviving = grp
                .members
                .iter()
                .filter(|id| !unavailable_set.contains(id))
                .count();
            let leader_down = unavailable_set.contains(&grp.leader_replica);
            let mut changed = false;

            if surviving < quorum {
                if !grp.sub_quorum_fail_closed {
                    grp.sub_quorum_fail_closed = true;
                    changed = true;
                }
            } else if leader_down {
                if grp.term < min_term {
                    grp.term = min_term;
                    changed = true;
                }
                if grp.sub_quorum_fail_closed {
                    grp.sub_quorum_fail_closed = false;
                    changed = true;
                }
            } else if grp.sub_quorum_fail_closed {
                grp.sub_quorum_fail_closed = false;
                changed = true;
            }

            if changed {
                REPLICA_GROUPS_TABLE.put_into(
                    &mut grp_tbl,
                    grp.group_id.as_bytes().as_slice(),
                    &grp,
                )?;
                delta.topology.replica_groups.push(grp);
            }
        }
    }

    let failed_hex: Vec<String> = failed_agents.iter().map(|id| id.to_hex()).collect();
    let epoch_evt = CloudEvent::new(
        format!("epoch-{}-{now_ms}", meta.cluster_epoch),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.cluster.epoch_advanced",
        now_ms,
        format!("epoch-{}", meta.cluster_epoch),
        EventSeverity::Warning,
        encode_event_data(&ClusterEpochAdvancedPayload {
            epoch: meta.cluster_epoch,
            min_term: meta.cluster_epoch.max(1),
            failed_agents: failed_hex,
            reason: &reason,
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, epoch_evt, now_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(in crate::store::apply) fn apply_record_promotion_audit(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    epoch: u64,
    promotions: Vec<GroupPromotionResult>,
    reported_at_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    let _ = epoch;
    let mut delta = SnapshotDelta::default();
    let mut agent_roles: BTreeMap<ReplicaId, (ReplicaRole, AuthorityTerm, u64)> = BTreeMap::new();

    {
        let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
        for promo in promotions {
            let Some(mut grp) =
                REPLICA_GROUPS_TABLE.get_from(&grp_tbl, promo.group_id.as_bytes().as_slice())?
            else {
                continue;
            };
            if !grp.members.contains(&promo.new_leader) {
                continue;
            }
            if promo.term < grp.term {
                // Monotonic term guard: never regress term.
                continue;
            }
            let quorum = quorum_size(grp.members.len());
            if grp.members.len() > 1
                && !promo.surviving_members.is_empty()
                && promo.surviving_members.len() < quorum
            {
                // Sub-quorum promotion audit cannot override fail-closed quorum invariant.
                continue;
            }
            grp.leader_replica = promo.new_leader;
            grp.term = promo.term;
            grp.last_promotion_ms = reported_at_ms.max(grp.last_promotion_ms).max(1);
            grp.sub_quorum_fail_closed = false;
            REPLICA_GROUPS_TABLE.put_into(
                &mut grp_tbl,
                grp.group_id.as_bytes().as_slice(),
                &grp,
            )?;

            agent_roles.insert(
                promo.new_leader,
                (ReplicaRole::Primary, promo.term, promo.durable_order),
            );
            for &member in &grp.members {
                if member != promo.new_leader {
                    agent_roles.entry(member).or_insert((
                        ReplicaRole::Follower,
                        promo.term,
                        promo.durable_order,
                    ));
                }
            }
            delta.topology.replica_groups.push(grp);
        }
    }

    if !agent_roles.is_empty() {
        let mut agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
        for (replica_id, (role, term, ord)) in agent_roles {
            if let Some(mut rec) =
                AGENTS_TABLE.get_from(&agents_tbl, replica_id.as_bytes().as_slice())?
            {
                rec.role = role;
                if role == ReplicaRole::Primary {
                    rec.node_state = NodeState::Active;
                }
                if let Some(st) = rec.last_status.as_mut() {
                    st.role = role;
                    if role == ReplicaRole::Primary {
                        st.node_state = NodeState::Active;
                    }
                    st.last_term = st.last_term.max(term);
                    st.last_order = st.last_order.max(ord);
                    st.committed_order = st.committed_order.max(ord);
                    st.applied_order = st.applied_order.max(ord);
                    if let Some(repl) = st.replication.as_mut() {
                        repl.role = role;
                        repl.term = repl.term.max(term);
                    }
                }
                AGENTS_TABLE.put_into(&mut agents_tbl, replica_id.as_bytes().as_slice(), &rec)?;
                delta.topology.agents.push(rec);
            }
        }
    }

    let promo_evt = CloudEvent::new(
        format!("promo-{epoch}-{reported_at_ms}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.failover.promotion_recorded",
        reported_at_ms,
        format!("epoch-{epoch}"),
        EventSeverity::Info,
        encode_event_data(&PromotionRecordedPayload {
            epoch,
            promoted_groups: delta.topology.replica_groups.len(),
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, promo_evt, reported_at_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}
