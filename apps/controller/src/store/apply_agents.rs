use super::{
    AGENTS, AUDIT_LOG, MAX_RECORDS, REPLICA_GROUPS,
    apply_ops::append_outbox_event_in_tx,
    commands::{AgentRoleUpdate, ApplyOutcome, RaftMeta, RejectedKind},
    decode_guard, encode,
    snapshot::SnapshotDelta,
};
use crate::audit::{AuditInput, append_audit_entry};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    replication::{AuthorityTerm, MAX_REPLICAS_PER_GROUP, ReplicaRole},
};
use model::{Error, Result};
use std::collections::HashSet;

pub(super) fn apply_upsert_agent(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut record: Box<AgentRecord>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut delta = SnapshotDelta::default();
    // Reconcile Tier 1 replica group registration & prevent stale-term Primary hijack.
    let group_id = record
        .last_status
        .as_ref()
        .and_then(|s| s.group_id)
        .filter(|_| record.role != ReplicaRole::Standalone);
    let reported_term = record
        .last_status
        .as_ref()
        .map_or(AuthorityTerm(1), |s| s.last_term);
    if let Some(gid) = group_id {
        let existing_group = {
            let grp_tbl = tx.open_table(REPLICA_GROUPS)?;
            grp_tbl
                .get(gid.as_bytes().as_slice())?
                .map(|g| {
                    serde_json::from_slice::<ReplicaGroupRecord>(g.value())
                        .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))
                })
                .transpose()?
        };
        match existing_group {
            Some(mut grp) => {
                let mut grp_changed = false;
                if !grp.members.contains(&record.replica_id)
                    && grp.members.len() < MAX_REPLICAS_PER_GROUP
                {
                    grp.members.push(record.replica_id);
                    grp.members.sort();
                    grp_changed = true;
                }
                if reported_term < grp.term {
                    // Returning stale-term Primary MUST NOT reclaim leadership in discovery;
                    // healthy surviving Followers at the previous term simply have not yet
                    // processed the incoming ClusterMapEpoch promotion.
                    if record.role == ReplicaRole::Primary {
                        record.role = ReplicaRole::Follower;
                        if let Some(st) = record.last_status.as_mut() {
                            st.role = ReplicaRole::Follower;
                        }
                        record.node_state = NodeState::Fenced;
                    }
                } else if reported_term == grp.term {
                    if record.role == ReplicaRole::Primary
                        && record.replica_id != grp.leader_replica
                    {
                        if grp.last_promotion_ms == 0 {
                            let cur_leader_is_follower = {
                                let agents_tbl = tx.open_table(AGENTS)?;
                                agents_tbl
                                    .get(grp.leader_replica.as_bytes().as_slice())?
                                    .and_then(|g| {
                                        serde_json::from_slice::<AgentRecord>(g.value()).ok()
                                    })
                                    .is_some_and(|a| a.role == ReplicaRole::Follower)
                            };
                            if cur_leader_is_follower {
                                grp.leader_replica = record.replica_id;
                                grp_changed = true;
                            } else {
                                record.role = ReplicaRole::Follower;
                            }
                        } else {
                            record.role = ReplicaRole::Follower;
                        }
                    }
                } else if record.role == ReplicaRole::Primary {
                    // Strictly higher term observed from a live Primary.
                    grp.term = reported_term;
                    grp.leader_replica = record.replica_id;
                    grp_changed = true;
                }
                if grp_changed {
                    let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
                    let grp_bytes = encode(&grp)?;
                    grp_tbl.insert(gid.as_bytes().as_slice(), grp_bytes.as_slice())?;
                    delta.topology.replica_groups.push(grp);
                }
            }
            None if record.role == ReplicaRole::Primary => {
                let init_term = if reported_term.0 == 0 {
                    AuthorityTerm(1)
                } else {
                    reported_term
                };
                // Gather any Followers for this group that already sent heartbeats
                // before the Primary finished booting.
                let mut members = vec![record.replica_id];
                let mut seen = HashSet::from([record.replica_id]);
                let agents_tbl = tx.open_table(AGENTS)?;
                for row in agents_tbl.iter()? {
                    if members.len() >= MAX_REPLICAS_PER_GROUP {
                        break;
                    }
                    let (_, val) = row?;
                    if let Ok(existing) = serde_json::from_slice::<AgentRecord>(val.value())
                        && existing.last_status.as_ref().and_then(|s| s.group_id) == Some(gid)
                        && seen.insert(existing.replica_id)
                    {
                        members.push(existing.replica_id);
                    }
                }
                drop(agents_tbl);
                members.sort();
                let new_grp = ReplicaGroupRecord {
                    group_id: gid,
                    leader_replica: record.replica_id,
                    term: init_term,
                    members,
                    erasure: None,
                    last_promotion_ms: 0,
                    sub_quorum_fail_closed: false,
                };
                let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
                let grp_bytes = encode(&new_grp)?;
                grp_tbl.insert(gid.as_bytes().as_slice(), grp_bytes.as_slice())?;
                delta.topology.replica_groups.push(new_grp);
            }
            None => {
                // A Follower heartbeated before its Primary established the group:
                // store it in AGENTS and wait for the Primary to register the group so
                // FailoverReconciler never prematurely promotes during initial bootstrap.
            }
        }
    }

    let mut tbl = tx.open_table(AGENTS)?;
    let prev_state = decode_guard::<AgentRecord>(
        tbl.get(record.replica_id.as_bytes().as_slice())?,
        "corrupt agents record",
    )?
    .map(|r| r.node_state);
    if prev_state.is_none() && tbl.len()? >= MAX_RECORDS {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::ResourceExhausted,
                message: "agents table limit reached".into(),
            },
            delta,
        ));
    }
    let bytes = encode(&record)?;
    tbl.insert(record.replica_id.as_bytes().as_slice(), bytes.as_slice())?;
    drop(tbl);
    if let Some(prev) = prev_state
        && prev != record.node_state
    {
        let sev = match record.node_state {
            NodeState::Fenced | NodeState::Degraded => EventSeverity::Warning,
            _ => EventSeverity::Info,
        };
        let evt_type = if matches!(record.node_state, NodeState::Degraded | NodeState::Fenced) {
            "io.gamja.node.quarantined"
        } else if matches!(
            record.node_state,
            NodeState::Maintenance | NodeState::Draining | NodeState::Cordoned
        ) {
            "io.gamja.node.maintenance_changed"
        } else {
            "io.gamja.node.state_changed"
        };
        let evt = CloudEvent::new(
            format!(
                "agent-hb-{}-{}-{}",
                record.node_id,
                record.last_heartbeat_ms,
                record.node_state.as_str()
            ),
            "gamja-controller/heartbeat",
            evt_type,
            record.last_heartbeat_ms,
            record.node_id.clone(),
            sev,
            serde_json::json!({
                "replica_id": record.replica_id.to_hex(),
                "from": prev.as_str(),
                "to": record.node_state.as_str(),
            }),
        );
        let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, record.last_heartbeat_ms)?;
    }
    delta.topology.agents.push(*record);
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_commit_failover_update(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    group_update: Option<ReplicaGroupRecord>,
    agent_updates: Vec<AgentRoleUpdate>,
    audit: Option<AuditInput>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut delta = SnapshotDelta::default();
    if let Some(group) = group_update {
        let mut tbl = tx.open_table(REPLICA_GROUPS)?;
        let bytes = encode(&group)?;
        tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
        delta.topology.replica_groups.push(group);
    }
    if !agent_updates.is_empty() {
        let mut tbl = tx.open_table(AGENTS)?;
        for upd in agent_updates {
            if let Some(mut rec) = decode_guard::<AgentRecord>(
                tbl.get(upd.replica_id.as_bytes().as_slice())?,
                "corrupt agents record",
            )? {
                rec.role = upd.role;
                if let Some(state) = upd.node_state {
                    rec.node_state = state;
                }
                if let Some(hb) = upd.heartbeat_ms {
                    rec.last_heartbeat_ms = hb;
                }
                if let Some(st) = rec.last_status.as_mut() {
                    st.role = upd.role;
                    if let Some(state) = upd.node_state {
                        st.node_state = state;
                    }
                    if let Some(term) = upd.term {
                        st.last_term = term;
                        if let Some(repl) = st.replication.as_mut() {
                            repl.role = upd.role;
                            repl.term = term;
                        }
                    }
                    if let Some(ord) = upd.durable_order {
                        st.last_order = st.last_order.max(ord);
                        st.committed_order = st.committed_order.max(ord);
                        st.applied_order = st.applied_order.max(ord);
                    }
                }
                let bytes = encode(&rec)?;
                tbl.insert(upd.replica_id.as_bytes().as_slice(), bytes.as_slice())?;
                delta.topology.agents.push(rec);
            }
        }
    }
    let failover_group = delta.topology.replica_groups.first().cloned();
    let entry = if let Some(audit_input) = audit {
        if let Some(grp) = failover_group {
            let evt = CloudEvent::new(
                format!(
                    "failover-{}-{}",
                    grp.group_id.to_hex(),
                    audit_input.timestamp_ms
                ),
                format!("gamja-controller/{}", audit_input.actor),
                "io.gamja.failover.completed",
                audit_input.timestamp_ms,
                grp.group_id.to_hex(),
                EventSeverity::Warning,
                serde_json::json!({
                    "group_id": grp.group_id.to_hex(),
                    "leader_replica": grp.leader_replica.to_hex(),
                    "term": grp.term.0,
                    "sub_quorum_fail_closed": grp.sub_quorum_fail_closed,
                }),
            );
            let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit_input.timestamp_ms)?;
        }
        let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
        Some(Box::new(append_audit_entry(
            &mut audit_tbl,
            &mut meta.audit_head_seq,
            &mut meta.audit_head_hash,
            audit_input,
        )?))
    } else {
        None
    };
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}
