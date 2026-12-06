use super::{ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, MAX_RECORDS, REPLICA_GROUPS_TABLE,
    apply::events::{AgentStateChangePayload, FailoverCompletedPayload, encode_event_data},
    commands::{AgentRoleUpdate, ApplyOutcome, RaftMeta, RejectedKind},
    snapshot::SnapshotDelta,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    replication::{AuthorityTerm, MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use std::{cmp::Ordering, collections::HashSet};

pub(super) fn apply_upsert_agent(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut record: Box<AgentRecord>,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let prev_state = {
        let tbl = tx.open_table(AGENTS_TABLE.def())?;
        let prev = AGENTS_TABLE
            .get_from(&tbl, record.replica_id.as_bytes().as_slice())?
            .map(|r| r.node_state);
        if prev.is_none() && tbl.len()? >= MAX_RECORDS {
            return Ok((
                ApplyOutcome::Rejected {
                    kind: RejectedKind::ResourceExhausted,
                    message: "agents table limit reached".into(),
                },
                delta,
            ));
        }
        prev
    };
    reconcile_agent_replica_group(tx, &mut record, &mut delta)?;

    let mut tbl = tx.open_table(AGENTS_TABLE.def())?;
    AGENTS_TABLE.put_into(&mut tbl, record.replica_id.as_bytes().as_slice(), &record)?;
    drop(tbl);

    if let Some(prev) = prev_state {
        emit_agent_state_change_event(tx, meta, &mut delta, prev, &record)?;
    }

    delta.topology.agents.push(*record);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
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
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    if let Some(group) = group_update {
        persist_replica_group(tx, &mut delta, group)?;
    }
    if !agent_updates.is_empty() {
        apply_agent_role_updates(tx, &mut delta, agent_updates)?;
    }
    let failover_group = delta.topology.replica_groups.first().cloned();
    let entry = audit
        .map(|audit_input| {
            record_failover_audit(tx, meta, &mut delta, failover_group.as_ref(), audit_input)
        })
        .transpose()?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}

/// Reconcile Tier 1 replica group registration and prevent stale-term Primary hijack.
fn reconcile_agent_replica_group(
    tx: &kv::WriteTransaction<'_>,
    record: &mut AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let Some(gid) = record
        .last_status
        .as_ref()
        .and_then(|s| s.group_id)
        .filter(|_| record.role != ReplicaRole::Standalone)
    else {
        return Ok(());
    };
    let reported_term = record
        .last_status
        .as_ref()
        .map_or(AuthorityTerm(1), |s| s.last_term);

    match load_replica_group(tx, gid)? {
        Some(grp) => reconcile_existing_replica_group(tx, grp, reported_term, record, delta),
        None if record.role == ReplicaRole::Primary => {
            bootstrap_replica_group(tx, gid, reported_term, record, delta)
        }
        None => {
            // A Follower heartbeated before its Primary established the group:
            // store it in AGENTS and wait for the Primary to register the group so
            // FailoverReconciler never prematurely promotes during initial bootstrap.
            Ok(())
        }
    }
}

fn load_replica_group(
    tx: &kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
) -> model::Result<Option<ReplicaGroupRecord>> {
    let grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    REPLICA_GROUPS_TABLE.get_from(&grp_tbl, gid.as_bytes().as_slice())
}

fn persist_replica_group(
    tx: &kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
    group: ReplicaGroupRecord,
) -> model::Result<()> {
    REPLICA_GROUPS_TABLE.put(tx, group.group_id.as_bytes().as_slice(), &group)?;
    delta.topology.replica_groups.push(group);
    Ok(())
}

fn reconcile_existing_replica_group(
    tx: &kv::WriteTransaction<'_>,
    mut grp: ReplicaGroupRecord,
    reported_term: AuthorityTerm,
    record: &mut AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let mut grp_changed = ensure_group_member(&mut grp, record.replica_id);
    if record.role == ReplicaRole::Primary {
        grp_changed |= reconcile_primary_claim(tx, &mut grp, reported_term, record)?;
    }
    if grp_changed {
        persist_replica_group(tx, delta, grp)?;
    }
    Ok(())
}

fn ensure_group_member(grp: &mut ReplicaGroupRecord, replica_id: ReplicaId) -> bool {
    if grp.members.contains(&replica_id) || grp.members.len() >= MAX_REPLICAS_PER_GROUP {
        return false;
    }
    grp.members.push(replica_id);
    grp.members.sort();
    true
}

fn reconcile_primary_claim(
    tx: &kv::WriteTransaction<'_>,
    grp: &mut ReplicaGroupRecord,
    reported_term: AuthorityTerm,
    record: &mut AgentRecord,
) -> model::Result<bool> {
    match reported_term.cmp(&grp.term) {
        Ordering::Less => {
            // Returning stale-term Primary MUST NOT reclaim leadership in discovery;
            // healthy surviving Followers at the previous term simply have not yet
            // processed the incoming ClusterMapEpoch promotion.
            fence_stale_primary(record);
            Ok(false)
        }
        Ordering::Equal => reconcile_equal_term_primary(tx, grp, record),
        Ordering::Greater => {
            // Self-chosen higher term claims via heartbeat cannot bump authoritative group term
            // or steal leadership; fence/demote the rogue claim.
            fence_stale_primary(record);
            Ok(false)
        }
    }
}

fn fence_stale_primary(record: &mut AgentRecord) {
    record.role = ReplicaRole::Follower;
    if let Some(st) = record.last_status.as_mut() {
        st.role = ReplicaRole::Follower;
    }
    record.node_state = NodeState::Fenced;
}

fn reconcile_equal_term_primary(
    tx: &kv::WriteTransaction<'_>,
    grp: &mut ReplicaGroupRecord,
    record: &mut AgentRecord,
) -> model::Result<bool> {
    if record.replica_id == grp.leader_replica {
        return Ok(false);
    }
    if grp.last_promotion_ms == 0 && is_agent_follower(tx, grp.leader_replica)? {
        grp.leader_replica = record.replica_id;
        return Ok(true);
    }
    record.role = ReplicaRole::Follower;
    Ok(false)
}

fn is_agent_follower(tx: &kv::WriteTransaction<'_>, replica_id: ReplicaId) -> model::Result<bool> {
    let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    Ok(AGENTS_TABLE
        .get_from(&agents_tbl, replica_id.as_bytes().as_slice())?
        .is_some_and(|a| a.role == ReplicaRole::Follower))
}

fn bootstrap_replica_group(
    tx: &kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
    reported_term: AuthorityTerm,
    record: &AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let init_term = if reported_term.0 == 0 {
        AuthorityTerm(1)
    } else {
        reported_term
    };
    let members = collect_group_members(tx, gid, record.replica_id)?;
    let new_grp = ReplicaGroupRecord {
        group_id: gid,
        leader_replica: record.replica_id,
        term: init_term,
        members,
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    persist_replica_group(tx, delta, new_grp)
}

/// Gather any Followers for `gid` that already sent heartbeats before the Primary finished booting.
fn collect_group_members(
    tx: &kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
    leader_id: ReplicaId,
) -> model::Result<Vec<ReplicaId>> {
    let mut members = vec![leader_id];
    let mut seen = HashSet::from([leader_id]);
    let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    for row in agents_tbl.iter()? {
        if members.len() >= MAX_REPLICAS_PER_GROUP {
            break;
        }
        let (_, val) = row?;
        let existing = AGENTS_TABLE.codec().decode(val.value())?;
        if existing.last_status.as_ref().and_then(|s| s.group_id) == Some(gid)
            && seen.insert(existing.replica_id)
        {
            members.push(existing.replica_id);
        }
    }
    members.sort();
    Ok(members)
}

fn emit_agent_state_change_event(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    delta: &mut SnapshotDelta,
    prev: NodeState,
    record: &AgentRecord,
) -> model::Result<()> {
    if prev == record.node_state {
        return Ok(());
    }
    let sev = match record.node_state {
        NodeState::Fenced | NodeState::Degraded => EventSeverity::Warning,
        _ => EventSeverity::Info,
    };
    let evt_type = match record.node_state {
        NodeState::Degraded | NodeState::Fenced => "io.gamja.node.quarantined",
        NodeState::Maintenance | NodeState::Draining | NodeState::Cordoned => {
            "io.gamja.node.maintenance_changed"
        }
        _ => "io.gamja.node.state_changed",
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
        encode_event_data(&AgentStateChangePayload {
            replica_id: record.replica_id.to_hex(),
            from: prev.as_str(),
            to: record.node_state.as_str(),
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, delta, evt, record.last_heartbeat_ms)?;
    Ok(())
}

fn apply_agent_role_updates(
    tx: &kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
    agent_updates: Vec<AgentRoleUpdate>,
) -> model::Result<()> {
    let mut tbl = tx.open_table(AGENTS_TABLE.def())?;
    for upd in agent_updates {
        let Some(mut rec) = AGENTS_TABLE.get_from(&tbl, upd.replica_id.as_bytes().as_slice())?
        else {
            continue;
        };
        apply_role_update_to_record(&mut rec, &upd);
        AGENTS_TABLE.put_into(&mut tbl, upd.replica_id.as_bytes().as_slice(), &rec)?;
        delta.topology.agents.push(rec);
    }
    Ok(())
}

fn apply_role_update_to_record(rec: &mut AgentRecord, upd: &AgentRoleUpdate) {
    rec.role = upd.role;
    if let Some(state) = upd.node_state {
        rec.node_state = state;
    }
    if let Some(hb) = upd.heartbeat_ms {
        rec.last_heartbeat_ms = hb;
    }
    let Some(st) = rec.last_status.as_mut() else {
        return;
    };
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

fn record_failover_audit(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    delta: &mut SnapshotDelta,
    failover_group: Option<&ReplicaGroupRecord>,
    audit_input: AuditInput,
) -> model::Result<Box<AuditEntry>> {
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
            encode_event_data(&FailoverCompletedPayload {
                group_id: grp.group_id.to_hex(),
                leader_replica: grp.leader_replica.to_hex(),
                term: grp.term.0,
                sub_quorum_fail_closed: grp.sub_quorum_fail_closed,
            })?,
        );
        let _ = append_outbox_event_in_tx(tx, meta, delta, evt, audit_input.timestamp_ms)?;
    }
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    Ok(Box::new(append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit_input,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ControllerCommand, ControllerStore};
    use contracts::controller::PeerRole;
    use tempfile::tempdir;

    fn agent_record(
        id: u8,
        role: &str,
        node_state: &str,
        gid: ReplicaGroupId,
        term: u64,
        hb_ms: u64,
    ) -> Box<AgentRecord> {
        let rid = ReplicaId([id; 16]).to_hex();
        let g = gid.to_hex();
        let raw = format!(
            r#"{{"replica_id":"{rid}","pool_id":"pool-a","node_id":"node-{id}","rack":"rack-1","rpc_addr":"127.0.0.1:700{id}","role":"{role}","node_state":"{node_state}","last_heartbeat_ms":{hb_ms},"last_status":{{"replica_id":"{rid}","pool_id":"pool-a","node_id":"node-{id}","rack":"rack-1","node_state":"{node_state}","role":"{role}","group_id":"{g}","last_term":{term},"last_order":1,"committed_order":1,"applied_order":1,"generation":1,"uptime_secs":1,"version":"0.1.0","rpc_addr":"127.0.0.1:700{id}","disk":{{"capacity_bytes":0,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":0,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0}},"memory":{{"budget_bytes":0,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0}},"activity":{{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}}}}}"#
        );
        Box::new(serde_json::from_str(&raw).unwrap())
    }

    fn apply_cmd(store: &ControllerStore, cmd: &ControllerCommand) {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        store.apply_committed_up_to(batch.last_order()).unwrap();
    }

    #[test]
    fn upsert_agent_bootstraps_group_fences_stale_primary_and_handles_handoff() {
        let dir = tempdir().unwrap();
        let gid = ReplicaGroupId([9; 16]);
        let store = ControllerStore::open(dir.path(), gid, ReplicaId([1; 16])).unwrap();

        // Follower heartbeats before Primary: stored without creating group yet.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(2, "follower", "active", gid, 1, 100),
            },
        );
        assert!(store.list_replica_groups().unwrap().is_empty());

        // Primary bootstraps the group and picks up the already-seen Follower.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(1, "primary", "active", gid, 2, 110),
            },
        );
        let groups = store.list_replica_groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].leader_replica, ReplicaId([1; 16]));
        assert_eq!(groups[0].term, AuthorityTerm(2));
        assert_eq!(
            groups[0].members,
            vec![ReplicaId([1; 16]), ReplicaId([2; 16])]
        );

        // Stale-term Primary (term 1 < 2) MUST be demoted and fenced.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(3, "primary", "active", gid, 1, 120),
            },
        );
        let agents = store.list_agents().unwrap();
        let groups = store.list_replica_groups().unwrap();
        let stale = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([3; 16]))
            .unwrap();
        assert_eq!(stale.role, ReplicaRole::Follower);
        assert_eq!(stale.node_state, NodeState::Fenced);
        assert_eq!(
            stale.last_status.as_ref().unwrap().role,
            ReplicaRole::Follower
        );
        assert_eq!(groups[0].leader_replica, ReplicaId([1; 16]));

        // Equal-term Primary rival while current leader is still Primary is demoted to Follower.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(2, "primary", "active", gid, 2, 130),
            },
        );
        let agents = store.list_agents().unwrap();
        let groups = store.list_replica_groups().unwrap();
        let rival = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([2; 16]))
            .unwrap();
        assert_eq!(rival.role, ReplicaRole::Follower);
        assert_eq!(groups[0].leader_replica, ReplicaId([1; 16]));

        // If current leader steps down to Follower (with last_promotion_ms == 0),
        // an equal-term Primary cleanly takes over leadership.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(1, "follower", "maintenance", gid, 2, 135),
            },
        );
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(2, "primary", "active", gid, 2, 136),
            },
        );
        let groups = store.list_replica_groups().unwrap();
        assert_eq!(groups[0].leader_replica, ReplicaId([2; 16]));
        let events = store.list_outbox_events(0, 50).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.event.event_type == "io.gamja.node.maintenance_changed")
        );

        // Self-chosen higher-term Primary claim via UpsertAgent MUST be fenced and MUST NOT bump term.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(3, "primary", "active", gid, 99, 140),
            },
        );
        let agents = store.list_agents().unwrap();
        let groups = store.list_replica_groups().unwrap();
        let rogue = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([3; 16]))
            .unwrap();
        assert_eq!(groups[0].term, AuthorityTerm(2));
        assert_eq!(groups[0].leader_replica, ReplicaId([2; 16]));
        assert_eq!(rogue.role, ReplicaRole::Follower);
        assert_eq!(rogue.node_state, NodeState::Fenced);

        // CommitFailoverUpdate updates group, agent roles/orders, and emits failover outbox event.
        let mut promoted = groups[0].clone();
        promoted.term = AuthorityTerm(4);
        promoted.leader_replica = ReplicaId([1; 16]);
        promoted.last_promotion_ms = 200;
        apply_cmd(
            &store,
            &ControllerCommand::CommitFailoverUpdate {
                group_update: Some(Box::new(promoted)),
                agent_updates: vec![AgentRoleUpdate {
                    replica_id: ReplicaId([1; 16]),
                    role: ReplicaRole::Primary,
                    node_state: Some(NodeState::Active),
                    term: Some(AuthorityTerm(4)),
                    durable_order: Some(99),
                    heartbeat_ms: Some(200),
                }],
                audit: Some(Box::new(AuditInput {
                    timestamp_ms: 200,
                    actor: "failover".into(),
                    actor_role: PeerRole::Controller,
                    action: "failover".into(),
                    target: gid.to_hex(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "test failover".into(),
                })),
            },
        );
        let agents = store.list_agents().unwrap();
        let leader = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([1; 16]))
            .unwrap();
        assert_eq!(leader.role, ReplicaRole::Primary);
        assert_eq!(leader.last_heartbeat_ms, 200);
        assert_eq!(
            leader.last_status.as_ref().unwrap().last_term,
            AuthorityTerm(4)
        );
        assert_eq!(leader.last_status.as_ref().unwrap().last_order, 99);
        assert_eq!(leader.last_status.as_ref().unwrap().committed_order, 99);
        assert_eq!(leader.last_status.as_ref().unwrap().applied_order, 99);
        let events = store.list_outbox_events(0, 50).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.event.event_type == "io.gamja.failover.completed")
        );
    }
}
