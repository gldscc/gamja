use super::{
    AGENTS, AUDIT_LOG, ISSUED_CERTS, JOIN_TOKENS, PLACEMENT_POLICIES, REPLICA_GROUPS,
    apply_ops::append_outbox_event_in_tx,
    commands::{ApplyOutcome, RaftMeta, RejectedKind},
    decode_guard, encode,
    snapshot::{SnapshotDelta, TopologySnapshotDelta},
};
use crate::{
    audit::{AuditInput, append_audit_entry},
    ca::{IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole, quorum_size},
};
use model::Result;
use std::collections::BTreeSet;
use transport::control::GroupPromotionResult;

pub(super) fn apply_advance_cluster_epoch(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    failed_agents: Vec<ReplicaId>,
    reason: String,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut delta = SnapshotDelta::default();
    meta.cluster_epoch = meta.cluster_epoch.saturating_add(1);
    let min_term = AuthorityTerm(meta.cluster_epoch.max(1));
    let failed_set: BTreeSet<ReplicaId> = failed_agents.iter().copied().collect();

    // 1. Mark all newly failed agents Fenced in AGENTS in one pass, and build live unavailable set.
    let mut unavailable_set = BTreeSet::new();
    {
        let mut agents_tbl = tx.open_table(AGENTS)?;
        let mut all_agents = Vec::new();
        for row in agents_tbl.iter()? {
            let (_, val) = row?;
            let rec: AgentRecord = serde_json::from_slice(val.value())
                .map_err(|_| model::Error::Corruption("corrupt agents record".into()))?;
            all_agents.push(rec);
        }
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
                    let bytes = encode(&rec)?;
                    agents_tbl.insert(rec.replica_id.as_bytes().as_slice(), bytes.as_slice())?;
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
        let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
        let mut groups = Vec::new();
        for row in grp_tbl.iter()? {
            let (_, val) = row?;
            let grp: ReplicaGroupRecord = serde_json::from_slice(val.value())
                .map_err(|_| model::Error::Corruption("corrupt replica_groups record".into()))?;
            groups.push(grp);
        }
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
                let bytes = encode(&grp)?;
                grp_tbl.insert(grp.group_id.as_bytes().as_slice(), bytes.as_slice())?;
                delta.topology.replica_groups.push(grp);
            }
        }
    }

    let epoch_evt = CloudEvent::new(
        format!("epoch-{}-{now_ms}", meta.cluster_epoch),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.cluster.epoch_advanced",
        now_ms,
        format!("epoch-{}", meta.cluster_epoch),
        EventSeverity::Warning,
        serde_json::json!({
            "epoch": meta.cluster_epoch,
            "min_term": meta.cluster_epoch.max(1),
            "failed_agents": failed_agents.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "reason": reason,
        }),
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
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_record_promotion_audit(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    epoch: u64,
    promotions: Vec<GroupPromotionResult>,
    reported_at_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let _ = epoch;
    let mut delta = SnapshotDelta::default();
    let mut agent_roles: std::collections::BTreeMap<ReplicaId, (ReplicaRole, AuthorityTerm, u64)> =
        std::collections::BTreeMap::new();

    {
        let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
        for promo in promotions {
            let Some(mut grp) = decode_guard::<ReplicaGroupRecord>(
                grp_tbl.get(promo.group_id.as_bytes().as_slice())?,
                "corrupt replica_groups record",
            )?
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
            let bytes = encode(&grp)?;
            grp_tbl.insert(grp.group_id.as_bytes().as_slice(), bytes.as_slice())?;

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
        let mut agents_tbl = tx.open_table(AGENTS)?;
        for (replica_id, (role, term, ord)) in agent_roles {
            if let Some(mut rec) = decode_guard::<AgentRecord>(
                agents_tbl.get(replica_id.as_bytes().as_slice())?,
                "corrupt agents record",
            )? {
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
                let bytes = encode(&rec)?;
                agents_tbl.insert(replica_id.as_bytes().as_slice(), bytes.as_slice())?;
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
        serde_json::json!({
            "epoch": epoch,
            "promoted_groups": delta.topology.replica_groups.len(),
        }),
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
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_upsert_placement_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: PlacementPolicyRecord,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = policy.validate() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(PLACEMENT_POLICIES)?;
    let bytes = encode(&policy)?;
    tbl.insert(policy.policy_id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            upsert_policies: vec![policy],
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_set_agents_state(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    updates: Vec<(ReplicaId, NodeState)>,
    audit: Option<AuditInput>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut delta = SnapshotDelta::default();
    let mut agents_tbl = tx.open_table(AGENTS)?;
    for (replica_id, new_state) in updates {
        if let Some(mut rec) = decode_guard::<AgentRecord>(
            agents_tbl.get(replica_id.as_bytes().as_slice())?,
            "corrupt agents record",
        )? && rec.node_state != new_state
        {
            rec.node_state = new_state;
            if let Some(st) = rec.last_status.as_mut() {
                st.node_state = new_state;
            }
            let bytes = encode(&rec)?;
            agents_tbl.insert(replica_id.as_bytes().as_slice(), bytes.as_slice())?;
            if matches!(new_state, NodeState::Fenced | NodeState::Maintenance) {
                delta.topology.unavailable_replicas.push(replica_id);
            }
            delta.topology.agents.push(rec);
        }
    }
    drop(agents_tbl);

    let ts = audit.as_ref().map_or(0, |a| a.timestamp_ms);
    let actor = audit
        .as_ref()
        .map_or_else(|| "controller".to_owned(), |a| a.actor.clone());
    let changed_agents = delta.topology.agents.clone();
    for rec in &changed_agents {
        let sev = match rec.node_state {
            NodeState::Fenced | NodeState::Degraded => EventSeverity::Warning,
            _ => EventSeverity::Info,
        };
        let evt_type = if matches!(
            rec.node_state,
            NodeState::Maintenance | NodeState::Draining | NodeState::Cordoned
        ) {
            "io.gamja.node.maintenance_changed"
        } else if matches!(rec.node_state, NodeState::Fenced | NodeState::Degraded) {
            "io.gamja.node.quarantined"
        } else {
            "io.gamja.node.state_changed"
        };
        let evt = CloudEvent::new(
            format!("state-{}-{ts}-{}", rec.node_id, rec.node_state.as_str()),
            format!("gamja-controller/{actor}"),
            evt_type,
            ts,
            rec.node_id.clone(),
            sev,
            serde_json::json!({
                "replica_id": rec.replica_id.to_hex(),
                "state": rec.node_state.as_str(),
            }),
        );
        let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, ts)?;
    }

    let entry = if let Some(audit_input) = audit {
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

    if !delta.topology.agents.is_empty() || entry.is_some() {
        meta.revision = meta.revision.saturating_add(1);
    }
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}

pub(super) fn apply_gc_expired_state(
    tx: &kv::WriteTransaction<'_>,
    meta: &RaftMeta,
    now_ms: u64,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut delta = SnapshotDelta::default();

    // Evict expired join tokens.
    {
        let mut tok_tbl = tx.open_table(JOIN_TOKENS)?;
        let mut expired = Vec::new();
        for row in tok_tbl.iter()? {
            let (_, val) = row?;
            let rec: JoinTokenRecord = serde_json::from_slice(val.value())
                .map_err(|_| model::Error::Corruption("corrupt join_tokens record".into()))?;
            if now_ms >= rec.expires_at_ms {
                expired.push(rec.token_id);
            }
        }
        for tok_id in expired {
            let _ = tok_tbl.remove(tok_id.as_slice())?;
            delta.topology.evicted_tokens.push(tok_id);
        }
    }

    // Evict expired issued certificates.
    {
        let mut cert_tbl = tx.open_table(ISSUED_CERTS)?;
        let mut expired_serials = Vec::new();
        for row in cert_tbl.iter()? {
            let (_, val) = row?;
            let rec: IssuedCertRecord = serde_json::from_slice(val.value())
                .map_err(|_| model::Error::Corruption("corrupt issued_certs record".into()))?;
            if now_ms >= rec.expires_at_ms {
                expired_serials.push(rec.serial);
            }
        }
        if !expired_serials.is_empty() {
            for serial in expired_serials {
                let _ = cert_tbl.remove(serial.to_be_bytes().as_slice())?;
            }
            delta.topology.issued_certs_count = Some(cert_tbl.len()? as usize);
        }
    }

    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_admin_audit_and_state(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    audit: AuditInput,
    agent_state_update: Option<(ReplicaId, NodeState)>,
    group_update: Option<ReplicaGroupRecord>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut delta = SnapshotDelta::default();
    if let Some((replica_id, new_state)) = agent_state_update {
        let mut tbl = tx.open_table(AGENTS)?;
        if let Some(mut rec) = decode_guard::<AgentRecord>(
            tbl.get(replica_id.as_bytes().as_slice())?,
            "corrupt agents record",
        )? {
            rec.node_state = new_state;
            if let Some(st) = rec.last_status.as_mut() {
                st.node_state = new_state;
            }
            let bytes = encode(&rec)?;
            tbl.insert(replica_id.as_bytes().as_slice(), bytes.as_slice())?;
            delta.topology.agents.push(rec.clone());
            let sev = match new_state {
                NodeState::Fenced | NodeState::Degraded => EventSeverity::Warning,
                _ => EventSeverity::Info,
            };
            let evt_type = if matches!(
                new_state,
                NodeState::Maintenance | NodeState::Draining | NodeState::Cordoned
            ) {
                "io.gamja.node.maintenance_changed"
            } else if matches!(new_state, NodeState::Fenced | NodeState::Degraded) {
                "io.gamja.node.quarantined"
            } else {
                "io.gamja.node.state_changed"
            };
            let evt = CloudEvent::new(
                format!("admin-state-{}-{}", rec.node_id, audit.timestamp_ms),
                format!("gamja-controller/{}", audit.actor),
                evt_type,
                audit.timestamp_ms,
                rec.node_id,
                sev,
                serde_json::json!({
                    "replica_id": replica_id.to_hex(),
                    "state": new_state.as_str(),
                    "action": audit.action,
                }),
            );
            let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;
        }
    }
    if let Some(group) = group_update {
        let mut tbl = tx.open_table(REPLICA_GROUPS)?;
        let bytes = encode(&group)?;
        tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
        delta.topology.replica_groups.push(group);
    }
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}
