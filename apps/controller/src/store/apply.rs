use super::{
    AGENTS, AUDIT_LOG, CA_ROOT_KEY, CA_STATE, CLAIMS, COMMAND_MUTATION_TAG, ISSUED_CERTS,
    JOIN_TOKENS, MAX_RECORDS, OWNERS, PLACEMENTS, REPLICA_GROUPS, StoreInner,
    apply_agents::{apply_commit_failover_update, apply_upsert_agent},
    apply_autopilot::{
        apply_advance_cluster_epoch, apply_gc_expired_state, apply_record_promotion_audit,
        apply_set_agents_state, apply_upsert_placement_policy,
    },
    apply_autorag::{
        apply_delete_autorag_policy, apply_record_autorag_status, apply_replay_autorag_dlq,
        apply_upsert_autorag_policy,
    },
    apply_branches::{apply_create_branch, apply_delete_branch, apply_merge_branch},
    apply_ops::{
        append_outbox_event_in_tx, apply_delete_hook, apply_record_outbox_event,
        apply_remove_hook_dlq, apply_rotate_scim_token, apply_update_feature_gate,
        apply_upsert_external_auth, apply_upsert_hook, apply_upsert_hook_dlq,
        apply_upsert_ilm_policy, apply_upsert_snapshot_schedule, apply_upsert_tenant_quota,
    },
    apply_projections::{apply_create_projection, apply_delete_projection},
    apply_shield::apply_shield_command,
    apply_tables::{apply_create_table, apply_delete_table, apply_flip_partition_directory},
    catchup::batch_entry_term,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind},
    decode_guard, encode, insert_bounded, placement_key, save_raft_meta,
    snapshot::{ControllerReadSnapshot, SnapshotDelta},
};
use crate::{
    audit::append_audit_entry,
    ca::{CaRootRecord, JoinTokenRecord},
};
use arc_swap::ArcSwap;
use contracts::{
    agent::NodeState,
    controller::AgentRecord,
    events::{CloudEvent, EventSeverity, OutboxEventRecord},
};
use kv::Database;
use model::{Error, Result};
use std::sync::Arc;

pub(super) fn apply_locked(
    db: &Database,
    snapshot: &ArcSwap<ControllerReadSnapshot>,
    outbox_tx: &tokio::sync::broadcast::Sender<OutboxEventRecord>,
    guard: &mut StoreInner,
    target_commit: u64,
) -> Result<Vec<(u64, ApplyOutcome)>> {
    let mut results = Vec::new();
    if target_commit > guard.meta.committed_order {
        guard.meta.committed_order = target_commit;
    }
    while guard.meta.applied_order < target_commit {
        let next_order = guard.meta.applied_order + 1;
        let batch = guard.log.get(next_order).cloned().ok_or_else(|| {
            Error::Corruption(format!(
                "missing committed batch at order {next_order} in catchup.log"
            ))
        })?;
        let entry = batch.entries.first().ok_or_else(|| {
            Error::Corruption("empty ReplicatedBatch in controller catchup.log".into())
        })?;
        if entry.mutation.as_slice() != COMMAND_MUTATION_TAG {
            return Err(Error::Corruption(
                "unexpected mutation tag in controller catchup.log".into(),
            ));
        }
        let cmd: ControllerCommand = serde_json::from_slice(&entry.payload)
            .map_err(|_| Error::Corruption("corrupt ControllerCommand JSON".into()))?;

        let tx = db.begin_write()?;
        let mut next_meta = guard.meta.clone();
        next_meta.committed_order = next_meta.committed_order.max(target_commit);
        next_meta.applied_order = next_order;
        next_meta.applied_term = batch_entry_term(&batch).0;

        let (outcome, delta) = apply_command_in_tx(&tx, &mut next_meta, cmd)?;
        let outbox_events = delta.outbox_events.clone();
        save_raft_meta(&tx, &next_meta)?;
        tx.commit()?;
        guard.meta = next_meta;
        let next_snap = snapshot.load().apply_delta(&guard.meta, &guard.log, delta);
        snapshot.store(Arc::new(next_snap));
        for evt in outbox_events {
            let _ = outbox_tx.send(evt);
        }
        results.push((next_order, outcome));
    }
    Ok(results)
}

fn apply_command_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::Noop => Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        )),
        ControllerCommand::InitCa { root } => {
            let mut delta = SnapshotDelta::default();
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            if ca_tbl.get(CA_ROOT_KEY)?.is_none() {
                let bytes = encode(&root)?;
                ca_tbl.insert(CA_ROOT_KEY, bytes.as_slice())?;
                meta.revision = meta.revision.saturating_add(1);
                delta.ca_root = Some(root);
            }
            Ok((
                ApplyOutcome::Ok {
                    revision: meta.revision,
                    audit: None,
                },
                delta,
            ))
        }
        ControllerCommand::IssueJoinToken { record, audit } => {
            let mut tbl = tx.open_table(JOIN_TOKENS)?;
            if tbl.len()? >= MAX_RECORDS {
                return Ok((
                    ApplyOutcome::Rejected {
                        kind: RejectedKind::ResourceExhausted,
                        message: "join_tokens table limit reached".into(),
                    },
                    SnapshotDelta::default(),
                ));
            }
            let bytes = encode(&record)?;
            tbl.insert(record.token_id.as_slice(), bytes.as_slice())?;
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
                join_tokens: vec![record],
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
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            let mut tbl = tx.open_table(JOIN_TOKENS)?;
            let Some(mut rec) = decode_guard::<JoinTokenRecord>(
                tbl.get(token_id.as_slice())?,
                "corrupt join_tokens record",
            )?
            else {
                return Ok((
                    ApplyOutcome::Rejected {
                        kind: RejectedKind::NotFound,
                        message: "join token not found".into(),
                    },
                    SnapshotDelta::default(),
                ));
            };
            rec.revoked = true;
            let bytes = encode(&rec)?;
            tbl.insert(token_id.as_slice(), bytes.as_slice())?;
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
                join_tokens: vec![rec],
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
        ControllerCommand::EnrollCert {
            token_id,
            now_ms,
            cert_record,
            audit,
        } => {
            let mut tok_tbl = tx.open_table(JOIN_TOKENS)?;
            let Some(mut tok) = decode_guard::<JoinTokenRecord>(
                tok_tbl.get(token_id.as_slice())?,
                "corrupt join_tokens record",
            )?
            else {
                return Ok((
                    ApplyOutcome::Rejected {
                        kind: RejectedKind::Unauthorized,
                        message: "join token not found".into(),
                    },
                    SnapshotDelta::default(),
                ));
            };
            if tok.revoked || now_ms >= tok.expires_at_ms {
                return Ok((
                    ApplyOutcome::Rejected {
                        kind: RejectedKind::Unauthorized,
                        message: "join token revoked or expired".into(),
                    },
                    SnapshotDelta::default(),
                ));
            }
            if tok.used_count >= tok.max_uses {
                return Ok((
                    ApplyOutcome::Rejected {
                        kind: RejectedKind::Conflict,
                        message: "join token already consumed".into(),
                    },
                    SnapshotDelta::default(),
                ));
            }
            tok.used_count = tok.used_count.saturating_add(1);
            let tok_bytes = encode(&tok)?;
            tok_tbl.insert(token_id.as_slice(), tok_bytes.as_slice())?;
            drop(tok_tbl);

            // Advance CA next_serial atomically.
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            let mut ca =
                decode_guard::<CaRootRecord>(ca_tbl.get(CA_ROOT_KEY)?, "corrupt ca_state root")?
                    .ok_or_else(|| {
                        Error::Corruption("ca_state root missing during enroll".into())
                    })?;
            if cert_record.serial >= ca.next_serial {
                ca.next_serial = cert_record.serial.saturating_add(1);
                let ca_bytes = encode(&ca)?;
                ca_tbl.insert(CA_ROOT_KEY, ca_bytes.as_slice())?;
            }
            drop(ca_tbl);

            let mut cert_tbl = tx.open_table(ISSUED_CERTS)?;
            let cert_bytes = encode(&cert_record)?;
            cert_tbl.insert(
                cert_record.serial.to_be_bytes().as_slice(),
                cert_bytes.as_slice(),
            )?;
            let issued_certs_count = cert_tbl.len()? as usize;
            drop(cert_tbl);

            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            let delta = SnapshotDelta {
                ca_root: Some(ca),
                join_tokens: vec![tok],
                issued_certs_count: Some(issued_certs_count),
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
        ControllerCommand::RenewCert { cert_record, audit } => {
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            let mut ca =
                decode_guard::<CaRootRecord>(ca_tbl.get(CA_ROOT_KEY)?, "corrupt ca_state root")?
                    .ok_or_else(|| {
                        Error::Corruption("ca_state root missing during renew".into())
                    })?;
            if cert_record.serial >= ca.next_serial {
                ca.next_serial = cert_record.serial.saturating_add(1);
                let ca_bytes = encode(&ca)?;
                ca_tbl.insert(CA_ROOT_KEY, ca_bytes.as_slice())?;
            }
            drop(ca_tbl);

            let mut cert_tbl = tx.open_table(ISSUED_CERTS)?;
            let cert_bytes = encode(&cert_record)?;
            cert_tbl.insert(
                cert_record.serial.to_be_bytes().as_slice(),
                cert_bytes.as_slice(),
            )?;
            let issued_certs_count = cert_tbl.len()? as usize;
            drop(cert_tbl);

            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            let delta = SnapshotDelta {
                ca_root: Some(ca),
                issued_certs_count: Some(issued_certs_count),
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
        ControllerCommand::UpsertAgent { record } => apply_upsert_agent(tx, meta, record),
        ControllerCommand::UpsertReplicaGroup { record } => {
            let mut tbl = tx.open_table(REPLICA_GROUPS)?;
            let bytes = encode(&record)?;
            tbl.insert(record.group_id.as_bytes().as_slice(), bytes.as_slice())?;
            meta.revision = meta.revision.saturating_add(1);
            let delta = SnapshotDelta {
                replica_groups: vec![record],
                ..SnapshotDelta::default()
            };
            Ok((
                ApplyOutcome::Ok {
                    revision: meta.revision,
                    audit: None,
                },
                delta,
            ))
        }
        ControllerCommand::RegisterOwner { owner, audit } => {
            let mut tbl = tx.open_table(OWNERS)?;
            let bytes = encode(&owner)?;
            if let Err(err) = insert_bounded(&mut tbl, &owner.pool, &bytes, MAX_RECORDS) {
                return Ok((error_to_rejected(err), SnapshotDelta::default()));
            }
            drop(tbl);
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
                SnapshotDelta::default(),
            ))
        }
        ControllerCommand::CreatePlacement { placement, audit } => {
            {
                let owners = tx.open_table(OWNERS)?;
                let expected = encode(&placement.owner)?;
                if owners
                    .get(placement.owner.pool.as_slice())?
                    .as_ref()
                    .map(|entry| entry.value())
                    != Some(expected.as_slice())
                {
                    return Ok((
                        ApplyOutcome::Rejected {
                            kind: RejectedKind::Conflict,
                            message: "place a registered owner with its exact binding".into(),
                        },
                        SnapshotDelta::default(),
                    ));
                }
            }
            let key = placement_key(&placement);
            {
                let mut claims = tx.open_table(CLAIMS)?;
                if let Err(err) =
                    insert_bounded(&mut claims, &placement.owner.pool, &key, MAX_RECORDS)
                {
                    return Ok((error_to_rejected(err), SnapshotDelta::default()));
                }
            }
            {
                let mut placements = tx.open_table(PLACEMENTS)?;
                let bytes = encode(&placement)?;
                if let Err(err) = insert_bounded(&mut placements, &key, &bytes, MAX_RECORDS) {
                    return Ok((error_to_rejected(err), SnapshotDelta::default()));
                }
            }
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            let delta = SnapshotDelta {
                placements: vec![(key, placement)],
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
        ControllerCommand::AdminAuditAndState {
            audit,
            agent_state_update,
            group_update,
        } => {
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
                    delta.agents.push(rec.clone());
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
                    let _ =
                        append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;
                }
            }
            if let Some(group) = group_update {
                let mut tbl = tx.open_table(REPLICA_GROUPS)?;
                let bytes = encode(&group)?;
                tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
                delta.replica_groups.push(group);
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
        ControllerCommand::CommitFailoverUpdate {
            group_update,
            agent_updates,
            audit,
        } => apply_commit_failover_update(tx, meta, group_update, agent_updates, audit),
        ControllerCommand::CreateTable {
            schema,
            directory,
            replica_groups,
            audit,
        } => apply_create_table(tx, meta, *schema, directory, replica_groups, audit),
        ControllerCommand::DeleteTable { table_name, audit } => {
            apply_delete_table(tx, meta, table_name, audit)
        }
        ControllerCommand::FlipPartitionDirectory {
            table_id,
            expected_epoch,
            directory,
            replica_groups,
            audit,
        } => apply_flip_partition_directory(
            tx,
            meta,
            table_id,
            expected_epoch,
            directory,
            replica_groups,
            audit,
        ),
        ControllerCommand::Batch { commands: cmds } => {
            let mut outcomes = Vec::with_capacity(cmds.len());
            let mut combined_delta = SnapshotDelta::default();
            for sub in cmds {
                let (outcome, sub_delta) = apply_command_in_tx(tx, meta, sub)?;
                outcomes.push(outcome);
                combined_delta.merge(sub_delta);
            }
            Ok((ApplyOutcome::Batch(outcomes), combined_delta))
        }
        ControllerCommand::AdvanceClusterEpoch {
            failed_agents,
            reason,
            now_ms,
            audit,
        } => apply_advance_cluster_epoch(tx, meta, failed_agents, reason, now_ms, audit),
        ControllerCommand::RecordPromotionAudit {
            epoch,
            reporter_node_id: _,
            promotions,
            reported_at_ms,
            audit,
        } => apply_record_promotion_audit(tx, meta, epoch, promotions, reported_at_ms, audit),
        ControllerCommand::UpsertPlacementPolicy { policy, audit } => {
            apply_upsert_placement_policy(tx, meta, policy, audit)
        }
        ControllerCommand::SetAgentsState { updates, audit } => {
            apply_set_agents_state(tx, meta, updates, audit)
        }
        ControllerCommand::GcExpiredState { now_ms } => apply_gc_expired_state(tx, meta, now_ms),
        ControllerCommand::RecordOutboxEvent {
            event,
            created_at_ms,
        } => apply_record_outbox_event(tx, meta, event, created_at_ms),
        ControllerCommand::UpsertHook { hook, audit } => apply_upsert_hook(tx, meta, hook, audit),
        ControllerCommand::DeleteHook { hook_id, audit } => {
            apply_delete_hook(tx, meta, hook_id, audit)
        }
        ControllerCommand::UpsertHookDlq { entry } => apply_upsert_hook_dlq(tx, meta, entry),
        ControllerCommand::RemoveHookDlq { entry_id } => apply_remove_hook_dlq(tx, meta, entry_id),
        ControllerCommand::UpsertTenantQuota { quota, audit } => {
            apply_upsert_tenant_quota(tx, meta, quota, audit)
        }
        ControllerCommand::UpsertIlmPolicy { policy, audit } => {
            apply_upsert_ilm_policy(tx, meta, policy, audit)
        }
        ControllerCommand::UpsertSnapshotSchedule { schedule, audit } => {
            apply_upsert_snapshot_schedule(tx, meta, schedule, audit)
        }
        ControllerCommand::UpdateFeatureGate { gate, audit } => {
            apply_update_feature_gate(tx, meta, gate, audit)
        }
        ControllerCommand::UpsertExternalAuth { config, audit } => {
            apply_upsert_external_auth(tx, meta, config, audit)
        }
        ControllerCommand::RotateScimToken {
            token_hash,
            token_masked,
            updated_at_ms,
            audit,
        } => apply_rotate_scim_token(tx, meta, token_hash, token_masked, updated_at_ms, audit),
        ControllerCommand::CreateBranch { req, now_ms, audit } => {
            apply_create_branch(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::MergeBranch { req, now_ms, audit } => {
            apply_merge_branch(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteBranch { req, audit } => apply_delete_branch(tx, meta, req, audit),
        ControllerCommand::CreateProjection { req, now_ms, audit } => {
            apply_create_projection(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteProjection { req, audit } => {
            apply_delete_projection(tx, meta, req, audit)
        }
        ControllerCommand::UpsertAutoRagPolicy { req, now_ms, audit } => {
            apply_upsert_autorag_policy(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteAutoRagPolicy { policy_id, audit } => {
            apply_delete_autorag_policy(tx, meta, policy_id, audit)
        }
        ControllerCommand::RecordAutoRagStatus {
            stats,
            upsert_dlq,
            audit,
        } => apply_record_autorag_status(tx, meta, stats, upsert_dlq, audit),
        ControllerCommand::ReplayAutoRagDlq {
            policy_id,
            entry_id,
            limit,
            now_ms,
            audit,
        } => apply_replay_autorag_dlq(tx, meta, policy_id, entry_id, limit, now_ms, audit),
        cmd @ (ControllerCommand::UpsertShieldPolicy { .. }
        | ControllerCommand::SealWormSnapshot { .. }
        | ControllerCommand::DeleteWormSnapshot { .. }
        | ControllerCommand::RestoreWormSnapshot { .. }
        | ControllerCommand::QuarantinePrincipal { .. }
        | ControllerCommand::UnquarantinePrincipal { .. }) => apply_shield_command(tx, meta, cmd),
    }
}

fn error_to_rejected(err: Error) -> ApplyOutcome {
    match err {
        Error::NotFound => ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            message: "not found".into(),
        },
        Error::Unauthorized => ApplyOutcome::Rejected {
            kind: RejectedKind::Unauthorized,
            message: "unauthorized".into(),
        },
        Error::Conflict(msg) => ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            message: msg,
        },
        Error::ResourceExhausted(msg) => ApplyOutcome::Rejected {
            kind: RejectedKind::ResourceExhausted,
            message: msg,
        },
        other => ApplyOutcome::Rejected {
            kind: RejectedKind::InvalidArgument,
            message: other.to_string(),
        },
    }
}
