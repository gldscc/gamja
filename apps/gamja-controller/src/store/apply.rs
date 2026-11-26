use super::{
    AGENTS, AUDIT_LOG, CA_ROOT_KEY, CA_STATE, CLAIMS, COMMAND_MUTATION_TAG, ISSUED_CERTS,
    JOIN_TOKENS, MAX_RECORDS, OWNERS, PLACEMENTS, REPLICA_GROUPS, StoreInner,
    apply_agents::{apply_commit_failover_update, apply_upsert_agent},
    catchup::batch_entry_term,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind},
    decode_guard, encode, insert_bounded, placement_key, save_raft_meta,
};
use crate::{
    audit::append_audit_entry,
    ca::{CaRootRecord, JoinTokenRecord},
};
use contracts::controller::AgentRecord;
use kv::Database;
use model::{Error, Result};

pub(super) fn apply_locked(
    db: &Database,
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

        let outcome = apply_command_in_tx(&tx, &mut next_meta, cmd)?;
        save_raft_meta(&tx, &next_meta)?;
        tx.commit()?;
        guard.meta = next_meta;
        results.push((next_order, outcome));
    }
    Ok(results)
}

fn apply_command_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<ApplyOutcome> {
    match cmd {
        ControllerCommand::Noop => Ok(ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        }),
        ControllerCommand::InitCa { root } => {
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            if ca_tbl.get(CA_ROOT_KEY)?.is_none() {
                let bytes = encode(&root)?;
                ca_tbl.insert(CA_ROOT_KEY, bytes.as_slice())?;
                meta.revision = meta.revision.saturating_add(1);
            }
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            })
        }
        ControllerCommand::IssueJoinToken { record, audit } => {
            let mut tbl = tx.open_table(JOIN_TOKENS)?;
            if tbl.len()? >= MAX_RECORDS {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::ResourceExhausted,
                    message: "join_tokens table limit reached".into(),
                });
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
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            let mut tbl = tx.open_table(JOIN_TOKENS)?;
            let Some(mut rec) = decode_guard::<JoinTokenRecord>(
                tbl.get(token_id.as_slice())?,
                "corrupt join_tokens record",
            )?
            else {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::NotFound,
                    message: "join token not found".into(),
                });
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
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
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
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Unauthorized,
                    message: "join token not found".into(),
                });
            };
            if tok.revoked || now_ms >= tok.expires_at_ms {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Unauthorized,
                    message: "join token revoked or expired".into(),
                });
            }
            if tok.used_count >= tok.max_uses {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Conflict,
                    message: "join token already consumed".into(),
                });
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
            drop(cert_tbl);

            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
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
            drop(cert_tbl);

            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::UpsertAgent { record } => apply_upsert_agent(tx, meta, record),
        ControllerCommand::UpsertReplicaGroup { record } => {
            let mut tbl = tx.open_table(REPLICA_GROUPS)?;
            let bytes = encode(&record)?;
            tbl.insert(record.group_id.as_bytes().as_slice(), bytes.as_slice())?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            })
        }
        ControllerCommand::RegisterOwner { owner, audit } => {
            let mut tbl = tx.open_table(OWNERS)?;
            let bytes = encode(&owner)?;
            if let Err(err) = insert_bounded(&mut tbl, &owner.pool, &bytes, MAX_RECORDS) {
                return Ok(error_to_rejected(err));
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
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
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
                    return Ok(ApplyOutcome::Rejected {
                        kind: RejectedKind::Conflict,
                        message: "place a registered owner with its exact binding".into(),
                    });
                }
            }
            let key = placement_key(&placement);
            {
                let mut claims = tx.open_table(CLAIMS)?;
                if let Err(err) =
                    insert_bounded(&mut claims, &placement.owner.pool, &key, MAX_RECORDS)
                {
                    return Ok(error_to_rejected(err));
                }
            }
            {
                let mut placements = tx.open_table(PLACEMENTS)?;
                let bytes = encode(&placement)?;
                if let Err(err) = insert_bounded(&mut placements, &key, &bytes, MAX_RECORDS) {
                    return Ok(error_to_rejected(err));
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
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::AdminAuditAndState {
            audit,
            agent_state_update,
            group_update,
        } => {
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
                }
            }
            if let Some(group) = group_update {
                let mut tbl = tx.open_table(REPLICA_GROUPS)?;
                let bytes = encode(&group)?;
                tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
            }
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::CommitFailoverUpdate {
            group_update,
            agent_updates,
            audit,
        } => apply_commit_failover_update(tx, meta, group_update, agent_updates, audit),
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
