use super::{ApplyRejection, ApplyResult, autopilot::apply_gc_expired_state};
use crate::store::{
    AUDIT_LOG, CA_ROOT_KEY, CA_STATE, ISSUED_CERTS, JOIN_TOKENS, MAX_RECORDS,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
    decode_guard, encode,
    snapshot::{SnapshotDelta, TopologySnapshotDelta},
};
use crate::{
    audit::{AuditInput, append_audit_entry},
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use model::Error;

pub(super) fn apply_init_ca(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    root: CaRootRecord,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let mut ca_tbl = tx.open_table(CA_STATE)?;
    if ca_tbl.get(CA_ROOT_KEY)?.is_none() {
        let bytes = encode(&root)?;
        ca_tbl.insert(CA_ROOT_KEY, bytes.as_slice())?;
        meta.revision = meta.revision.saturating_add(1);
        delta.topology.ca_root = Some(root);
    }
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_issue_join_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: JoinTokenRecord,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(JOIN_TOKENS)?;
    if tbl.len()? >= MAX_RECORDS {
        return Err(ApplyRejection::resource_exhausted("join_tokens table limit reached").into());
    }
    let bytes = encode(&record)?;
    tbl.insert(record.summary.token_id.as_slice(), bytes.as_slice())?;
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
            join_tokens: vec![record],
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

pub(super) fn apply_revoke_join_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    token_id: [u8; 16],
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(JOIN_TOKENS)?;
    let mut rec = decode_guard::<JoinTokenRecord>(
        tbl.get(token_id.as_slice())?,
        "corrupt join_tokens record",
    )?
    .ok_or_else(|| ApplyRejection::not_found("join token not found"))?;
    rec.summary.revoked = true;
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
        topology: TopologySnapshotDelta {
            join_tokens: vec![rec],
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

pub(super) fn apply_enroll_cert(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    token_id: [u8; 16],
    now_ms: u64,
    cert_record: IssuedCertRecord,
    audit: AuditInput,
) -> ApplyResult {
    let mut tok_tbl = tx.open_table(JOIN_TOKENS)?;
    let mut tok = decode_guard::<JoinTokenRecord>(
        tok_tbl.get(token_id.as_slice())?,
        "corrupt join_tokens record",
    )?
    .ok_or_else(|| ApplyRejection::unauthorized("join token not found"))?;
    if tok.summary.revoked || now_ms >= tok.summary.expires_at_ms {
        return Err(ApplyRejection::unauthorized("join token revoked or expired").into());
    }
    if tok.summary.used_count >= tok.summary.max_uses {
        return Err(ApplyRejection::conflict("join token already consumed").into());
    }
    tok.summary.used_count = tok.summary.used_count.saturating_add(1);
    let tok_bytes = encode(&tok)?;
    tok_tbl.insert(token_id.as_slice(), tok_bytes.as_slice())?;
    drop(tok_tbl);

    record_issued_cert_in_tx(
        tx,
        meta,
        cert_record,
        audit,
        Some(tok),
        "ca_state root missing during enroll",
    )
}

pub(super) fn apply_renew_cert(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cert_record: IssuedCertRecord,
    audit: AuditInput,
) -> ApplyResult {
    record_issued_cert_in_tx(
        tx,
        meta,
        cert_record,
        audit,
        None,
        "ca_state root missing during renew",
    )
}

fn record_issued_cert_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cert_record: IssuedCertRecord,
    audit: AuditInput,
    consumed_token: Option<JoinTokenRecord>,
    missing_ca_msg: &'static str,
) -> ApplyResult {
    let mut ca_tbl = tx.open_table(CA_STATE)?;
    let mut ca = decode_guard::<CaRootRecord>(ca_tbl.get(CA_ROOT_KEY)?, "corrupt ca_state root")?
        .ok_or_else(|| Error::Corruption(missing_ca_msg.into()))?;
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
        topology: TopologySnapshotDelta {
            ca_root: Some(ca),
            join_tokens: consumed_token.into_iter().collect(),
            issued_certs_count: Some(issued_certs_count),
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

pub(super) fn apply_pki_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    match cmd {
        ControllerCommand::InitCa { root } => apply_init_ca(tx, meta, *root),
        ControllerCommand::IssueJoinToken { record, audit } => {
            apply_issue_join_token(tx, meta, *record, *audit)
        }
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            apply_revoke_join_token(tx, meta, token_id, *audit)
        }
        ControllerCommand::EnrollCert {
            token_id,
            now_ms,
            cert_record,
            audit,
        } => apply_enroll_cert(tx, meta, token_id, now_ms, *cert_record, *audit),
        ControllerCommand::RenewCert { cert_record, audit } => {
            apply_renew_cert(tx, meta, *cert_record, *audit)
        }
        ControllerCommand::GcExpiredState { now_ms } => apply_gc_expired_state(tx, meta, now_ms),
        _ => Err(ApplyRejection::invalid_arg("unexpected non-pki command").into()),
    }
}
