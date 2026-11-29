//! Offline local `volume::Store` and `pool::backup::WormLockStore` execution for `gamja shield`.

use super::now_ms;
use crate::output::OutputFormat;
use contracts::security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply};
use model::{Error, Result};
use pool::backup::{SealWormSnapshotReq, WormLockStore};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use transport::{QuarantineRequest, SealWormRequest};
use volume::Store;

const QUARANTINE_PREFIX: &[u8] = b"\x82quarantine/";
const LOCAL_POLICY_KEY: &[u8] = b"\x82shield_policy";
const WRITE_WAIT: Duration = Duration::from_secs(2);

pub(super) fn local_policy(store: &Arc<Store>) -> Result<ShieldPolicy> {
    match store.get(LOCAL_POLICY_KEY)? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt local shield policy".into())),
        None => Ok(ShieldPolicy::default()),
    }
}

pub(super) fn local_save_policy(store: &Arc<Store>, policy: &ShieldPolicy) -> Result<()> {
    policy.validate()?;
    let encoded = serde_json::to_vec(policy).map_err(|e| Error::Backend(Box::new(e)))?;
    store.transaction_wait(WRITE_WAIT, |tx| tx.put(LOCAL_POLICY_KEY, &encoded))?;
    Ok(())
}

pub(super) fn local_status(store: &Arc<Store>) -> Result<ShieldStatusReply> {
    let policy = local_policy(store)?;
    let active_worm_locks = WormLockStore::new(Arc::clone(store)).list_worm_locks()?;
    let snap = store.snapshot()?;
    let mut quarantined_principals = Vec::new();
    if snap.may_contain_prefix(QUARANTINE_PREFIX) {
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(QUARANTINE_PREFIX, cursor.as_deref(), 128)?;
            if page.entries.is_empty() {
                break;
            }
            for (_, v) in &page.entries {
                let rec: QuarantinedPrincipal = serde_json::from_slice(v)
                    .map_err(|_| Error::Corruption("corrupt local quarantine record".into()))?;
                quarantined_principals.push(rec);
            }
            match &page.next_cursor {
                Some(next) => cursor = Some(next.clone()),
                None => break,
            }
        }
    }
    Ok(ShieldStatusReply {
        policy,
        active_worm_locks,
        quarantined_principals,
        suspected_alerts_total: 0,
    })
}

pub(super) fn local_quarantine(
    store: &Arc<Store>,
    req: &QuarantineRequest,
) -> Result<QuarantinedPrincipal> {
    let ts = now_ms();
    let rec = QuarantinedPrincipal {
        principal_id: req.principal_id.clone(),
        reason: req.reason.clone(),
        incident_id: req
            .incident_id
            .clone()
            .unwrap_or_else(|| format!("inc-{ts}")),
        worm_lock_id: req.worm_lock_id.clone(),
        quarantined_at_ms: ts,
        quarantined_by: req
            .quarantined_by
            .clone()
            .unwrap_or_else(|| "gamja-cli".to_owned()),
    };
    rec.validate()?;
    let mut key = Vec::with_capacity(QUARANTINE_PREFIX.len() + rec.principal_id.len());
    key.extend_from_slice(QUARANTINE_PREFIX);
    key.extend_from_slice(rec.principal_id.as_bytes());
    let encoded = serde_json::to_vec(&rec).map_err(|e| Error::Backend(Box::new(e)))?;
    store.transaction_wait(WRITE_WAIT, |tx| tx.put(&key, &encoded))?;
    Ok(rec)
}

pub(super) fn local_unquarantine(
    store: &Arc<Store>,
    principal_id: &str,
) -> Result<QuarantinedPrincipal> {
    let mut key = Vec::with_capacity(QUARANTINE_PREFIX.len() + principal_id.len());
    key.extend_from_slice(QUARANTINE_PREFIX);
    key.extend_from_slice(principal_id.as_bytes());
    let Some(raw) = store.get(&key)? else {
        return Err(Error::NotFound);
    };
    let rec: QuarantinedPrincipal = serde_json::from_slice(&raw)
        .map_err(|_| Error::Corruption("corrupt local quarantine record".into()))?;
    store.transaction_wait(WRITE_WAIT, |tx| tx.delete(&key))?;
    Ok(rec)
}

pub(super) fn local_unquarantine_present(
    store: &Arc<Store>,
    principal_id: &str,
    out_fmt: OutputFormat,
) -> Result<()> {
    let removed = local_unquarantine(store, principal_id)?;
    out_fmt.present(&json!({ "unquarantined": true, "principal": removed }))
}

pub(super) fn local_worm_list(store: Arc<Store>, out_fmt: OutputFormat) -> Result<()> {
    let locks = WormLockStore::new(store).list_worm_locks()?;
    out_fmt.present(&json!({ "active_worm_locks": locks }))
}

pub(super) fn local_worm_seal(
    store: Arc<Store>,
    req: SealWormRequest,
    ts: u64,
    fallback_actor: String,
    out_fmt: OutputFormat,
) -> Result<()> {
    let worm = WormLockStore::new(store);
    let lid = req
        .lock_id
        .clone()
        .unwrap_or_else(|| format!("worm-{}-{}", req.base_generation, req.snapshot_id));
    let lock = worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: lid,
        scope: req.scope,
        snapshot_id: req.snapshot_id,
        branch_id: req.branch_id,
        base_generation: req.base_generation,
        sealed_at_ms: ts,
        retain_secs: req.retain_secs,
        reason: req.reason,
        principal_id: req.principal_id,
        sealed_by: req.sealed_by.unwrap_or(fallback_actor),
        objects: Vec::new(),
        pinned_receipts: Vec::new(),
    })?;
    out_fmt.present(&lock)
}

pub(super) fn local_worm_restore(
    store: Arc<Store>,
    lock_id: &str,
    out_fmt: OutputFormat,
) -> Result<()> {
    let restored = WormLockStore::new(store).restore_from_worm_lock(lock_id)?;
    out_fmt.present(&json!({
        "restored": true,
        "lock": restored.lock,
        "verified_objects": restored.verified_objects,
        "verified_bytes": restored.verified_bytes,
        "manifest_blake3_hex": restored.manifest_blake3_hex,
    }))
}
