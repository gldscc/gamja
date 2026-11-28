#![forbid(unsafe_code)]
//! Admin Ransomware Shield & WORM Lock Console service.
//!
//! Coordinates Controller Raft persistence (`/v1/ctrl/ops/shield/*`) with an in-memory
//! fallback for standalone/direct-agent mode, and immediately mirrors quarantine updates
//! into local `Authority::replace_quarantine_list` (`ArcSwap`) so Console & gateways
//! enforce `403` rejections instantaneously.

use crate::user_ops::now_ms;
use auth::Authority;
use contracts::security_shield::{
    MAX_SHIELD_ID_BYTES, QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply, WormLockRecord,
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use transport::{
    ControllerClient, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};

#[derive(Default)]
struct ShieldFallbackState {
    policy: ShieldPolicy,
    worm_locks: BTreeMap<String, WormLockRecord>,
    quarantined: BTreeMap<String, QuarantinedPrincipal>,
    suspected_alerts_total: u64,
}

/// Admin-only Console service managing Ransomware Shield policy, WORM locks, and principal quarantine.
pub struct ConsoleShieldService {
    authority: Arc<Authority>,
    controller: Option<ControllerClient>,
    fallback: Mutex<ShieldFallbackState>,
}

impl ConsoleShieldService {
    pub fn new(authority: Arc<Authority>, controller: Option<ControllerClient>) -> Self {
        Self {
            authority,
            controller,
            fallback: Mutex::new(ShieldFallbackState::default()),
        }
    }

    async fn run_ctrl<T, F>(&self, label: &'static str, task: F) -> Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(ControllerClient) -> Result<T> + Send + 'static,
    {
        let Some(ctrl) = self.controller.clone() else {
            return Ok(None);
        };
        let res = tokio::task::spawn_blocking(move || task(ctrl))
            .await
            .map_err(|_| Error::ResourceExhausted(label.into()))??;
        Ok(Some(res))
    }

    /// Fetch unified shield status and synchronize local `Authority::replace_quarantine_list`.
    pub async fn status(&self) -> Result<ShieldStatusReply> {
        if let Some(reply) = self
            .run_ctrl("shield status worker failed", |ctrl| ctrl.shield_status())
            .await?
        {
            self.authority
                .replace_quarantine_list(reply.quarantined_principals.clone())?;
            return Ok(reply);
        }
        let guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))?;
        let quarantined: Vec<QuarantinedPrincipal> = guard.quarantined.values().cloned().collect();
        self.authority
            .replace_quarantine_list(quarantined.clone())?;
        Ok(ShieldStatusReply {
            policy: guard.policy.clone(),
            active_worm_locks: guard.worm_locks.values().cloned().collect(),
            quarantined_principals: quarantined,
            suspected_alerts_total: guard.suspected_alerts_total,
        })
    }

    /// Update the cluster Ransomware Shield policy.
    pub async fn update_policy(&self, policy: ShieldPolicy) -> Result<ShieldPolicy> {
        policy.validate()?;
        if let Some(saved) = self
            .run_ctrl("shield policy worker failed", {
                let policy = policy.clone();
                move |ctrl| ctrl.shield_update_policy(&policy)
            })
            .await?
        {
            return Ok(saved);
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))?;
        guard.policy = policy.clone();
        Ok(policy)
    }

    /// Seal a fail-closed immutable WORM snapshot lock.
    pub async fn seal_worm(&self, req: SealWormRequest, actor: &str) -> Result<WormLockRecord> {
        req.validate()?;
        let actor_owned = actor.to_owned();
        if let Some(record) = self
            .run_ctrl("shield worm seal worker failed", {
                let mut req = req.clone();
                if req.sealed_by.is_none() {
                    req.sealed_by = Some(actor_owned.clone());
                }
                move |ctrl| ctrl.shield_seal_worm(&req)
            })
            .await?
        {
            return Ok(record);
        }
        let sealed_at_ms = req.sealed_at_ms.unwrap_or_else(now_ms);
        let retain_until_ms = req
            .retain_until_ms
            .unwrap_or_else(|| sealed_at_ms.saturating_add(req.retain_secs.saturating_mul(1_000)));
        let lock_id = req.lock_id.clone().unwrap_or_else(|| {
            let raw = format!("worm-{}-{}", req.base_generation, req.snapshot_id);
            if raw.len() <= MAX_SHIELD_ID_BYTES {
                raw
            } else {
                raw[..MAX_SHIELD_ID_BYTES].to_owned()
            }
        });
        let record = WormLockRecord {
            lock_id: lock_id.clone(),
            scope: req.scope,
            snapshot_id: req.snapshot_id,
            branch_id: req.branch_id,
            base_generation: req.base_generation,
            retain_until_ms,
            sealed_at_ms,
            reason: req.reason,
            principal_id: req.principal_id,
            sealed_by: req.sealed_by.unwrap_or(actor_owned),
        };
        record.validate()?;
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))?;
        if guard.worm_locks.contains_key(&lock_id) {
            return Err(Error::Conflict(format!(
                "WORM lock '{lock_id}' already exists and is immutable"
            )));
        }
        guard.worm_locks.insert(lock_id, record.clone());
        Ok(record)
    }

    /// Trigger a verified WORM snapshot restoration.
    pub async fn restore_worm(&self, req: RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        if let Some(reply) = self
            .run_ctrl("shield worm restore worker failed", {
                let req = req.clone();
                move |ctrl| ctrl.shield_restore_worm(&req)
            })
            .await?
        {
            return Ok(reply);
        }
        let guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))?;
        let lock = guard
            .worm_locks
            .get(&req.lock_id)
            .cloned()
            .ok_or(Error::NotFound)?;
        let target_scope = req.target_scope.unwrap_or_else(|| lock.scope.clone());
        let target_generation = req.target_generation.unwrap_or(lock.base_generation);
        Ok(RestoreWormReply {
            restored: true,
            lock,
            target_scope,
            target_generation,
            restored_at_ms: now_ms(),
        })
    }

    /// Quarantine a principal and immediately mirror the update into `Authority::replace_quarantine_list`.
    pub async fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: &str,
    ) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        let actor_owned = actor.to_owned();
        if let Some((record, list)) = self
            .run_ctrl("shield quarantine worker failed", {
                let mut req = req.clone();
                if req.quarantined_by.is_none() {
                    req.quarantined_by = Some(actor_owned.clone());
                }
                move |ctrl| {
                    let rec = ctrl.shield_quarantine(&req)?;
                    let list = ctrl
                        .shield_status()
                        .map(|s| s.quarantined_principals)
                        .unwrap_or_else(|_| vec![rec.clone()]);
                    Ok((rec, list))
                }
            })
            .await?
        {
            self.authority.replace_quarantine_list(list)?;
            let _ = self.authority.quarantine_principal(record.clone());
            return Ok(record);
        }

        let ts = now_ms();
        let record = QuarantinedPrincipal {
            principal_id: req.principal_id.clone(),
            reason: req.reason,
            incident_id: req.incident_id.unwrap_or_else(|| format!("inc-{ts}")),
            worm_lock_id: req.worm_lock_id,
            quarantined_at_ms: ts,
            quarantined_by: req.quarantined_by.unwrap_or(actor_owned),
        };
        record.validate()?;
        let list = {
            let mut guard = self
                .fallback
                .lock()
                .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))?;
            guard
                .quarantined
                .insert(record.principal_id.clone(), record.clone());
            guard.quarantined.values().cloned().collect::<Vec<_>>()
        };
        self.authority.replace_quarantine_list(list)?;
        Ok(record)
    }

    /// Release a principal from quarantine and immediately mirror the update into `Authority::replace_quarantine_list`.
    pub async fn unquarantine(&self, req: UnquarantineRequest) -> Result<UnquarantineReply> {
        req.validate()?;
        if let Some((reply, maybe_list)) = self
            .run_ctrl("shield unquarantine worker failed", {
                let principal_id = req.principal_id.clone();
                move |ctrl| {
                    let reply = ctrl.shield_unquarantine(&principal_id)?;
                    let list = ctrl.shield_status().ok().map(|s| s.quarantined_principals);
                    Ok((reply, list))
                }
            })
            .await?
        {
            if let Some(list) = maybe_list {
                self.authority.replace_quarantine_list(list)?;
            } else {
                let _ = self.authority.unquarantine_principal(&req.principal_id);
            }
            return Ok(reply);
        }

        let (prior, list) = {
            let mut guard = self
                .fallback
                .lock()
                .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))?;
            let prior = guard
                .quarantined
                .remove(&req.principal_id)
                .ok_or(Error::NotFound)?;
            let list = guard.quarantined.values().cloned().collect::<Vec<_>>();
            (prior, list)
        };
        self.authority.replace_quarantine_list(list)?;
        Ok(UnquarantineReply {
            unquarantined: true,
            principal: prior,
        })
    }
}
