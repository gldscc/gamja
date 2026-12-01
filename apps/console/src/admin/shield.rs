#![forbid(unsafe_code)]
//! Admin Ransomware Shield & WORM Lock Console service.
//!
//! Delegates persistence through [`ShieldBackend`] (`ControllerShieldBackend` for
//! Controller Raft persistence vs `InMemoryShieldBackend` for standalone/direct-agent mode),
//! and immediately mirrors quarantine updates into local `Authority::replace_quarantine_list`
//! (`ArcSwap`) so Console & gateways enforce `403` rejections instantaneously.

use crate::shared::{now_ms, proxy_transport::ProxyTransport};
use auth::Authority;
use contracts::security_shield::{
    MAX_SHIELD_ID_BYTES, QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply, WormLockRecord,
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use transport::{
    ControllerClient, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};

pub type ShieldFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Domain port abstracting Controller Raft persistence vs standalone in-memory shield state.
pub trait ShieldBackend: Send + Sync {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply>;
    fn update_policy(&self, policy: ShieldPolicy) -> ShieldFuture<'_, ShieldPolicy>;
    fn seal_worm(&self, req: SealWormRequest, actor: String) -> ShieldFuture<'_, WormLockRecord>;
    fn restore_worm(&self, req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply>;
    fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Vec<QuarantinedPrincipal>)>;
    fn unquarantine(
        &self,
        req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)>;
}

/// Controller-backed Ransomware Shield strategy forwarding mutations to `ControllerClient`.
pub struct ControllerShieldBackend {
    controller: ControllerClient,
}

impl ControllerShieldBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }
}

impl ShieldBackend for ControllerShieldBackend {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("shield status worker failed", move || {
                ctrl.shield_status()
            })
            .await
        })
    }

    fn update_policy(&self, policy: ShieldPolicy) -> ShieldFuture<'_, ShieldPolicy> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("shield policy worker failed", move || {
                ctrl.shield_update_policy(&policy)
            })
            .await
        })
    }

    fn seal_worm(
        &self,
        mut req: SealWormRequest,
        actor: String,
    ) -> ShieldFuture<'_, WormLockRecord> {
        let ctrl = self.controller.clone();
        if req.sealed_by.is_none() {
            req.sealed_by = Some(actor);
        }
        Box::pin(async move {
            ProxyTransport::run_blocking("shield worm seal worker failed", move || {
                ctrl.shield_seal_worm(&req)
            })
            .await
        })
    }

    fn restore_worm(&self, req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("shield worm restore worker failed", move || {
                ctrl.shield_restore_worm(&req)
            })
            .await
        })
    }

    fn quarantine(
        &self,
        mut req: QuarantineRequest,
        actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Vec<QuarantinedPrincipal>)> {
        let ctrl = self.controller.clone();
        if req.quarantined_by.is_none() {
            req.quarantined_by = Some(actor);
        }
        Box::pin(async move {
            ProxyTransport::run_blocking("shield quarantine worker failed", move || {
                let rec = ctrl.shield_quarantine(&req)?;
                let list = ctrl
                    .shield_status()
                    .map(|s| s.quarantined_principals)
                    .unwrap_or_else(|_| vec![rec.clone()]);
                Ok((rec, list))
            })
            .await
        })
    }

    fn unquarantine(
        &self,
        req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)> {
        let ctrl = self.controller.clone();
        let principal_id = req.principal_id;
        Box::pin(async move {
            ProxyTransport::run_blocking("shield unquarantine worker failed", move || {
                let reply = ctrl.shield_unquarantine(&principal_id)?;
                let list = ctrl.shield_status().ok().map(|s| s.quarantined_principals);
                Ok((reply, list))
            })
            .await
        })
    }
}

#[derive(Default)]
struct InMemoryShieldState {
    policy: ShieldPolicy,
    worm_locks: BTreeMap<String, WormLockRecord>,
    quarantined: BTreeMap<String, QuarantinedPrincipal>,
    suspected_alerts_total: u64,
}

/// Standalone / test in-memory Ransomware Shield strategy.
#[derive(Default)]
pub struct InMemoryShieldBackend {
    state: Mutex<InMemoryShieldState>,
}

impl InMemoryShieldBackend {
    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, InMemoryShieldState>> {
        self.state
            .lock()
            .map_err(|_| Error::ResourceExhausted("shield state lock poisoned".into()))
    }
}

impl ShieldBackend for InMemoryShieldBackend {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply> {
        let res = self.lock_state().map(|guard| ShieldStatusReply {
            policy: guard.policy.clone(),
            active_worm_locks: guard.worm_locks.values().cloned().collect(),
            quarantined_principals: guard.quarantined.values().cloned().collect(),
            suspected_alerts_total: guard.suspected_alerts_total,
        });
        Box::pin(async move { res })
    }

    fn update_policy(&self, policy: ShieldPolicy) -> ShieldFuture<'_, ShieldPolicy> {
        let res = self.lock_state().map(|mut guard| {
            guard.policy = policy.clone();
            policy
        });
        Box::pin(async move { res })
    }

    fn seal_worm(&self, req: SealWormRequest, actor: String) -> ShieldFuture<'_, WormLockRecord> {
        let res = (|| {
            let sealed_at_ms = req.sealed_at_ms.unwrap_or_else(now_ms);
            let retain_until_ms = req.retain_until_ms.unwrap_or_else(|| {
                sealed_at_ms.saturating_add(req.retain_secs.saturating_mul(1_000))
            });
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
                sealed_by: req.sealed_by.unwrap_or(actor),
            };
            record.validate()?;
            let mut guard = self.lock_state()?;
            if guard.worm_locks.contains_key(&lock_id) {
                return Err(Error::Conflict(format!(
                    "WORM lock '{lock_id}' already exists and is immutable"
                )));
            }
            guard.worm_locks.insert(lock_id, record.clone());
            Ok(record)
        })();
        Box::pin(async move { res })
    }

    fn restore_worm(&self, req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply> {
        let res = (|| {
            let guard = self.lock_state()?;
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
        })();
        Box::pin(async move { res })
    }

    fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Vec<QuarantinedPrincipal>)> {
        let res = (|| {
            let ts = now_ms();
            let record = QuarantinedPrincipal {
                principal_id: req.principal_id.clone(),
                reason: req.reason,
                incident_id: req.incident_id.unwrap_or_else(|| format!("inc-{ts}")),
                worm_lock_id: req.worm_lock_id,
                quarantined_at_ms: ts,
                quarantined_by: req.quarantined_by.unwrap_or(actor),
            };
            record.validate()?;
            let mut guard = self.lock_state()?;
            guard
                .quarantined
                .insert(record.principal_id.clone(), record.clone());
            let list = guard.quarantined.values().cloned().collect();
            Ok((record, list))
        })();
        Box::pin(async move { res })
    }

    fn unquarantine(
        &self,
        req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)> {
        let res = (|| {
            let mut guard = self.lock_state()?;
            let prior = guard
                .quarantined
                .remove(&req.principal_id)
                .ok_or(Error::NotFound)?;
            let list = guard.quarantined.values().cloned().collect();
            Ok((
                UnquarantineReply {
                    unquarantined: true,
                    principal: prior,
                },
                Some(list),
            ))
        })();
        Box::pin(async move { res })
    }
}

/// Admin-only Console service managing Ransomware Shield policy, WORM locks, and principal quarantine.
pub struct ConsoleShieldService {
    authority: Arc<Authority>,
    backend: Arc<dyn ShieldBackend>,
}

impl ConsoleShieldService {
    pub fn new(authority: Arc<Authority>, controller: Option<ControllerClient>) -> Self {
        let backend: Arc<dyn ShieldBackend> = match controller {
            Some(ctrl) => Arc::new(ControllerShieldBackend::new(ctrl)),
            None => Arc::new(InMemoryShieldBackend::default()),
        };
        Self::with_backend(authority, backend)
    }

    pub fn with_backend(authority: Arc<Authority>, backend: Arc<dyn ShieldBackend>) -> Self {
        Self { authority, backend }
    }

    /// Fetch unified shield status and synchronize local `Authority::replace_quarantine_list`.
    pub async fn status(&self) -> Result<ShieldStatusReply> {
        let reply = self.backend.status().await?;
        self.authority
            .replace_quarantine_list(reply.quarantined_principals.clone())?;
        Ok(reply)
    }

    /// Update the cluster Ransomware Shield policy.
    pub async fn update_policy(&self, policy: ShieldPolicy) -> Result<ShieldPolicy> {
        policy.validate()?;
        self.backend.update_policy(policy).await
    }

    /// Seal a fail-closed immutable WORM snapshot lock.
    pub async fn seal_worm(&self, req: SealWormRequest, actor: &str) -> Result<WormLockRecord> {
        req.validate()?;
        self.backend.seal_worm(req, actor.to_owned()).await
    }

    /// Trigger a verified WORM snapshot restoration.
    pub async fn restore_worm(&self, req: RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.backend.restore_worm(req).await
    }

    /// Quarantine a principal and immediately mirror the update into `Authority::replace_quarantine_list`.
    pub async fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: &str,
    ) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        let (record, list) = self.backend.quarantine(req, actor.to_owned()).await?;
        self.authority.replace_quarantine_list(list)?;
        let _ = self.authority.quarantine_principal(record.clone());
        Ok(record)
    }

    /// Release a principal from quarantine and immediately mirror the update into `Authority::replace_quarantine_list`.
    pub async fn unquarantine(&self, req: UnquarantineRequest) -> Result<UnquarantineReply> {
        req.validate()?;
        let principal_id = req.principal_id.clone();
        let (reply, maybe_list) = self.backend.unquarantine(req).await?;
        if let Some(list) = maybe_list {
            self.authority.replace_quarantine_list(list)?;
        } else {
            let _ = self.authority.unquarantine_principal(&principal_id);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::tests::TestStateStore;

    #[tokio::test]
    async fn in_memory_shield_backend_lifecycle_and_quarantine_mirror() -> Result<()> {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
        cfg.allow_insecure_loopback = true;
        let authority = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
        let svc = ConsoleShieldService::new(Arc::clone(&authority), None);

        let seal: SealWormRequest = serde_json::from_str(
            r#"{"lock_id":"worm-1","scope":"bucket:docs","snapshot_id":"snap-1","base_generation":3,"retain_secs":3600,"principal_id":"alice","reason":"test"}"#,
        )
        .unwrap();
        let locked = svc.seal_worm(seal.clone(), "admin").await?;
        assert_eq!(locked.lock_id, "worm-1");
        assert!(matches!(
            svc.seal_worm(seal, "admin").await,
            Err(Error::Conflict(_))
        ));

        let restored = svc
            .restore_worm(
                serde_json::from_str(r#"{"lock_id":"worm-1","reason":"verify"}"#).unwrap(),
            )
            .await?;
        assert!(restored.restored && restored.target_generation == 3);

        let qreq: QuarantineRequest =
            serde_json::from_str(r#"{"principal_id":"alice","reason":"burst"}"#).unwrap();
        svc.quarantine(qreq, "admin").await?;
        assert!(authority.is_quarantined("alice"));
        assert_eq!(svc.status().await?.quarantined_principals.len(), 1);

        svc.unquarantine(serde_json::from_str(r#"{"principal_id":"alice"}"#).unwrap())
            .await?;
        assert!(!authority.is_quarantined("alice"));
        Ok(())
    }
}
