//! Control-plane Ransomware Shield & WORM Retention Lock service backed by [`ConsensusEngine`].

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::ControllerCommand,
};
use contracts::{
    controller::PeerRole,
    security_shield::{
        MAX_SHIELD_ID_BYTES, MAX_WORM_RETAIN_SECS, QuarantinedPrincipal, ShieldPolicy,
        ShieldStatusReply, WormLockRecord,
    },
};
use model::{Error, Result};
use transport::{
    QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest, UnquarantineReply,
    pki::unix_now_ms,
};

/// Synchronous control-plane Ransomware Shield & WORM lock service backed by controller Raft state.
pub struct ControllerShieldService<'a> {
    consensus: &'a ConsensusEngine,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerShieldService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            consensus,
            actor: actor.into(),
            actor_role,
        }
    }

    fn map_propose_err(err: ProposeError) -> Error {
        match err {
            ProposeError::NotLeader(_) | ProposeError::NoQuorum(_) => {
                Error::ResourceExhausted("controller leader or quorum unavailable".into())
            }
            ProposeError::Other(e) => e,
        }
    }

    fn audit(&self, now_ms: u64, action: &str, target: &str, detail: String) -> AuditInput {
        AuditInput {
            timestamp_ms: now_ms,
            actor: self.actor.clone(),
            actor_role: self.actor_role,
            action: action.to_owned(),
            target: target.to_owned(),
            confirmation_digest: None,
            outcome: "ok".to_owned(),
            detail,
        }
    }

    /// Fetch the unified Ransomware Shield status (policy, WORM locks, quarantine list, alert counter).
    pub fn status(&self) -> Result<ShieldStatusReply> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        Ok(self.consensus.store().shield_status())
    }

    /// Update the persisted Ransomware Shield policy across controller quorum.
    pub fn update_policy(&self, policy: &ShieldPolicy) -> Result<ShieldPolicy> {
        policy.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "shield_policy_update",
            "shield-policy",
            format!(
                "enabled={} auto_worm={} auto_quarantine={}",
                policy.enabled, policy.auto_worm_freeze, policy.auto_quarantine_principal
            ),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::UpsertShieldPolicy {
                policy: Box::new(policy.clone()),
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok((*self.consensus.store().shield_policy()).clone())
    }

    /// Seal a fail-closed immutable WORM snapshot lock across controller quorum.
    pub fn seal_worm_snapshot(&self, req: &SealWormRequest) -> Result<WormLockRecord> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let sealed_at_ms = req.sealed_at_ms.unwrap_or(now_ms);
        let retain_until_ms = match req.retain_until_ms {
            Some(ts) => ts,
            None => sealed_at_ms
                .checked_add(req.retain_secs.saturating_mul(1_000))
                .ok_or(Error::InvalidArgument("worm retain_until_ms overflow"))?,
        };
        if retain_until_ms < sealed_at_ms
            || retain_until_ms.saturating_sub(sealed_at_ms) > MAX_WORM_RETAIN_SECS * 1_000
        {
            return Err(Error::InvalidArgument(
                "worm retain_until_ms exceeds retention bounds",
            ));
        }
        let lock_id = match &req.lock_id {
            Some(id) => id.clone(),
            None => derive_worm_lock_id(req.base_generation, &req.snapshot_id),
        };
        let sealed_by = req.sealed_by.clone().unwrap_or_else(|| self.actor.clone());
        let lock = WormLockRecord {
            lock_id: lock_id.clone(),
            scope: req.scope.clone(),
            snapshot_id: req.snapshot_id.clone(),
            branch_id: req.branch_id.clone(),
            base_generation: req.base_generation,
            retain_until_ms,
            sealed_at_ms,
            reason: req.reason.clone(),
            principal_id: req.principal_id.clone(),
            sealed_by,
        };
        lock.validate()?;
        let audit = self.audit(
            now_ms,
            "shield_worm_seal",
            &lock.lock_id,
            format!(
                "scope={} snap={} gen={} retain_until_ms={}",
                lock.scope, lock.snapshot_id, lock.base_generation, lock.retain_until_ms
            ),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::SealWormSnapshot {
                lock: Box::new(lock),
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        self.consensus
            .store()
            .get_worm_lock(&lock_id)
            .map(|l| (*l).clone())
    }

    /// Record an audited human-approved restoration from a verified WORM snapshot lock.
    pub fn restore_worm_snapshot(&self, req: &RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let lock = (*self.consensus.store().get_worm_lock(&req.lock_id)?).clone();
        let target_scope = req
            .target_scope
            .clone()
            .unwrap_or_else(|| lock.scope.clone());
        let target_generation = req.target_generation.unwrap_or(lock.base_generation);
        let reason = req
            .reason
            .clone()
            .unwrap_or_else(|| "operator-approved WORM snapshot restore".to_owned());
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "shield_worm_restore",
            &lock.lock_id,
            format!("target_scope={target_scope} target_gen={target_generation}"),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::RestoreWormSnapshot {
                lock_id: lock.lock_id.clone(),
                target_scope: target_scope.clone(),
                target_generation,
                reason,
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(RestoreWormReply {
            restored: true,
            lock,
            target_scope,
            target_generation,
            restored_at_ms: now_ms,
        })
    }

    /// Delete/expire an immutable WORM snapshot lock ONLY when server `now_ms >= retain_until_ms`.
    pub fn delete_worm_lock(&self, lock_id: &str) -> Result<WormLockRecord> {
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let prior = (*self.consensus.store().get_worm_lock(lock_id)?).clone();
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "shield_worm_delete",
            lock_id,
            format!("retain_until_ms={} now_ms={now_ms}", prior.retain_until_ms),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::DeleteWormSnapshot {
                lock_id: lock_id.to_owned(),
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(prior)
    }

    /// Quarantine an offending principal across controller quorum.
    pub fn quarantine_principal(&self, req: &QuarantineRequest) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let incident_id = req
            .incident_id
            .clone()
            .unwrap_or_else(|| format!("inc-{now_ms}"));
        let quarantined_by = req
            .quarantined_by
            .clone()
            .unwrap_or_else(|| self.actor.clone());
        let record = QuarantinedPrincipal {
            principal_id: req.principal_id.clone(),
            reason: req.reason.clone(),
            incident_id,
            worm_lock_id: req.worm_lock_id.clone(),
            quarantined_at_ms: now_ms,
            quarantined_by,
        };
        record.validate()?;
        let audit = self.audit(
            now_ms,
            "shield_quarantine",
            &record.principal_id,
            format!("incident={} reason={}", record.incident_id, record.reason),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::QuarantinePrincipal {
                record: Box::new(record.clone()),
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(record)
    }

    /// Release a quarantined principal across controller quorum.
    pub fn unquarantine_principal(&self, principal_id: &str) -> Result<UnquarantineReply> {
        if principal_id.trim().is_empty() {
            return Err(Error::InvalidArgument("principal_id must be non-empty"));
        }
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let existing = (*self
            .consensus
            .store()
            .get_quarantined_principal(principal_id)
            .ok_or(Error::NotFound)?)
        .clone();
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "shield_unquarantine",
            principal_id,
            format!("released principal from incident {}", existing.incident_id),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::UnquarantinePrincipal {
                principal_id: principal_id.to_owned(),
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(UnquarantineReply {
            unquarantined: true,
            principal: existing,
        })
    }
}

fn derive_worm_lock_id(base_generation: u64, snapshot_id: &str) -> String {
    let raw = format!("worm-{base_generation}-{snapshot_id}");
    if raw.len() <= MAX_SHIELD_ID_BYTES {
        raw
    } else {
        raw[..MAX_SHIELD_ID_BYTES].to_owned()
    }
}
