use super::delta_helpers::apply_arc_map_delta;
use crate::store::commands::StoredExternalAuthConfig;
use contracts::security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord};
use std::{collections::BTreeMap, sync::Arc};

/// External auth (OIDC/SAML/SCIM), Ransomware Shield policy, WORM locks, and quarantined principals.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::store) struct SecuritySnapshot {
    pub(in crate::store) external_auth: Arc<StoredExternalAuthConfig>,
    pub(in crate::store) shield_policy: Arc<ShieldPolicy>,
    pub(in crate::store) worm_locks: Arc<BTreeMap<Arc<str>, Arc<WormLockRecord>>>,
    pub(in crate::store) quarantined_principals: Arc<BTreeMap<Arc<str>, Arc<QuarantinedPrincipal>>>,
    pub(in crate::store) shield_suspected_alerts_total: u64,
}

/// Incremental security, auth, shield, WORM, and quarantine mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::store) struct SecuritySnapshotDelta {
    pub(in crate::store) external_auth: Option<StoredExternalAuthConfig>,
    pub(in crate::store) shield_policy: Option<ShieldPolicy>,
    pub(in crate::store) upsert_worm_locks: Vec<WormLockRecord>,
    pub(in crate::store) delete_worm_locks: Vec<String>,
    pub(in crate::store) upsert_quarantined: Vec<QuarantinedPrincipal>,
    pub(in crate::store) delete_quarantined: Vec<String>,
    pub(in crate::store) shield_suspected_alerts_delta: u64,
}

impl SecuritySnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        if let Some(auth) = other.external_auth {
            self.external_auth = Some(auth);
        }
        if let Some(policy) = other.shield_policy {
            self.shield_policy = Some(policy);
        }
        self.upsert_worm_locks.extend(other.upsert_worm_locks);
        self.delete_worm_locks.extend(other.delete_worm_locks);
        self.upsert_quarantined.extend(other.upsert_quarantined);
        self.delete_quarantined.extend(other.delete_quarantined);
        self.shield_suspected_alerts_delta = self
            .shield_suspected_alerts_delta
            .saturating_add(other.shield_suspected_alerts_delta);
    }
}

impl SecuritySnapshot {
    pub(in crate::store) fn apply_delta(&mut self, delta: SecuritySnapshotDelta) {
        if let Some(auth) = delta.external_auth {
            self.external_auth = Arc::new(auth);
        }
        if let Some(policy) = delta.shield_policy {
            self.shield_policy = Arc::new(policy);
        }
        apply_arc_map_delta(
            &mut self.worm_locks,
            delta.upsert_worm_locks,
            delta.delete_worm_locks,
            |l| l.lock_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.quarantined_principals,
            delta.upsert_quarantined,
            delta.delete_quarantined,
            |q| q.target.principal_id.as_str(),
        );
        self.shield_suspected_alerts_total = self
            .shield_suspected_alerts_total
            .saturating_add(delta.shield_suspected_alerts_delta);
    }
}
