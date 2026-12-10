//! Canonical `auth::Authority` security-sync loop shared by every stateless protocol gateway.
//!
//! [`auth::Authority::sync_authz_epoch`] is the single owner of
//! `Authorizer::record_security_sync`; gateways never record the sync timestamp themselves.

use super::{
    DEFAULT_SECURITY_SYNC_INTERVAL, SecuritySyncStatus, SecuritySyncTracker,
    sync_security_state_tracked,
};
use auth::Authority;
use contracts::security_shield::QuarantinedPrincipal;
use model::Result;
use std::sync::Arc;
use tokio::{sync::watch, task::JoinHandle};
use transport::AgentPool;

/// Run one tracked quarantine + revocation-epoch + authz-epoch sync pass against `authority`.
pub fn sync_authority_security_state(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    authority: &Authority,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    sync_security_state_tracked(
        tracker,
        pool,
        apply_quarantine,
        || authority.sync_revocation_epoch().map(|_| ()),
        || authority.sync_authz_epoch().map(|_| ()),
    )
}

/// Spawn the canonical periodic `security-sync` task for a gateway `authority`.
///
/// `apply_quarantine` installs decoded quarantine records; most gateways pass
/// [`Authority::replace_quarantine_list`].
pub fn spawn_authority_security_sync<Q>(
    component: &'static str,
    stopping: watch::Receiver<bool>,
    tracker: Arc<SecuritySyncTracker>,
    pool: AgentPool,
    authority: Arc<Authority>,
    apply_quarantine: Q,
) -> JoinHandle<()>
where
    Q: Fn(&Authority, Vec<QuarantinedPrincipal>) -> Result<()> + Send + Sync + 'static,
{
    crate::runtime::spawn_periodic_blocking_task(
        component,
        "security-sync",
        DEFAULT_SECURITY_SYNC_INTERVAL,
        stopping,
        move || {
            sync_authority_security_state(&tracker, &pool, &authority, |records| {
                apply_quarantine(&authority, records)
            })
            .1
        },
    )
}
