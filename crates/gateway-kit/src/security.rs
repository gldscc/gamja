//! DIP-clean stateless gateway security synchronization SSOT.
//!
//! Keeps `gateway-kit` decoupled from `auth` while providing one canonical authority for:
//! - loading and applying principal quarantine lists from [`transport::AgentPool`];
//! - running quarantine sync alongside an injected revocation-epoch sync hook so transient
//!   quarantine load failures never short-circuit revocation-epoch invalidation.

use contracts::{StateStore, security_shield::QuarantinedPrincipal, state};
use model::Result;
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::AgentPool;

/// Default interval between stateless gateway security sync ticks (`1s`).
pub const DEFAULT_SECURITY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Default maximum allowable gap between security state syncs (`120s`).
pub const DEFAULT_SECURITY_MAX_STALENESS_MS: u64 = 120_000;

/// Per-component result status returned from a unified security sync pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecuritySyncStatus {
    pub quarantine_ok: bool,
    pub revocation_ok: bool,
    pub authz_epoch_ok: bool,
}

impl SecuritySyncStatus {
    /// True only when quarantine, revocation epoch, and authz epoch all synchronized cleanly.
    pub const fn all_ok(self) -> bool {
        self.quarantine_ok && self.revocation_ok && self.authz_epoch_ok
    }
}

/// Lock-free tracker monitoring gateway security sync freshness (default `120s` threshold).
#[derive(Debug)]
pub struct SecuritySyncTracker {
    last_sync_at_ms: AtomicU64,
    max_staleness_ms: u64,
}

impl SecuritySyncTracker {
    pub fn new(now_ms: u64, max_staleness_ms: u64) -> Self {
        Self {
            last_sync_at_ms: AtomicU64::new(now_ms),
            max_staleness_ms,
        }
    }

    pub fn with_default_staleness(now_ms: u64) -> Self {
        Self::new(now_ms, DEFAULT_SECURITY_MAX_STALENESS_MS)
    }

    pub fn last_sync_at_ms(&self) -> u64 {
        self.last_sync_at_ms.load(Ordering::Acquire)
    }

    pub const fn max_staleness_ms(&self) -> u64 {
        self.max_staleness_ms
    }

    pub fn record_success(&self, now_ms: u64) {
        self.last_sync_at_ms.fetch_max(now_ms, Ordering::AcqRel);
    }

    /// True if `now_ms - last_sync_at_ms > max_staleness_ms`.
    pub fn is_stale(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_sync_at_ms()) > max_staleness_ms
    }

    /// True if stale against this tracker's configured `max_staleness_ms`.
    pub fn is_stale_configured(&self, now_ms: u64) -> bool {
        self.is_stale(now_ms, self.max_staleness_ms)
    }
}

impl Default for SecuritySyncTracker {
    fn default() -> Self {
        Self::with_default_staleness(model::time::now_ms())
    }
}

/// Shared pooled security state stores resolved from [`AgentPool`] for `auth::Authority` (`#273`).
pub struct GatewaySecurityStates {
    pub identity_state: Arc<dyn StateStore>,
    pub authz_state: Arc<dyn StateStore>,
    pub authz_resource_state: Arc<dyn StateStore>,
}

/// Open the canonical identity, authz, and authz-resource pooled [`StateStore`] handles
/// alongside a [`SecuritySyncTracker`] configured with `security_max_staleness_secs` (`#273`).
pub async fn open_gateway_authority<T, Fut>(
    pool: &AgentPool,
    security_max_staleness_secs: u64,
    init: impl FnOnce(GatewaySecurityStates) -> Fut,
) -> Result<(T, Arc<SecuritySyncTracker>)>
where
    Fut: Future<Output = Result<T>>,
{
    let states = GatewaySecurityStates {
        identity_state: Arc::new(pool.pooled_state(state::IDENTITY_STATE_NS)?),
        authz_state: Arc::new(pool.pooled_state(state::AUTHZ_STATE_NS)?),
        authz_resource_state: Arc::new(pool.pooled_state(state::AUTHZ_RESOURCE_STATE_NS)?),
    };
    let authority = init(states).await?;
    let sync_tracker = Arc::new(SecuritySyncTracker::new(
        model::time::now_ms(),
        security_max_staleness_secs.saturating_mul(1_000),
    ));
    Ok((authority, sync_tracker))
}

fn sync_quarantine_records(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> Result<()> {
    if let Some(records) = pool.load_quarantine_list()? {
        apply_quarantine(records)?;
    }
    Ok(())
}

/// Resiliently synchronize quarantine state, revocation epoch, and authz policy epoch in one pass.
///
/// All three hooks execute unconditionally so a transient failure in one never masks or starves
/// invalidation in the others. Returns the first error encountered, if any.
pub fn sync_security_state(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let quarantine_res = sync_quarantine_records(pool, apply_quarantine);
    let revocation_res = sync_revocation();
    let authz_res = sync_authz_epoch();
    quarantine_res.and(revocation_res).and(authz_res)
}

/// Run [`sync_security_state`] and update `tracker` only when all three hooks succeed.
pub fn sync_security_state_tracked(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    let quarantine_res = sync_quarantine_records(pool, apply_quarantine);
    let revocation_res = sync_revocation();
    let authz_res = sync_authz_epoch();
    let now_ms = model::time::now_ms();
    let status = SecuritySyncStatus {
        quarantine_ok: quarantine_res.is_ok(),
        revocation_ok: revocation_res.is_ok(),
        authz_epoch_ok: authz_res.is_ok(),
    };
    if status.all_ok() {
        tracker.record_success(now_ms);
    }
    (status, quarantine_res.and(revocation_res).and(authz_res))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        QuarantineSet, StateCondition, StateMutation, StatePage, StateStore, StateValue,
        security_shield::{QUARANTINE_LIST_KEY, SHIELD_STATE_NS},
        state::RecordVisit,
    };
    use model::Error;
    use parking_lot::Mutex;
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, StateServices,
        start_multiplex,
    };

    const TEST_TOKEN: &str = "gamja-gateway-kit-sec-unit-tok-32";

    #[derive(Default)]
    struct ToggleShieldState {
        records: Mutex<BTreeMap<String, Vec<u8>>>,
        fail_loads: AtomicBool,
    }

    impl StateStore for ToggleShieldState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            if self.fail_loads.load(Ordering::Acquire) {
                return Err(Error::backend_message("transient shield state failure"));
            }
            Ok(self.records.lock().get(key).cloned().map(StateValue::from))
        }

        fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
            visit(&|key| self.load(key))
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.records.lock().insert(key.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.records.lock().remove(key);
            Ok(())
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut records = self.records.lock();
            if changes.iter().any(|c| {
                matches!(c.condition, StateCondition::Missing) && records.contains_key(&c.key)
            }) {
                return Err(Error::Conflict("exists".into()));
            }
            for change in changes {
                match &change.value {
                    Some(v) => {
                        records.insert(change.key.clone(), v.clone());
                    }
                    None => {
                        records.remove(&change.key);
                    }
                }
            }
            Ok(())
        }
    }

    #[test]
    fn sync_security_state_updates_and_preserves_state_resiliently() -> Result<()> {
        let shield_state = Arc::new(ToggleShieldState::default());
        let agent = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_state(
                StateServices::new().with_namespace(SHIELD_STATE_NS, shield_state.clone()),
            ),
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::loopback(TEST_TOKEN),
        )?;
        let quarantine = QuarantineSet::new();

        // 1. Absent quarantine_list key is a clean no-op.
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        )?;
        assert!(!quarantine.is_quarantined("alice"));

        // 2. Populated quarantine_list updates target via sync_security_state and revocation hook runs.
        let payload = br#"[{"principal_id":"alice","reason":"ransomware","worm_lock_id":null,"incident_id":"inc-gk-1","quarantined_at_ms":10,"quarantined_by":"controller"}]"#;
        shield_state.save(QUARANTINE_LIST_KEY, payload)?;

        let revocations = AtomicUsize::new(0);
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || Ok(()),
        )?;
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 1);

        // 3. Transient quarantine failure preserves last-known quarantine AND still runs revocation.
        shield_state.fail_loads.store(true, Ordering::Release);
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || Ok(()),
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);

        // 4. Revocation failure still lets quarantine update succeed and returns Err.
        shield_state.save(QUARANTINE_LIST_KEY, b"[]")?;
        shield_state.fail_loads.store(false, Ordering::Release);
        let rev_err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Err(Error::backend_message("transient identity state failure")),
            || Ok(()),
        );
        assert!(rev_err.is_err());
        assert!(!quarantine.is_quarantined("alice"));

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_security_state_runs_all_three_hooks_unconditionally_and_tracks_120s_staleness()
    -> Result<()> {
        let tracker = SecuritySyncTracker::with_default_staleness(10_000);
        assert_eq!(
            tracker.max_staleness_ms(),
            DEFAULT_SECURITY_MAX_STALENESS_MS
        );
        assert!(!tracker.is_stale(130_000, DEFAULT_SECURITY_MAX_STALENESS_MS));
        assert!(tracker.is_stale(130_001, DEFAULT_SECURITY_MAX_STALENESS_MS));

        let shield_state = Arc::new(ToggleShieldState::default());
        let agent = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_state(
                StateServices::new().with_namespace(SHIELD_STATE_NS, shield_state.clone()),
            ),
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::loopback(TEST_TOKEN),
        )?;
        shield_state.save(
            QUARANTINE_LIST_KEY,
            br#"[{"principal_id":"bob","reason":"anomaly","worm_lock_id":null,"incident_id":"inc-gk-2","quarantined_at_ms":1,"quarantined_by":"controller"}]"#,
        )?;
        let quarantine = QuarantineSet::new();
        let revocations = AtomicUsize::new(0);
        let authz_syncs = AtomicUsize::new(0);

        // Fail quarantine load: revocation and authz_epoch still execute unconditionally.
        shield_state.fail_loads.store(true, Ordering::Release);
        let (status, err) = sync_security_state_tracked(
            &tracker,
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert!(!status.quarantine_ok);
        assert!(status.revocation_ok);
        assert!(status.authz_epoch_ok);
        assert!(!status.all_ok());
        assert_eq!(revocations.load(Ordering::Acquire), 1);
        assert_eq!(authz_syncs.load(Ordering::Acquire), 1);
        assert_eq!(tracker.last_sync_at_ms(), 10_000);

        // Fail authz_epoch: quarantine still updates cleanly.
        shield_state.fail_loads.store(false, Ordering::Release);
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Err(Error::backend_message("transient authz epoch failure"))
            },
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("bob"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);
        assert_eq!(authz_syncs.load(Ordering::Acquire), 2);

        // All succeed -> tracker updates timestamp.
        let (status, ok) = sync_security_state_tracked(
            &tracker,
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        ok?;
        assert!(status.all_ok());
        assert!(tracker.last_sync_at_ms() >= 10_000);

        agent.shutdown()?;
        Ok(())
    }
}
