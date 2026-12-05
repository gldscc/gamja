//! DIP-clean stateless gateway security synchronization SSOT.
//!
//! Keeps `gateway-kit` decoupled from `auth` while providing one canonical authority for:
//! - loading and applying principal quarantine lists from [`transport::AgentPool`];
//! - running quarantine sync alongside an injected revocation-epoch sync hook so transient
//!   quarantine load failures never short-circuit revocation-epoch invalidation.

use contracts::{QuarantineSet, security_shield::QuarantinedPrincipal};
use model::Result;
use transport::AgentPool;

/// Fetch the current quarantine list from `pool` and atomically replace `target` if present.
///
/// Returns `Ok(())` when `quarantine_list` is absent (`Ok(None)`) or after `target` is updated.
pub fn sync_quarantine(pool: &AgentPool, target: &QuarantineSet) -> Result<()> {
    sync_quarantine_with(pool, |records| target.replace_list(records))
}

/// Fetch the current quarantine list from `pool` and pass it to `apply_quarantine` when present.
///
/// Gateways whose quarantine state lives behind an injected target (such as `auth::Authority` or
/// dual `QuarantineSet` + `auth::Authority` state) use this hook so `gateway-kit` remains
/// decoupled from `auth`.
pub fn sync_quarantine_with(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> Result<()> {
    if let Some(records) = pool.load_quarantine_list()? {
        apply_quarantine(records)?;
    }
    Ok(())
}

/// Resiliently synchronize both quarantine state and revocation epoch in a single pass.
///
/// Both [`sync_quarantine_with`] and `sync_revocation` execute unconditionally so a transient
/// shield-store failure never short-circuits auth revocation invalidation (and vice versa).
/// Returns the first failure encountered, if any.
pub fn sync_quarantine_and_revocation(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let quarantine_res = sync_quarantine_with(pool, apply_quarantine);
    let revocation_res = sync_revocation();
    quarantine_res.and(revocation_res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        StateCondition, StateMutation, StatePage, StateStore, StateValue,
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
    fn sync_quarantine_and_revocation_updates_and_preserves_state_resiliently() -> Result<()> {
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
        sync_quarantine(&pool, &quarantine)?;
        assert!(!quarantine.is_quarantined("alice"));

        // 2. Populated quarantine_list updates target via sync_quarantine and revocation hook runs.
        let payload = br#"[{"principal_id":"alice","reason":"ransomware","worm_lock_id":null,"incident_id":"inc-gk-1","quarantined_at_ms":10,"quarantined_by":"controller"}]"#;
        shield_state.save(QUARANTINE_LIST_KEY, payload)?;

        let revocations = AtomicUsize::new(0);
        sync_quarantine_and_revocation(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        )?;
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 1);

        // 3. Transient quarantine failure preserves last-known quarantine AND still runs revocation.
        shield_state.fail_loads.store(true, Ordering::Release);
        let err = sync_quarantine_and_revocation(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);

        // 4. Revocation failure still lets quarantine update succeed and returns Err.
        shield_state.save(QUARANTINE_LIST_KEY, b"[]")?;
        shield_state.fail_loads.store(false, Ordering::Release);
        let rev_err = sync_quarantine_and_revocation(
            &pool,
            |records| quarantine.replace_list(records),
            || Err(Error::backend_message("transient identity state failure")),
        );
        assert!(rev_err.is_err());
        assert!(!quarantine.is_quarantined("alice"));

        agent.shutdown()?;
        Ok(())
    }
}
