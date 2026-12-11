//! Canonical `auth::Authority` security-sync loop shared by every stateless protocol gateway.
//!
//! [`sync_authority_security_state`] is the single owner of advancing
//! `Authorizer::last_security_sync_ms`, recording sync freshness only when the composite
//! quarantine + revocation-epoch + authz-epoch pass succeeds (`SecuritySyncStatus::all_ok`).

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
///
/// Advances `authority`'s `last_security_sync_ms` ONLY when all three hooks succeed
/// (`status.all_ok()`), preventing partial-sync staleness masking.
pub fn sync_authority_security_state(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    authority: &Authority,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    let (status, res) = sync_security_state_tracked(
        tracker,
        pool,
        apply_quarantine,
        || authority.sync_revocation_epoch().map(|_| ()),
        || authority.sync_authz_epoch().map(|_| ()),
    );
    if status.all_ok() {
        authority.record_security_sync_at(tracker.last_sync_at_ms());
    }
    (status, res)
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

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{ToggleShieldTable, mount_shield_table, test_mtls},
        *,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, start_multiplex_tls,
    };

    struct AuthoritySyncFixture {
        _agent: transport::ServerHandle,
        shield_table: Arc<ToggleShieldTable>,
        pool: AgentPool,
        authority: Arc<Authority>,
    }

    async fn setup_fixture() -> Result<AuthoritySyncFixture> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let make_cfg = || -> Result<auth::Config> {
            let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
            cfg.network.allow_insecure_loopback = true;
            Ok(cfg)
        };

        // Seed `_gamja.auth.sessions` through the Console-owned credential-authority writer
        // (`Authority::new`), then open the read-only gateway handle (`Authority::open_readonly`)
        // under the `GatewayS3` peer cert—matching the production stateless-gateway contract (#968).
        let (console_cert, console_key) =
            mtls.issue_client(12, pki::PeerRole::Console, "console-1")?;
        let console_pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &console_cert, &console_key)?,
        )?;
        let seeder = Authority::new(console_pool.platform_tables(), make_cfg()?).await?;
        drop(seeder);
        drop(console_pool);

        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let authority = Authority::open_readonly(pool.platform_tables(), make_cfg()?).await?;
        Ok(AuthoritySyncFixture {
            _agent: agent,
            shield_table,
            pool,
            authority,
        })
    }

    fn quarantine_record(principal_id: &str) -> QuarantinedPrincipal {
        serde_json::from_value(serde_json::json!({
            "principal_id": principal_id,
            "reason": "ransomware",
            "worm_lock_id": null,
            "incident_id": format!("inc-{principal_id}"),
            "quarantined_at_ms": 10,
            "quarantined_by": "controller",
        }))
        .expect("valid quarantine fixture")
    }

    #[tokio::test]
    async fn sync_authority_security_state_applies_new_state_and_records_sync_once() -> Result<()> {
        let fx = setup_fixture().await?;
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("alice")])?;
        let tracker = SecuritySyncTracker::new(0, super::super::DEFAULT_SECURITY_MAX_STALENESS_MS);
        let before_auth_sync_ms = fx.authority.last_security_sync_ms();
        tokio::time::sleep(Duration::from_millis(2)).await;

        let apply_calls = AtomicUsize::new(0);
        let get_calls_before = fx.shield_table.get_item_calls.load(Ordering::Acquire);
        let (status, res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                fx.authority.replace_quarantine_list(records)
            });
        res?;
        assert!(status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 1);
        assert!(fx.authority.is_quarantined("alice"));
        assert!(tracker.last_sync_at_ms() > 0);
        assert!(fx.authority.last_security_sync_ms() > before_auth_sync_ms);

        // One pass performs: quarantine rev before + rev after (2), revocation epoch (1), and the
        // authz epoch = policy epoch + resource epoch (2) = 5 gets.
        let get_calls_delta =
            fx.shield_table.get_item_calls.load(Ordering::Acquire) - get_calls_before;
        assert_eq!(
            get_calls_delta, 5,
            "expected exactly one revocation and one authz epoch sync (no double sync)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sync_authority_security_state_preserves_state_on_error_and_retries_next_tick()
    -> Result<()> {
        let fx = setup_fixture().await?;
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("alice")])?;
        let tracker = SecuritySyncTracker::new(0, super::super::DEFAULT_SECURITY_MAX_STALENESS_MS);

        let (status, res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        res?;
        assert!(status.all_ok());
        assert!(fx.authority.is_quarantined("alice"));
        let last_good_sync_ms = tracker.last_sync_at_ms();
        let last_good_auth_sync_ms = fx.authority.last_security_sync_ms();

        // Inject a transient authority backend failure and mutate quarantine state behind it.
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("bob")])?;
        fx.shield_table
            .get_item_error_mode
            .store(1, Ordering::Release);

        let (err_status, err_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        assert!(err_res.is_err());
        assert!(!err_status.all_ok());
        assert!(!err_status.revocation_ok);
        assert!(!err_status.authz_epoch_ok);
        assert!(
            fx.authority.is_quarantined("alice"),
            "last-known quarantine state must be preserved on error"
        );
        assert!(!fx.authority.is_quarantined("bob"));
        assert_eq!(tracker.last_sync_at_ms(), last_good_sync_ms);
        assert_eq!(fx.authority.last_security_sync_ms(), last_good_auth_sync_ms);

        // Clear the error and verify the next tick retries and applies the new state.
        fx.shield_table
            .get_item_error_mode
            .store(0, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(2)).await;
        let (retry_status, retry_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        retry_res?;
        assert!(retry_status.all_ok());
        assert!(!fx.authority.is_quarantined("alice"));
        assert!(fx.authority.is_quarantined("bob"));
        assert!(tracker.last_sync_at_ms() > last_good_sync_ms);
        assert!(fx.authority.last_security_sync_ms() > last_good_auth_sync_ms);
        Ok(())
    }

    #[tokio::test]
    async fn sync_authority_security_state_fails_closed_on_follower_conflict_and_unavailable()
    -> Result<()> {
        let fx = setup_fixture().await?;
        let tracker = SecuritySyncTracker::new(0, 1_000);
        let initial_auth_sync_ms = fx.authority.last_security_sync_ms();

        for mode in [2u8, 3u8] {
            fx.shield_table
                .get_item_error_mode
                .store(mode, Ordering::Release);
            let (status, res) =
                sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                    fx.authority.replace_quarantine_list(records)
                });
            assert!(res.is_err(), "mode {mode} must fail closed");
            assert!(!status.all_ok());
            assert_eq!(tracker.last_sync_at_ms(), 0);
            assert!(
                tracker.is_stale_configured(model::time::now_ms()),
                "stale tracker must remain stale on conflict/unavailable"
            );
            assert_eq!(
                fx.authority.last_security_sync_ms(),
                initial_auth_sync_ms,
                "authority sync timestamp must not advance on conflict/unavailable"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn spawn_authority_security_sync_runs_and_stops_cleanly_on_shutdown() -> Result<()> {
        let fx = setup_fixture().await?;
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("charlie")])?;
        let tracker = Arc::new(SecuritySyncTracker::new(
            0,
            super::super::DEFAULT_SECURITY_MAX_STALENESS_MS,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let handle = spawn_authority_security_sync(
            "test-gw",
            stop_rx,
            Arc::clone(&tracker),
            fx.pool.clone(),
            Arc::clone(&fx.authority),
            Authority::replace_quarantine_list,
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !fx.authority.is_quarantined("charlie") {
            assert!(
                tokio::time::Instant::now() < deadline,
                "spawned security-sync loop did not apply initial state in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(tracker.last_sync_at_ms() > 0);

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("spawned security-sync loop did not stop cleanly on shutdown")
            .expect("spawned security-sync task panicked");
        Ok(())
    }

    #[tokio::test]
    async fn sync_authority_security_state_quarantine_only_failure_does_not_mask_staleness()
    -> Result<()> {
        let fx = setup_fixture().await?;
        let tracker = SecuritySyncTracker::new(0, 1_000);

        // Initial healthy sync establishes baseline timestamps.
        let (ok_status, ok_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        ok_res?;
        assert!(ok_status.all_ok());
        let last_good_tracker_ms = tracker.last_sync_at_ms();
        let last_good_auth_ms = fx.authority.last_security_sync_ms();
        assert_eq!(last_good_tracker_ms, last_good_auth_ms);

        // Inject a quarantine-only failure (shield query fails while revocation/authz get_item succeeds).
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("mallory")])?;
        fx.shield_table.fail_queries.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(2)).await;

        let (partial_status, partial_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        assert!(partial_res.is_err());
        assert!(!partial_status.quarantine_ok);
        assert!(partial_status.revocation_ok);
        assert!(partial_status.authz_epoch_ok);
        assert!(!partial_status.all_ok());

        // Neither tracker nor authority sync timestamp may advance on partial failure.
        assert_eq!(
            tracker.last_sync_at_ms(),
            last_good_tracker_ms,
            "quarantine-only failure must not advance tracker timestamp"
        );
        assert_eq!(
            fx.authority.last_security_sync_ms(),
            last_good_auth_ms,
            "quarantine-only failure must not mask staleness by advancing authority sync timestamp"
        );
        assert!(
            tracker.is_stale_configured(last_good_tracker_ms.saturating_add(1_001)),
            "tracker must trip fail-closed staleness once max_staleness_ms elapses"
        );
        Ok(())
    }
}
