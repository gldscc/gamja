#![forbid(unsafe_code)]
//! Crash-resumable one-shot legacy branch owner migration (`_gamja.console.owners` ->
//! `BranchRef.owner` in `GJBR02` catalog frames).
//!
//! Order of durable operations per legacy row:
//! 1. Parse the branch ID and owner via [`BranchId::parse`] and [`BranchOwner::parse`].
//!    Unparseable legacy values are NOT adopted: the row keeps its legacy state and the
//!    `unparseable_total` counter is incremented (fail closed).
//! 2. Call `BranchPort::adopt_legacy_owner(branch_id, owner)` (CAS set-if-absent; same owner
//!    again is an idempotent no-op so crashing before step 3 safely resumes).
//! 3. Delete the legacy `"branch"` row LAST (`remove_legacy_branch_owner`).
//! 4. Once every row has been adopted, persist the completion marker
//!    (`mark_branch_owner_migration_done`).

use crate::{
    branch_ops::BranchCatalogService, shared::owner_state::OwnerStateBackend,
    user_ops::UserOpsService,
};
use contracts::branch::{BranchFrameFormat, BranchId, BranchOwner};
use gateway_kit::runtime::spawn_blocking_mutation;
use model::{DEFAULT_JITTER_BPS, Error, ExponentialBackoff, JitterSchedule, Result};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;
use tokio::sync::watch;

/// Atomic counters exported on `:9090/metrics` for legacy branch owner migration.
#[derive(Default)]
pub(crate) struct BranchMigrationMetrics {
    adopted_total: AtomicU64,
    deleted_total: AtomicU64,
    unparseable_total: AtomicU64,
    conflict_total: AtomicU64,
    missing_branch_total: AtomicU64,
}

/// Point-in-time snapshot of [`BranchMigrationMetrics`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BranchMigrationMetricsSnapshot {
    pub adopted_total: u64,
    pub deleted_total: u64,
    pub unparseable_total: u64,
    pub conflict_total: u64,
    pub missing_branch_total: u64,
}

impl BranchMigrationMetrics {
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> BranchMigrationMetricsSnapshot {
        BranchMigrationMetricsSnapshot {
            adopted_total: self.adopted_total.load(Ordering::Relaxed),
            deleted_total: self.deleted_total.load(Ordering::Relaxed),
            unparseable_total: self.unparseable_total.load(Ordering::Relaxed),
            conflict_total: self.conflict_total.load(Ordering::Relaxed),
            missing_branch_total: self.missing_branch_total.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn render_openmetrics(&self) -> String {
        format!(
            "# HELP gamja_console_branch_owner_migration_adopted_total Legacy branch owners adopted into GJBR02 frames.\n\
             # TYPE gamja_console_branch_owner_migration_adopted_total counter\n\
             gamja_console_branch_owner_migration_adopted_total {}\n\
             # HELP gamja_console_branch_owner_migration_deleted_total Legacy branch owner rows deleted after adoption.\n\
             # TYPE gamja_console_branch_owner_migration_deleted_total counter\n\
             gamja_console_branch_owner_migration_deleted_total {}\n\
             # HELP gamja_console_branch_owner_migration_unparseable_total Unparseable legacy branch owner rows left unadopted.\n\
             # TYPE gamja_console_branch_owner_migration_unparseable_total counter\n\
             gamja_console_branch_owner_migration_unparseable_total {}\n\
             # HELP gamja_console_branch_owner_migration_conflict_total Legacy branch owner rows conflicting with an existing owner.\n\
             # TYPE gamja_console_branch_owner_migration_conflict_total counter\n\
             gamja_console_branch_owner_migration_conflict_total {}\n\
             # HELP gamja_console_branch_owner_migration_missing_branch_total Adoption attempts deferred because the branch was not found.\n\
             # TYPE gamja_console_branch_owner_migration_missing_branch_total counter\n\
             gamja_console_branch_owner_migration_missing_branch_total {}\n",
            self.adopted_total.load(Ordering::Relaxed),
            self.deleted_total.load(Ordering::Relaxed),
            self.unparseable_total.load(Ordering::Relaxed),
            self.conflict_total.load(Ordering::Relaxed),
            self.missing_branch_total.load(Ordering::Relaxed),
        )
    }
}

/// Outcome of a single [`UserOpsService::run_branch_owner_migration`] invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MigrationOutcome {
    /// Completion marker already persisted on a prior run.
    AlreadyDone,
    /// Agents are still writing `GJBR01`; migration is deferred until `GJBR02` activates.
    DeferredGjbr01,
    /// One or more legacy rows remain unresolved and must be retried.
    Unresolved,
    /// Migration finished and persisted the completion marker.
    Completed,
}

/// Parse a raw legacy `_gamja.console.owners` `"branch"` value using [`BranchOwner::parse`].
fn parse_legacy_owner_bytes(raw: &[u8]) -> Option<BranchOwner> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| BranchOwner::parse(s).ok())
}

#[cfg(test)]
type PostAdoptHook<'a> = Option<&'a dyn Fn(&BranchId) -> Result<()>>;

fn migrate_legacy_branch_owners_inner(
    branches: &BranchCatalogService,
    owners: &dyn OwnerStateBackend,
    metrics: &BranchMigrationMetrics,
    #[cfg(test)] post_adopt_hook: PostAdoptHook<'_>,
) -> Result<MigrationOutcome> {
    if owners.branch_owner_migration_done()? {
        return Ok(MigrationOutcome::AlreadyDone);
    }
    if branches.branch_frame_format()? == BranchFrameFormat::Gjbr01 {
        return Ok(MigrationOutcome::DeferredGjbr01);
    }

    let legacy_rows = owners.load_legacy_branch_owners()?;
    let mut unresolved = false;
    for (raw_branch_id, raw_owner) in legacy_rows {
        let Ok(branch_id) = BranchId::parse(&raw_branch_id) else {
            unresolved = true;
            metrics.unparseable_total.fetch_add(1, Ordering::Relaxed);
            model::log::warn(
                "console::branch_migration",
                "skipping legacy branch owner row with invalid branch_id",
                &[model::log::Field::str("branch_id", &raw_branch_id)],
            );
            continue;
        };
        let Some(owner) = parse_legacy_owner_bytes(&raw_owner) else {
            unresolved = true;
            metrics.unparseable_total.fetch_add(1, Ordering::Relaxed);
            model::log::warn(
                "console::branch_migration",
                "skipping unparseable legacy branch owner; leaving row in legacy state",
                &[model::log::Field::str("branch_id", branch_id.as_str())],
            );
            continue;
        };

        match branches.adopt_legacy_owner(&branch_id, &owner) {
            Ok(_) => {
                metrics.adopted_total.fetch_add(1, Ordering::Relaxed);
                #[cfg(test)]
                if let Some(hook) = post_adopt_hook {
                    hook(&branch_id)?;
                }
                owners.remove_legacy_branch_owner(&raw_branch_id)?;
                metrics.deleted_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(Error::NotFound) => {
                unresolved = true;
                metrics.missing_branch_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(Error::Conflict(_)) => {
                unresolved = true;
                metrics.conflict_total.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "console::branch_migration",
                    "legacy branch owner conflicts with existing branch owner; leaving row intact",
                    &[model::log::Field::str("branch_id", branch_id.as_str())],
                );
            }
            Err(Error::FeatureNotActive) => {
                return Ok(MigrationOutcome::DeferredGjbr01);
            }
            Err(err) => return Err(err),
        }
    }

    if unresolved {
        return Ok(MigrationOutcome::Unresolved);
    }
    owners.mark_branch_owner_migration_done()?;
    Ok(MigrationOutcome::Completed)
}

impl UserOpsService {
    /// A successful Console create or delete supersedes the legacy row for that name.
    pub(super) async fn retire_legacy_branch_owner(&self, branch_id: &BranchId) -> Result<()> {
        if self.branch_migration_done_cached() {
            return Ok(());
        }
        let owners = Arc::clone(&self.catalogs.owners);
        let branch_id = branch_id.clone();
        spawn_blocking_mutation("retire legacy branch owner", move || {
            owners.remove_legacy_branch_owner(branch_id.as_str())
        })
        .await
    }

    /// Run migration while Console serves requests, with bounded jittered delays between passes.
    pub(crate) async fn retry_branch_owner_migration(
        self: Arc<Self>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut backoff = ExponentialBackoff::new(Duration::from_secs(1), Duration::from_secs(60));
        while !*stop.borrow() {
            match self.run_branch_owner_migration().await {
                Ok(MigrationOutcome::AlreadyDone | MigrationOutcome::Completed) => return,
                Ok(MigrationOutcome::DeferredGjbr01 | MigrationOutcome::Unresolved) => {}
                Err(err) => model::log::warn(
                    "console::branch_migration",
                    "legacy branch owner migration will retry",
                    &[model::log::Field::display("error", &err)],
                ),
            }
            let delay = JitterSchedule::new_random(backoff.next_delay(), DEFAULT_JITTER_BPS)
                .next_bounded_interval();
            tokio::select! {
                _ = stop.wait_for(|stopping| *stopping) => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// Run the crash-resumable one-shot legacy branch owner migration off the async reactor.
    pub(crate) async fn run_branch_owner_migration(&self) -> Result<MigrationOutcome> {
        let branches = self.catalogs.branches.clone();
        let owners = Arc::clone(&self.catalogs.owners);
        let metrics = Arc::clone(&self.branch_migration_metrics);
        let outcome = spawn_blocking_mutation("branch owner migration", move || {
            migrate_legacy_branch_owners_inner(
                &branches,
                owners.as_ref(),
                &metrics,
                #[cfg(test)]
                None,
            )
        })
        .await?;
        if matches!(
            outcome,
            MigrationOutcome::AlreadyDone | MigrationOutcome::Completed
        ) {
            self.mark_branch_migration_done_cached();
        }
        Ok(outcome)
    }

    /// Deterministic test hook for simulating a crash between `adopt_legacy_owner` and
    /// `remove_legacy_branch_owner`.
    #[cfg(test)]
    pub(crate) fn run_branch_owner_migration_with_hook(
        &self,
        hook: &dyn Fn(&BranchId) -> Result<()>,
    ) -> Result<MigrationOutcome> {
        let outcome = migrate_legacy_branch_owners_inner(
            &self.catalogs.branches,
            self.catalogs.owners.as_ref(),
            &self.branch_migration_metrics,
            Some(hook),
        )?;
        if matches!(
            outcome,
            MigrationOutcome::AlreadyDone | MigrationOutcome::Completed
        ) {
            self.mark_branch_migration_done_cached();
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        branch_ops::{InMemoryBranchBackend, RpcBranchBackend},
        router::user::UserHttpAuth,
        shared::owner_state::InMemoryOwnerStateBackend,
        user_ops::{UserApiError, tests::test_user_ops},
    };
    use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
    use contracts::{
        authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
        branch::{
            AsOfPoint, BranchFrameFormatSource, BranchPort, BranchScope, CreateBranchReq,
            DeleteBranchReq,
        },
        branch_rpc::{
            BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, decode_branch_rpc_req,
            encode_branch_rpc_resp,
        },
        files::ROOT_INODE,
        rpc_wire::decode_rpc_wire,
        storage::KvBatchOp,
        unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode, ProjectionPort,
            ProjectionRbacScope, ProjectionSource,
        },
    };
    use model::{DatasetId, binary::Magic};
    use placement::MediaClass;
    use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, microstore::projection_route_key};
    use std::{collections::BTreeMap, time::Instant};
    use transport::{
        AgentEndpoint, AgentPool, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
        MultiplexRouter, MultiplexServices,
    };

    async fn setup_roles(ops: &UserOpsService) -> (UserHttpAuth, UserHttpAuth, UserHttpAuth) {
        let actor = ActorAuthority::root();
        let store = ops.authority.authorizer().store();
        for ns in ["tenant-a", "tenant-b", "root"] {
            store
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: ns.into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        let make_role = |ns: &str, name: &str, policy: &str, admin: bool| {
            store
                .upsert_role(
                    &actor,
                    UpsertRoleInput {
                        namespace: ns.into(),
                        name: name.into(),
                        description: None,
                        trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                        attached_policies: vec![],
                        inline_policy_json: Some(policy.into()),
                        permission_boundary: None,
                        max_session_secs: 3600,
                        allow_console_admin: admin,
                        enabled: true,
                    },
                )
                .unwrap();
        };
        make_role(
            "tenant-a",
            "dev-a",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"branch:GetBranch","Resource":"arn:gamja:branch:*:projection:*"},
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
            false,
        );
        make_role(
            "tenant-b",
            "dev-b",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-b:stack/*"},
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
            false,
        );
        make_role(
            "root",
            "ops-admin",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"*","Resource":"*"}
            ]}"#,
            true,
        );

        let mk_auth = |ns: &str, role: &str, user: &str| {
            let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:iam::{ns}:role/{role}"),
                namespace: ns.into(),
                userid: user.into(),
                role_name: Some(role.into()),
                role_session_name: Some(user.into()),
                source_identity: None,
                issuer: Some("https://idp".into()),
                sub: Some(user.into()),
                aud: Vec::new(),
                tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                claims: BTreeMap::new(),
                auth_method: AuthMethod::OidcCookie,
                expires_at: None,
                revocation_epoch: None,
                scim_active: true,
                access_key_id: None,
                service_account_id: None,
                peer_node_id: None,
            })
            .unwrap();
            UserHttpAuth {
                principal: BranchOwner::from(&principal).into_inner(),
                cookie: String::new(),
                csrf_token: String::new(),
                signing_access_key: None,
                signing_credential: None,
                authz_principal: Some(principal),
            }
        };

        (
            mk_auth("tenant-a", "dev-a", "alice"),
            mk_auth("tenant-b", "dev-b", "bob"),
            mk_auth("root", "ops-admin", "admin-user"),
        )
    }

    #[tokio::test]
    async fn upgrade_migration_adopts_unrelated_prefix_and_no_prefix_and_resumes_after_crash()
    -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::with_frame_format(
            BranchFrameFormat::Gjbr01,
        ));
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, _bob, _admin) = setup_roles(&ops).await;

        // Seed legacy branches created pre-GJBR02 (owner: None) with legacy owner rows pointing
        // to `alice`, including one with an unrelated account prefix (`tenant-b/...`) and one
        // with no prefix at all (`legacy-no-prefix`).
        let prefixed = BranchId::parse("tenant-b/owned-by-alice")?;
        let unprefixed = BranchId::parse("legacy-no-prefix")?;
        for id in [&prefixed, &unprefixed] {
            branches.create_branch(&CreateBranchReq {
                branch_id: id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("shared-bucket".into()),
                as_of: None,
                owner: None,
            })?;
            owners.save_legacy_branch_owner(id.as_str(), b"alice")?;
        }

        assert_eq!(ops.user_list_branches(&alice, None).await.unwrap().len(), 2);
        branches.latch_gjbr02();
        assert_eq!(ops.user_list_branches(&alice, None).await.unwrap().len(), 2);
        ops.validate_user_branch_selector(&alice, Some(prefixed.as_str()))
            .await
            .expect("legacy owner still authorized after activation");

        // Simulate a crash right between `adopt_legacy_owner` and `remove_legacy_branch_owner`.
        let crash_err = ops.run_branch_owner_migration_with_hook(&|id| {
            if id == &unprefixed {
                return Err(Error::backend_message("simulated crash after adopt"));
            }
            Ok(())
        });
        assert!(crash_err.is_err());
        assert!(!owners.branch_owner_migration_done()?);
        // `unprefixed` was already adopted in the branch catalog, while its legacy row survived!
        assert_eq!(
            branches
                .get_branch(&unprefixed)?
                .owner
                .as_ref()
                .map(|o| o.as_str()),
            Some("alice")
        );
        assert!(
            owners
                .find_legacy_branch_owner(unprefixed.as_str())?
                .is_some()
        );
        let adopted_before_restart = branches.get_branch(&unprefixed)?;
        drop(ops);
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, bob, _admin) = setup_roles(&ops).await;
        assert_eq!(ops.user_list_branches(&alice, None).await.unwrap().len(), 2);

        // A fresh serving worker replays the idempotent adoption, then writes the marker.
        let ops = Arc::new(ops);
        let (_stop, stopping) = watch::channel(false);
        tokio::time::timeout(
            Duration::from_secs(5),
            ops.clone().retry_branch_owner_migration(stopping),
        )
        .await
        .expect("migration resumes and completes after restart");
        assert!(owners.branch_owner_migration_done()?);
        assert!(owners.load_legacy_branch_owners()?.is_empty());
        assert_eq!(branches.get_branch(&unprefixed)?, adopted_before_restart);
        assert_eq!(
            ops.run_branch_owner_migration().await?,
            MigrationOutcome::AlreadyDone
        );

        // Post-migration: `alice` can list, select, and delete BOTH branches; `bob` (the `tenant-b`
        // prefix account) is refused on BOTH!
        let alice_list = ops.user_list_branches(&alice, None).await.unwrap();
        let alice_ids: Vec<&str> = alice_list.iter().map(|b| b.branch_id.as_str()).collect();
        assert_eq!(
            alice_ids,
            vec!["legacy-no-prefix", "tenant-b/owned-by-alice"]
        );
        assert!(ops.user_list_branches(&bob, None).await.unwrap().is_empty());

        for id in [&prefixed, &unprefixed] {
            ops.validate_user_branch_selector(&alice, Some(id.as_str()))
                .await
                .expect("legitimate owner allowed to select migrated branch");
            assert!(matches!(
                ops.validate_user_branch_selector(&bob, Some(id.as_str()))
                    .await,
                Err(UserApiError::Forbidden(_))
            ));
            assert!(matches!(
                ops.user_delete_branch(
                    &bob,
                    &DeleteBranchReq {
                        branch_id: id.clone()
                    }
                )
                .await,
                Err(UserApiError::Forbidden(_))
            ));
            ops.user_delete_branch(
                &alice,
                &DeleteBranchReq {
                    branch_id: id.clone(),
                },
            )
            .await
            .expect("legitimate owner allowed to delete migrated branch");
        }
        Ok(())
    }

    #[tokio::test]
    async fn unparseable_legacy_owner_keeps_marker_unwritten_and_emits_metric() -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::with_frame_format(
            BranchFrameFormat::Gjbr02,
        ));
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, _bob, admin) = setup_roles(&ops).await;

        let bad_branch = BranchId::parse("legacy/corrupt-owner")?;
        let anon_branch = BranchId::parse("legacy/anon-owner")?;
        let sys_branch = BranchId::parse("sys/no-owner")?;
        for id in [&bad_branch, &anon_branch, &sys_branch] {
            branches.create_branch(&CreateBranchReq {
                branch_id: id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("shared-bucket".into()),
                as_of: None,
                owner: None,
            })?;
        }
        owners.save_legacy_branch_owner(bad_branch.as_str(), b"bad\nowner")?;
        owners.save_legacy_branch_owner(anon_branch.as_str(), b"anonymous")?;

        assert_eq!(
            ops.run_branch_owner_migration().await?,
            MigrationOutcome::Unresolved
        );
        assert!(!owners.branch_owner_migration_done()?);

        // Unparseable rows MUST NOT be adopted and MUST retain their legacy rows.
        assert_eq!(branches.get_branch(&bad_branch)?.owner, None);
        assert_eq!(branches.get_branch(&anon_branch)?.owner, None);
        assert_eq!(
            owners.find_legacy_branch_owner(bad_branch.as_str())?,
            Some(b"bad\nowner".to_vec())
        );
        assert_eq!(
            owners.find_legacy_branch_owner(anon_branch.as_str())?,
            Some(b"anonymous".to_vec())
        );
        let snap = ops.branch_migration_metrics().snapshot();
        assert_eq!(snap.unparseable_total, 2);
        assert_eq!(snap.adopted_total, 0);
        let rendered = ops.branch_migration_metrics().render_openmetrics();
        assert!(rendered.contains("gamja_console_branch_owner_migration_unparseable_total 2"));

        // Only an administrator can use these branches without a matching legacy owner.
        for id in [&bad_branch, &anon_branch, &sys_branch] {
            assert!(matches!(
                ops.validate_user_branch_selector(&alice, Some(id.as_str()))
                    .await,
                Err(UserApiError::Forbidden(_))
            ));
            assert!(matches!(
                ops.user_delete_branch(
                    &alice,
                    &DeleteBranchReq {
                        branch_id: id.clone()
                    }
                )
                .await,
                Err(UserApiError::Forbidden(_))
            ));
            ops.validate_user_branch_selector(&admin, Some(id.as_str()))
                .await
                .expect("admin allowed on owner: None branch");
        }
        assert!(
            ops.user_list_branches(&alice, None)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(ops.user_list_branches(&admin, None).await.unwrap().len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn gjbr01_cluster_mode_refuses_creates_and_authorizes_readonly_from_legacy_rows()
    -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::with_frame_format(
            BranchFrameFormat::Gjbr01,
        ));
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, bob, _admin) = setup_roles(&ops).await;

        let legacy_id = BranchId::parse("tenant-b/pre-activation")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: legacy_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: None,
            owner: None,
        })?;
        owners.save_legacy_branch_owner(legacy_id.as_str(), b"alice")?;

        // At GJBR01: migration defers without writing marker.
        assert_eq!(
            ops.run_branch_owner_migration().await?,
            MigrationOutcome::DeferredGjbr01
        );
        assert!(!owners.branch_owner_migration_done()?);

        // Creates fail with retryable FeatureNotActive.
        assert!(matches!(
            ops.user_create_branch(
                &alice,
                CreateBranchReq {
                    branch_id: BranchId::parse("tenant-a/new-b")?,
                    parent_branch: None,
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                    owner: None,
                }
            )
            .await,
            Err(UserApiError::Core(Error::FeatureNotActive))
        ));

        // Reads, list, select, and delete authorize from legacy owner rows (not ID prefix).
        let alice_list = ops.user_list_branches(&alice, None).await.unwrap();
        assert_eq!(alice_list.len(), 1);
        assert_eq!(alice_list[0].branch_id, legacy_id);
        assert!(ops.user_list_branches(&bob, None).await.unwrap().is_empty());

        ops.validate_user_branch_selector(&alice, Some(legacy_id.as_str()))
            .await
            .expect("alice allowed at GJBR01 via legacy row");
        assert!(matches!(
            ops.validate_user_branch_selector(&bob, Some(legacy_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        ops.user_delete_branch(
            &alice,
            &DeleteBranchReq {
                branch_id: legacy_id.clone(),
            },
        )
        .await
        .expect("alice allowed to delete at GJBR01 via legacy row");
        assert_eq!(owners.find_legacy_branch_owner(legacy_id.as_str())?, None);
        branches.latch_gjbr02();
        assert_eq!(
            ops.run_branch_owner_migration().await?,
            MigrationOutcome::Completed
        );
        assert!(owners.branch_owner_migration_done()?);
        Ok(())
    }

    #[derive(serde::Deserialize)]
    enum LegacyBranchCreateRpc {
        CreateBranch(LegacyCreateBranchReq),
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyCreateBranchReq {
        branch_id: BranchId,
        parent_branch: Option<BranchId>,
        scope: BranchScope,
        as_of: Option<AsOfPoint>,
    }

    async fn assert_create_waits_for_gjbr02(advertises_gjbr01: bool) -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::with_frame_format(
            BranchFrameFormat::Gjbr01,
        ));
        let mut router = MultiplexRouter::new();
        router.register(ExtensionRoute::new(
            PATH_BRANCH_CALL,
            ExtensionRbacPolicy::roles([pki::PeerRole::Console]),
            Arc::new({
                let branches = branches.clone();
                move |ctx: ExtensionContext| {
                    let branches = branches.clone();
                    async move {
                        let reply = if advertises_gjbr01
                            && decode_branch_rpc_req(&ctx.body)? == BranchRpcReq::GetFrameFormat
                        {
                            BranchRpcResp::FrameFormat(BranchFrameFormat::Gjbr01)
                        } else {
                            // A released peer accepts legacy creates but rejects the new field
                            // and, before the probe was introduced, the unknown request variant.
                            let LegacyBranchCreateRpc::CreateBranch(req) =
                                decode_rpc_wire(Magic::BranchRpcWire, &ctx.body)?;
                            BranchRpcResp::CreatedBranch(branches.create_branch(
                                &CreateBranchReq {
                                    branch_id: req.branch_id,
                                    parent_branch: req.parent_branch,
                                    scope: req.scope,
                                    as_of: req.as_of,
                                    owner: None,
                                },
                            )?)
                        };
                        Ok(encode_branch_rpc_resp(&reply)?.into())
                    }
                }
            }),
        ))?;
        let pki = crate::test_mtls::get();
        let server = pki.serve(MultiplexServices::default().with_router(router)?)?;
        let pool = AgentPool::direct(AgentEndpoint::direct(server.address()), pki.pool_cfg())?;
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(Arc::new(RpcBranchBackend::new(pool.branch_client()?)));
        let (alice, _, _) = setup_roles(&ops).await;
        let branch_id = BranchId::parse("blocked-before-activation")?;
        let result = ops
            .user_create_branch(
                &alice,
                CreateBranchReq {
                    branch_id: branch_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                    owner: None,
                },
            )
            .await;

        assert!(
            matches!(result, Err(UserApiError::Core(Error::FeatureNotActive))),
            "expected retryable FeatureNotActive, got {result:?}"
        );
        assert!(matches!(
            branches.get_branch(&branch_id),
            Err(Error::NotFound)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn create_is_retryable_when_agent_rejects_frame_probe() -> Result<()> {
        assert_create_waits_for_gjbr02(false).await
    }

    #[tokio::test]
    async fn create_is_retryable_when_gjbr01_agent_denies_unknown_fields() -> Result<()> {
        assert_create_waits_for_gjbr02(true).await
    }

    #[tokio::test]
    async fn recreate_retires_stale_owner_row_without_granting_old_owner_access() -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::default());
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, bob, _) = setup_roles(&ops).await;
        let branch_id = BranchId::parse("reused-name")?;
        let req = CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: None,
            owner: None,
        };
        let delete = DeleteBranchReq {
            branch_id: branch_id.clone(),
        };
        branches.create_branch(&req)?;
        owners.save_legacy_branch_owner(branch_id.as_str(), alice.principal.as_bytes())?;

        assert!(matches!(
            ops.user_create_branch(&bob, req.clone()).await,
            Err(UserApiError::Core(Error::Conflict(_)))
        ));
        ops.validate_user_branch_selector(&alice, Some(branch_id.as_str()))
            .await
            .expect("rejected create preserves legacy access");

        // Simulate a crash after a successful delete but before legacy row retirement.
        branches.delete_branch(&delete)?;
        assert!(matches!(
            ops.user_delete_branch(&alice, &delete).await,
            Err(UserApiError::Core(Error::NotFound))
        ));
        assert_eq!(
            owners
                .find_legacy_branch_owner(branch_id.as_str())?
                .as_deref(),
            Some(alice.principal.as_bytes())
        );

        let created = ops.user_create_branch(&bob, req).await.unwrap();
        assert_eq!(
            created.owner.as_ref().map(BranchOwner::as_str),
            Some(bob.principal.as_str())
        );
        assert_eq!(owners.find_legacy_branch_owner(branch_id.as_str())?, None);
        assert!(matches!(
            ops.validate_user_branch_selector(&alice, Some(branch_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert_eq!(
            ops.run_branch_owner_migration().await?,
            MigrationOutcome::Completed
        );
        Ok(())
    }

    #[tokio::test]
    async fn recreated_owned_branches_ignore_stranded_legacy_rows() -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::with_frame_format(
            BranchFrameFormat::Gjbr01,
        ));
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, bob, _) = setup_roles(&ops).await;
        let console_id = BranchId::parse("recreated-via-console")?;
        let direct_id = BranchId::parse("recreated-via-catalog")?;
        let request = |branch_id: &BranchId| CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: None,
            owner: None,
        };

        for id in [&console_id, &direct_id] {
            branches.create_branch(&request(id))?;
            owners.save_legacy_branch_owner(id.as_str(), alice.principal.as_bytes())?;
            ops.validate_user_branch_selector(&alice, Some(id.as_str()))
                .await
                .expect("Alice owns the original branch through its legacy row");
        }

        branches.latch_gjbr02();
        owners.fail_legacy_branch_owner_removal();
        for id in [&console_id, &direct_id] {
            assert!(matches!(
                ops.user_delete_branch(
                    &alice,
                    &DeleteBranchReq {
                        branch_id: id.clone()
                    }
                )
                .await,
                Err(UserApiError::Core(Error::Io(_)))
            ));
            assert!(matches!(branches.get_branch(id), Err(Error::NotFound)));
        }

        // The Console commits the branch before trying to remove the legacy row.
        assert!(matches!(
            ops.user_create_branch(&bob, request(&console_id)).await,
            Err(UserApiError::Core(Error::Io(_)))
        ));
        let bob_owner = BranchOwner::parse(&bob.principal)?;
        branches.create_branch(&CreateBranchReq {
            owner: Some(bob_owner.clone()),
            ..request(&direct_id)
        })?;

        for id in [&console_id, &direct_id] {
            assert_eq!(branches.get_branch(id)?.owner, Some(bob_owner.clone()));
            assert_eq!(
                owners.find_legacy_branch_owner(id.as_str())?.as_deref(),
                Some(alice.principal.as_bytes())
            );
            ops.validate_user_branch_selector(&bob, Some(id.as_str()))
                .await
                .expect("the persisted frame owner can select the recreated branch");
            assert!(matches!(
                ops.validate_user_branch_selector(&alice, Some(id.as_str()))
                    .await,
                Err(UserApiError::Forbidden(_))
            ));
        }
        assert!(
            ops.user_list_branches(&alice, None)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(ops.user_list_branches(&bob, None).await.unwrap().len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn projection_branch_denies_stranded_legacy_owner() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let format = BranchFrameFormatSource::new_gjbr02();
        let router = MicroStoreRouter::open_with_image_capacity(
            MicroStoreConfig::default(),
            (0..4)
                .map(|index| DiskSpec {
                    disk_id: format!("disk-{index}"),
                    control_path: dir.path().join(format!("disk-{index}")),
                    devices: Vec::new(),
                    media_class: MediaClass::Nvme,
                    shards_override: Some(1),
                })
                .collect(),
            16 << 20,
            format,
        )?;
        let origin = router.shard_for_key_healthy(b"bucket:shared-bucket")?;
        let origin_branches = Arc::new(origin.branch_store());
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let ops = test_user_ops(None)
            .await
            .with_branch_catalog(origin_branches.clone())
            .with_owner_state_backend(owners.clone());
        let (alice, bob, _) = setup_roles(&ops).await;
        let branch_id = BranchId::parse("recreated-with-projection")?;
        let request = CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: None,
            owner: None,
        };

        // Seed a pre-activation catalog frame through the shard durability port.
        let legacy = origin_branches.create_branch(&request)?;
        let encoded = branch::codec::encode_branch_ref(&legacy, BranchFrameFormat::Gjbr01)?;
        origin.kv_durability().commit_replicated_batch(
            DatasetId::SYSTEM.0,
            &[KvBatchOp::Put(
                &branch::keys::branch_meta_key(&branch_id),
                &encoded,
            )],
            encoded.len(),
        )?;
        origin_branches
            .open_view(&branch_id, None)?
            .put(b"legacy", b"write")?;
        owners.save_legacy_branch_owner(branch_id.as_str(), alice.principal.as_bytes())?;
        ops.validate_user_branch_selector(&alice, Some(branch_id.as_str()))
            .await
            .expect("Alice can select the legacy branch");
        owners.fail_legacy_branch_owner_removal();
        assert!(matches!(
            ops.user_delete_branch(
                &alice,
                &DeleteBranchReq {
                    branch_id: branch_id.clone(),
                },
            )
            .await,
            Err(UserApiError::Core(Error::Io(_)))
        ));
        assert!(matches!(
            origin_branches.get_branch(&branch_id),
            Err(Error::NotFound)
        ));

        let bob_owner = BranchOwner::parse(&bob.principal)?;
        origin_branches.create_branch(&CreateBranchReq {
            owner: Some(bob_owner.clone()),
            ..request
        })?;
        assert_eq!(
            origin_branches.get_branch(&branch_id)?.owner,
            Some(bob_owner)
        );
        assert_eq!(
            owners
                .find_legacy_branch_owner(branch_id.as_str())?
                .as_deref(),
            Some(alice.principal.as_bytes())
        );

        // A projection routed away from the origin creates its own COW branch frame.
        let projection_id = (0..64)
            .map(|index| ProjectionId::parse(format!("stranded-owner-{index}")))
            .find_map(|id| {
                let id = id.expect("valid projection ID");
                let key = projection_route_key(id.as_str().as_bytes());
                (router.shard_for_key(&key).shard_id != origin.shard_id).then_some(id)
            })
            .expect("a projection route on another shard");
        let (target, _) = router.pin_key_healthy_with_status(&projection_route_key(
            projection_id.as_str().as_bytes(),
        ))?;
        assert_ne!(target.shard_id, origin.shard_id);
        let projection = target.projection_store();
        projection.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: projection_id.clone(),
            export_path: "/stranded-owner".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "shared-bucket".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
            rbac: ProjectionRbacScope {
                owner_principal: bob.principal.clone(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        }))?;
        let projected_branches = Arc::new(target.branch_store());
        let projected_branch = projected_branches.get_branch(&branch_id)?;
        assert_eq!(projected_branch.owner, None);
        assert_eq!(
            projected_branches.branch_frame_format()?,
            BranchFrameFormat::Gjbr02
        );
        projection.getattr(&projection_id, ROOT_INODE, &bob.principal, &[])?;
        assert!(matches!(
            projection.getattr(&projection_id, ROOT_INODE, &alice.principal, &[]),
            Err(Error::Unauthorized)
        ));

        let ops = ops.with_branch_catalog(projected_branches);
        ops.authorize_branch_scope(&alice, &projected_branch.scope, false)
            .await
            .expect("the projection branch scope permits IAM reads for Alice");
        for migrated in [false, true] {
            if migrated {
                assert_eq!(
                    ops.run_branch_owner_migration().await?,
                    MigrationOutcome::Unresolved
                );
                assert_eq!(ops.branch_migration_metrics().snapshot().conflict_total, 1);
            }
            assert!(matches!(
                ops.validate_user_branch_selector(&alice, Some(branch_id.as_str()))
                    .await,
                Err(UserApiError::Forbidden("cross-tenant branch access denied"))
            ));
            assert!(
                ops.user_list_branches(&alice, None)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(matches!(
                ops.user_delete_branch(
                    &alice,
                    &DeleteBranchReq {
                        branch_id: branch_id.clone()
                    }
                )
                .await,
                Err(UserApiError::Forbidden("cross-tenant branch access denied"))
            ));
            assert_eq!(
                ops.catalogs.branches.get_branch(&branch_id)?,
                projected_branch
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn legacy_agent_reads_survive_activation_and_missing_adoptions_back_off() -> Result<()> {
        let branches = Arc::new(InMemoryBranchBackend::with_frame_format(
            BranchFrameFormat::Gjbr01,
        ));
        let owners = Arc::new(InMemoryOwnerStateBackend::default());
        let existing = BranchId::parse("existing")?;
        let adoptable = BranchId::parse("ready")?;
        let orphan = BranchId::parse("orphan")?;
        for id in [&existing, &adoptable] {
            branches.create_branch(&CreateBranchReq {
                branch_id: id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("shared-bucket".into()),
                as_of: None,
                owner: None,
            })?;
        }
        for id in [&existing, &adoptable, &orphan] {
            owners.save_legacy_branch_owner(id.as_str(), b"alice")?;
        }

        let probes = Arc::new(AtomicU64::new(0));
        let orphan_attempts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let mut router = MultiplexRouter::new();
        router.register(ExtensionRoute::new(
            PATH_BRANCH_CALL,
            ExtensionRbacPolicy::roles([pki::PeerRole::Console]),
            Arc::new({
                let (branches, probes, orphan_attempts, orphan, adoptable) = (
                    branches.clone(),
                    probes.clone(),
                    orphan_attempts.clone(),
                    orphan.clone(),
                    adoptable.clone(),
                );
                move |ctx: ExtensionContext| {
                    let (branches, probes, orphan_attempts, orphan, adoptable) = (
                        branches.clone(),
                        probes.clone(),
                        orphan_attempts.clone(),
                        orphan.clone(),
                        adoptable.clone(),
                    );
                    async move {
                        let reply = match decode_branch_rpc_req(&ctx.body)? {
                            BranchRpcReq::GetFrameFormat => {
                                let probe = probes.fetch_add(1, Ordering::Relaxed);
                                match branches.branch_frame_format()? {
                                    BranchFrameFormat::Gjbr01 if probe % 2 == 1 => {
                                        return Err(Error::InvalidArgument("unimplemented".into()));
                                    }
                                    // This is the released decoder's response to the unknown
                                    // request variant.
                                    BranchFrameFormat::Gjbr01 => {
                                        return Err(Error::corruption("invalid RPC wire payload"));
                                    }
                                    format => BranchRpcResp::FrameFormat(format),
                                }
                            }
                            BranchRpcReq::AdoptLegacyOwner { branch_id, owner } => {
                                if branches.branch_frame_format()? == BranchFrameFormat::Gjbr01 {
                                    return Err(Error::corruption("invalid RPC wire payload"));
                                }
                                if branch_id.as_str() == "unavailable" {
                                    return Err(Error::backend_message("shard unavailable"));
                                }
                                if branch_id == orphan {
                                    orphan_attempts.lock().push(Instant::now());
                                }
                                if branch_id.as_str() == "existing" {
                                    // The adoption route can report NotFound for an existing row.
                                    return Err(Error::NotFound);
                                }
                                if branch_id == adoptable && orphan_attempts.lock().len() == 1 {
                                    return Err(Error::FeatureNotActive);
                                }
                                branches.adopt_legacy_owner(&branch_id, &owner)?;
                                BranchRpcResp::Unit
                            }
                            BranchRpcReq::ListBranches { scope } => {
                                BranchRpcResp::Branches(branches.list_branches(scope.as_ref())?)
                            }
                            BranchRpcReq::GetBranch(id) => {
                                BranchRpcResp::Branch(Some(branches.get_branch(&id)?))
                            }
                            _ => {
                                return Err(Error::InvalidArgument(
                                    "unexpected test request".into(),
                                ));
                            }
                        };
                        Ok(encode_branch_rpc_resp(&reply)?.into())
                    }
                }
            }),
        ))?;
        let pki = crate::test_mtls::get();
        let server = pki.serve(MultiplexServices::default().with_router(router)?)?;
        let pool = AgentPool::direct(AgentEndpoint::direct(server.address()), pki.pool_cfg())?;
        let ops = Arc::new(
            test_user_ops(None)
                .await
                .with_branch_catalog(Arc::new(RpcBranchBackend::new(pool.branch_client()?)))
                .with_owner_state_backend(owners.clone()),
        );
        let (alice, bob, _) = setup_roles(&ops).await;
        assert_eq!(ops.user_list_branches(&alice, None).await.unwrap().len(), 2);
        let probes_before_retry = probes.load(Ordering::Relaxed);
        let (stop, stopping) = watch::channel(false);
        let worker = tokio::spawn(ops.clone().retry_branch_owner_migration(stopping));
        tokio::time::timeout(Duration::from_secs(5), async {
            while probes.load(Ordering::Relaxed) < probes_before_retry + 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("serving Console retries before activation");
        assert!(!owners.branch_owner_migration_done()?);
        assert_eq!(ops.user_list_branches(&alice, None).await.unwrap().len(), 2);

        branches.latch_gjbr02();
        tokio::time::timeout(Duration::from_secs(12), async {
            while owners
                .find_legacy_branch_owner(adoptable.as_str())
                .unwrap()
                .is_some()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("serving Console retries unresolved adoptions");
        {
            let attempts = orphan_attempts.lock();
            assert!(attempts[1].duration_since(attempts[0]) >= Duration::from_secs(2));
        }
        assert_eq!(
            branches
                .get_branch(&adoptable)?
                .owner
                .as_ref()
                .map(BranchOwner::as_str),
            Some("alice")
        );
        assert_eq!(owners.find_legacy_branch_owner(adoptable.as_str())?, None);
        for id in [&existing, &orphan] {
            assert_eq!(
                owners.find_legacy_branch_owner(id.as_str())?,
                Some(b"alice".to_vec())
            );
        }
        assert!(!owners.branch_owner_migration_done()?);
        assert!(matches!(
            ops.validate_user_branch_selector(&alice, Some(existing.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.validate_user_branch_selector(&bob, Some(existing.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));

        stop.send(true).expect("migration still retrying");
        worker.await.map_err(Error::backend)?;
        let unavailable = BranchId::parse("unavailable")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: unavailable.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: None,
            owner: None,
        })?;
        owners.save_legacy_branch_owner(unavailable.as_str(), b"alice")?;
        assert!(matches!(
            ops.validate_user_branch_selector(&alice, Some(unavailable.as_str()))
                .await,
            Err(UserApiError::Core(Error::ResourceExhausted(_)))
        ));
        assert_eq!(branches.get_branch(&unavailable)?.owner, None);
        server.shutdown()?;
        assert!(ops.catalogs.branches.branch_frame_format().is_err());
        Ok(())
    }
}
