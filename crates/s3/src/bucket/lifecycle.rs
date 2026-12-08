use crate::{Gateway, authentication::resolve_actor_authority};
use auth::authz::AuthzStore;
use contracts::containers::{Create, Directory, Kind};
use s3s::{S3Request, S3Response, S3Result, dto::*};

pub(crate) async fn create(
    g: &Gateway,
    r: S3Request<CreateBucketInput>,
) -> S3Result<S3Response<CreateBucketOutput>> {
    if r.input.create_bucket_configuration.is_some() {
        return Err(s3s::s3_error!(InvalidLocationConstraint));
    }
    let authorizer = g.state.config.security.authorizer.clone();
    let owner_namespace = if authorizer.is_some() {
        Some(
            resolve_actor_authority(&g.state, &r)
                .await?
                .caller_namespace,
        )
    } else {
        None
    };
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let name = r.input.bucket;
    g.blocking(move || {
        let store = authorizer.as_deref().map(auth::authz::Authorizer::store);
        create_with_ownership(
            dir.as_ref(),
            store.map(std::sync::Arc::as_ref),
            &name,
            owner_namespace.as_deref(),
        )
    })
    .await?;
    Ok(S3Response::new(CreateBucketOutput::default()))
}

pub(crate) async fn delete(
    g: &Gateway,
    r: S3Request<DeleteBucketInput>,
) -> S3Result<S3Response<DeleteBucketOutput>> {
    let authorizer = g.state.config.security.authorizer.clone();
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let name = r.input.bucket;
    g.blocking(move || {
        let store = authorizer.as_deref().map(auth::authz::Authorizer::store);
        delete_with_ownership(dir.as_ref(), store.map(std::sync::Arc::as_ref), &name)
    })
    .await?;
    Ok(S3Response::new(DeleteBucketOutput::default()))
}

/// Two-phase bucket creation:
/// - If the bucket is already published in the catalog while its ownership record is stuck in
///   `Creating` (crash after `dir.create`, before activation), heal it to `Active` preserving the
///   recorded owner namespace.
/// - Otherwise reserve ownership with a monotonic generation and lease BEFORE `dir.create`, then
///   activate with the assigned `Container.id`, rolling back on failure.
fn create_with_ownership(
    dir: &dyn Directory,
    store: Option<&AuthzStore>,
    name: &str,
    owner_namespace: Option<&str>,
) -> S3Result<()> {
    let Some((store, owner_namespace)) = store.zip(owner_namespace) else {
        dir.create(Create {
            kind: Kind::Bucket,
            name: name.to_owned(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })
        .map_err(crate::object::storage_error)?;
        return Ok(());
    };
    let live_id = find_live_bucket_id(dir, name)?;
    if let Some(live_id) = live_id {
        if let Some(healed) = store
            .reconcile_published_bucket_owner(name, &live_id)
            .map_err(crate::object::storage_error)?
            && healed.owner_namespace == owner_namespace
        {
            return Ok(());
        }
        return Err(crate::object::storage_error(model::Error::Conflict(
            "bucket already exists".into(),
        )));
    }
    let reserved = store
        .reserve_bucket_owner(name, owner_namespace, None)
        .map_err(crate::object::storage_error)?;
    let created = match dir.create(Create {
        kind: Kind::Bucket,
        name: name.to_owned(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
    }) {
        Ok(created) => created,
        Err(err) => {
            let _ = store.abort_bucket_owner_create(name, reserved.generation);
            return Err(crate::object::storage_error(err));
        }
    };
    if let Err(err) = store.activate_bucket_owner(name, reserved.generation, &created.id) {
        let _ = dir.delete(Kind::Bucket, name, created.revision);
        let _ = store.abort_bucket_owner_create(name, reserved.generation);
        return Err(crate::object::storage_error(err));
    }
    Ok(())
}

/// Two-phase bucket deletion:
/// - Exclusively mark the bucket instance's ownership `Deleting` with a per-attempt token and
///   lease BEFORE `dir.delete`.
/// - On `dir.delete` failure, confirm the exact `c.id` is STILL live in the catalog before
///   restoring `Active` for `(c.id, generation, attempt_id)`; never restore `Active` if a
///   competing delete already removed the bucket.
/// - On `dir.delete` success, finalize deletion guarded by `(c.id, generation, attempt_id)`.
fn delete_with_ownership(
    dir: &dyn Directory,
    store: Option<&AuthzStore>,
    name: &str,
) -> S3Result<()> {
    let c = dir
        .containers(Kind::Bucket)
        .map_err(crate::object::storage_error)?
        .into_iter()
        .find(|c| c.name == name)
        .ok_or_else(|| s3s::s3_error!(NoSuchBucket))?;
    let deleting_token = match store {
        Some(store) => store
            .mark_bucket_owner_deleting(name, &c.id)
            .map_err(crate::object::storage_error)?,
        None => None,
    };
    if let Err(err) = dir.delete(Kind::Bucket, name, c.revision) {
        if let (Some(store), Some((generation, attempt_id))) = (store, deleting_token) {
            let still_live = find_live_bucket_id(dir, name)
                .ok()
                .flatten()
                .is_some_and(|id| id == c.id);
            if still_live {
                let _ = store.restore_bucket_owner_active(name, &c.id, generation, attempt_id);
            } else {
                let _ = store.finalize_delete_bucket_owner(name, &c.id, generation, attempt_id);
            }
        }
        return Err(match err {
            model::Error::Conflict(_) => s3s::s3_error!(BucketNotEmpty),
            e => crate::object::storage_error(e),
        });
    }
    if let (Some(store), Some((generation, attempt_id))) = (store, deleting_token) {
        store
            .finalize_delete_bucket_owner(name, &c.id, generation, attempt_id)
            .map_err(crate::object::storage_error)?;
    }
    Ok(())
}

fn find_live_bucket_id(dir: &dyn Directory, name: &str) -> S3Result<Option<String>> {
    Ok(dir
        .containers(Kind::Bucket)
        .map_err(crate::object::storage_error)?
        .into_iter()
        .find(|c| c.name == name)
        .map(|c| c.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{containers::Container, table::PlatformTableClient, test_support::MemTable};
    use model::{DatasetId, Error, Result};
    use parking_lot::Mutex;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };

    #[derive(Default)]
    struct TestDirectory {
        buckets: Mutex<Vec<Container>>,
        next_id: AtomicU64,
        fail_create: AtomicBool,
        fail_delete_conflict: AtomicBool,
    }

    impl Directory for TestDirectory {
        fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
            Ok(self
                .buckets
                .lock()
                .iter()
                .filter(|c| c.kind == kind)
                .cloned()
                .collect())
        }

        fn create(&self, request: Create) -> Result<Container> {
            if self.fail_create.load(Ordering::SeqCst) {
                return Err(Error::backend_message("simulated catalog create failure"));
            }
            let mut guard = self.buckets.lock();
            if guard
                .iter()
                .any(|c| c.kind == request.kind && c.name == request.name)
            {
                return Err(Error::Conflict("bucket already exists".into()));
            }
            let seq = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
            let container = Container {
                kind: request.kind,
                name: request.name,
                id: format!("bkt-{seq}"),
                dataset: seq,
                revision: seq,
                slot: 0,
                read_only: request.read_only,
            };
            guard.push(container.clone());
            Ok(container)
        }

        fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
            if self.fail_delete_conflict.load(Ordering::SeqCst) {
                return Err(Error::Conflict("bucket not empty".into()));
            }
            let mut guard = self.buckets.lock();
            let pos = guard
                .iter()
                .position(|c| c.kind == kind && c.name == name && c.revision == revision)
                .ok_or(Error::NotFound)?;
            guard.remove(pos);
            Ok(())
        }

        fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    fn authz_store() -> AuthzStore {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        AuthzStore::new(tables, Default::default()).unwrap()
    }

    #[test]
    fn interrupted_create_after_catalog_publish_recovers_on_retry_preserving_owner() {
        let dir = TestDirectory::default();
        let store = authz_store();

        // Simulate crash AFTER reserve_bucket_owner AND dir.create succeeded, BEFORE activation:
        // live bucket exists in catalog while ownership record is stuck in `Creating`.
        let reserved = store.reserve_bucket_owner("alpha", "team-a", None).unwrap();
        let published = dir
            .create(Create {
                kind: Kind::Bucket,
                name: "alpha".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
            })
            .unwrap();
        assert!(store.get_bucket_owner("alpha").unwrap().is_none());

        // Retry by the owning namespace heals the published-but-inactive bucket into `Active`
        // without failing with "bucket already exists".
        create_with_ownership(&dir, Some(&store), "alpha", Some("team-a")).unwrap();
        let active = store.get_bucket_owner("alpha").unwrap().unwrap();
        assert_eq!(active.owner_namespace, "team-a");
        assert_eq!(active.bucket_id.as_deref(), Some(published.id.as_str()));
        assert_eq!(active.generation, reserved.generation);

        // If the original slow creator wakes up and activates the same (gen, bucket_id), it is
        // idempotent and does not roll back the live bucket.
        let idempotent = store
            .activate_bucket_owner("alpha", reserved.generation, &published.id)
            .unwrap();
        assert_eq!(idempotent, active);

        // Same boundary when a different namespace retries: heals under true creator (`team-a`)
        // and rejects the other namespace (`team-b`) with conflict.
        let reserved2 = store
            .reserve_bucket_owner("alpha2", "team-a", None)
            .unwrap();
        let published2 = dir
            .create(Create {
                kind: Kind::Bucket,
                name: "alpha2".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
            })
            .unwrap();
        assert!(create_with_ownership(&dir, Some(&store), "alpha2", Some("team-b")).is_err());
        let healed2 = store.get_bucket_owner("alpha2").unwrap().unwrap();
        assert_eq!(healed2.owner_namespace, "team-a");
        assert_eq!(healed2.bucket_id.as_deref(), Some(published2.id.as_str()));
        assert_eq!(healed2.generation, reserved2.generation);
    }

    #[test]
    fn in_flight_create_lease_blocks_concurrent_supersede_until_abandoned() {
        let dir = TestDirectory::default();
        let store = authz_store();

        // Failure during catalog create aborts Creating reservation cleanly.
        dir.fail_create.store(true, Ordering::SeqCst);
        assert!(create_with_ownership(&dir, Some(&store), "leased", Some("team-a")).is_err());
        assert!(dir.containers(Kind::Bucket).unwrap().is_empty());
        assert!(store.get_bucket_owner("leased").unwrap().is_none());

        // Active in-flight Creating reservation (lease valid at t=1_000..31_000) cannot be
        // superseded by a concurrent create at t=5_000 even though catalog has no bucket yet.
        let r1 = store
            .reserve_bucket_owner_at("leased", "team-a", None, 1_000, 30_000)
            .unwrap();
        assert!(
            store
                .reserve_bucket_owner_at("leased", "team-b", None, 5_000, 30_000)
                .is_err()
        );

        // Once the lease expires (abandoned create at t=31_000), a new create supersedes it.
        let r2 = store
            .reserve_bucket_owner_at("leased", "team-b", None, 31_000, 30_000)
            .unwrap();
        assert_eq!(r2.generation, r1.generation + 1);
        assert_eq!(r2.owner_namespace, "team-b");
    }

    #[test]
    fn concurrent_deletes_of_same_bucket_never_restore_after_removal() {
        let dir = TestDirectory::default();
        let store = authz_store();

        create_with_ownership(&dir, Some(&store), "delta", Some("team-a")).unwrap();
        let c = dir.containers(Kind::Bucket).unwrap().pop().unwrap();

        // 1. Delete A acquires exclusive deleting lease (gen=1, attempt=1) at t=1_000.
        let (gen_a, attempt_a) = store
            .mark_bucket_owner_deleting_at("delta", &c.id, 1_000, 30_000)
            .unwrap()
            .unwrap();
        // Concurrent Delete B at t=5_000 is rejected while A's lease is active.
        assert!(
            store
                .mark_bucket_owner_deleting_at("delta", &c.id, 5_000, 30_000)
                .is_err()
        );

        // 2. Even if A stalls past its lease expiry and Delete B takes over with a new attempt
        //    token (attempt=2) and removes the bucket from the catalog:
        let (gen_b, attempt_b) = store
            .mark_bucket_owner_deleting_at("delta", &c.id, 35_000, 30_000)
            .unwrap()
            .unwrap();
        assert_eq!(gen_b, gen_a);
        assert_ne!(attempt_b, attempt_a);
        dir.delete(Kind::Bucket, "delta", c.revision).unwrap();

        // Stale Delete A wakes up and attempts to restore Active -> MUST be a no-op!
        store
            .restore_bucket_owner_active("delta", &c.id, gen_a, attempt_a)
            .unwrap();
        assert!(
            store.get_bucket_owner("delta").unwrap().is_none(),
            "stale delete attempt must never restore Active after peer removal"
        );

        // Delete B finalizes cleanly.
        store
            .finalize_delete_bucket_owner("delta", &c.id, gen_b, attempt_b)
            .unwrap();
        assert!(store.get_bucket_owner("delta").unwrap().is_none());

        // 3. Non-empty delete where the bucket IS still live restores Active cleanly.
        create_with_ownership(&dir, Some(&store), "delta", Some("team-a")).unwrap();
        let live = store.get_bucket_owner("delta").unwrap().unwrap();
        dir.fail_delete_conflict.store(true, Ordering::SeqCst);
        assert!(delete_with_ownership(&dir, Some(&store), "delta").is_err());
        assert_eq!(store.get_bucket_owner("delta").unwrap().unwrap(), live);
    }

    #[test]
    fn slow_delete_cleanup_racing_same_name_recreation_cannot_remove_new_owner() {
        let dir = TestDirectory::default();
        let store = authz_store();

        // Create instance 1 owned by team-a.
        create_with_ownership(&dir, Some(&store), "gamma", Some("team-a")).unwrap();
        let c1 = dir.containers(Kind::Bucket).unwrap().pop().unwrap();
        let owner1 = store.get_bucket_owner("gamma").unwrap().unwrap();

        // Delete 1 marks Deleting and removes instance 1 from catalog, then pauses before finalize.
        let (del1_gen, del1_attempt) = store
            .mark_bucket_owner_deleting("gamma", &c1.id)
            .unwrap()
            .unwrap();
        assert_eq!(del1_gen, owner1.generation);
        dir.delete(Kind::Bucket, "gamma", c1.revision).unwrap();

        // Recreate 2 creates instance 2 with the same name owned by team-b.
        create_with_ownership(&dir, Some(&store), "gamma", Some("team-b")).unwrap();
        let owner2 = store.get_bucket_owner("gamma").unwrap().unwrap();
        assert_eq!(owner2.owner_namespace, "team-b");
        assert_eq!(owner2.generation, del1_gen + 1);

        // Delete 1 wakes up and attempts both restore and finalize with its stale token.
        store
            .restore_bucket_owner_active("gamma", &c1.id, del1_gen, del1_attempt)
            .unwrap();
        store
            .finalize_delete_bucket_owner("gamma", &c1.id, del1_gen, del1_attempt)
            .unwrap();

        // Instance 2's ownership record must remain intact and active.
        let still_active = store.get_bucket_owner("gamma").unwrap().unwrap();
        assert_eq!(still_active, owner2);
    }
}
