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

/// Two-phase bucket creation: reserve ownership with a monotonic generation BEFORE publishing in
/// the catalog, then activate with the assigned `Container.id`, rolling back on any failure.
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
    let live_id = dir
        .containers(Kind::Bucket)
        .map_err(crate::object::storage_error)?
        .into_iter()
        .find(|c| c.name == name)
        .map(|c| c.id);
    if live_id.is_some() {
        return Err(crate::object::storage_error(model::Error::Conflict(
            "bucket already exists".into(),
        )));
    }
    let reserved = store
        .reserve_bucket_owner(name, owner_namespace, live_id.as_deref())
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

/// Two-phase bucket deletion: mark the bucket instance's ownership `Deleting` BEFORE removing the
/// catalog entry (restoring `Active` if deletion fails), then finalize deletion guarded by
/// `(bucket_id, generation)` so a racing recreation can never have its owner removed.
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
    let deleting_gen = match store {
        Some(store) => store
            .mark_bucket_owner_deleting(name, &c.id)
            .map_err(crate::object::storage_error)?,
        None => None,
    };
    if let Err(err) = dir.delete(Kind::Bucket, name, c.revision) {
        if let (Some(store), Some(generation)) = (store, deleting_gen) {
            let _ = store.restore_bucket_owner_active(name, &c.id, generation);
        }
        return Err(match err {
            model::Error::Conflict(_) => s3s::s3_error!(BucketNotEmpty),
            e => crate::object::storage_error(e),
        });
    }
    if let (Some(store), Some(generation)) = (store, deleting_gen) {
        store
            .finalize_delete_bucket_owner(name, &c.id, generation)
            .map_err(crate::object::storage_error)?;
    }
    Ok(())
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
    fn interrupted_create_never_leaves_ownerless_bucket_and_recovers_on_retry() {
        let dir = TestDirectory::default();
        let store = authz_store();

        // 1. Failure during catalog create rolls back the Creating reservation cleanly.
        dir.fail_create.store(true, Ordering::SeqCst);
        assert!(create_with_ownership(&dir, Some(&store), "alpha", Some("team-a")).is_err());
        assert!(dir.containers(Kind::Bucket).unwrap().is_empty());
        assert!(store.get_bucket_owner("alpha").unwrap().is_none());

        // 2. Simulated crash after reserve_bucket_owner (Creating record left behind, no catalog
        //    bucket): get_bucket_owner fails closed and next create supersedes it cleanly.
        let crashed = store.reserve_bucket_owner("alpha", "team-a", None).unwrap();
        assert_eq!(crashed.generation, 1);
        assert!(store.get_bucket_owner("alpha").unwrap().is_none());

        dir.fail_create.store(false, Ordering::SeqCst);
        create_with_ownership(&dir, Some(&store), "alpha", Some("team-b")).unwrap();
        let active = store.get_bucket_owner("alpha").unwrap().unwrap();
        assert_eq!(active.owner_namespace, "team-b");
        assert_eq!(active.generation, 2);
        assert_eq!(active.bucket_id.as_deref(), Some("bkt-1"));
    }

    #[test]
    fn interrupted_delete_and_non_empty_delete_preserve_ownership_invariants() {
        let dir = TestDirectory::default();
        let store = authz_store();

        create_with_ownership(&dir, Some(&store), "beta", Some("team-a")).unwrap();
        let original = store.get_bucket_owner("beta").unwrap().unwrap();

        // 1. Non-empty delete fails and restores Active ownership for the live bucket.
        dir.fail_delete_conflict.store(true, Ordering::SeqCst);
        assert!(delete_with_ownership(&dir, Some(&store), "beta").is_err());
        let restored = store.get_bucket_owner("beta").unwrap().unwrap();
        assert_eq!(restored.owner_namespace, "team-a");
        assert_eq!(restored.bucket_id, original.bucket_id);
        assert_eq!(restored.generation, original.generation);

        // 2. Interrupted delete (marked Deleting + catalog removed, crash before finalize):
        //    get_bucket_owner fails closed (no stale active ownership), and recreating the same
        //    name cleanly supersedes the Deleting record with a higher generation.
        dir.fail_delete_conflict.store(false, Ordering::SeqCst);
        let c = dir.containers(Kind::Bucket).unwrap().pop().unwrap();
        let del_gen = store
            .mark_bucket_owner_deleting("beta", &c.id)
            .unwrap()
            .unwrap();
        assert!(store.get_bucket_owner("beta").unwrap().is_none());
        dir.delete(Kind::Bucket, "beta", c.revision).unwrap();
        // Crash before finalize_delete_bucket_owner: still fails closed.
        assert!(store.get_bucket_owner("beta").unwrap().is_none());

        // Same-name recreation by team-b supersedes gen 1 cleanly.
        create_with_ownership(&dir, Some(&store), "beta", Some("team-b")).unwrap();
        let recreated = store.get_bucket_owner("beta").unwrap().unwrap();
        assert_eq!(recreated.owner_namespace, "team-b");
        assert_eq!(recreated.generation, del_gen + 1);
        assert_ne!(recreated.bucket_id.as_deref(), Some(c.id.as_str()));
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
        let del1_gen = store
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

        // Delete 1 now wakes up and runs finalize_delete_bucket_owner with its stale (id, gen).
        store
            .finalize_delete_bucket_owner("gamma", &c1.id, del1_gen)
            .unwrap();

        // Instance 2's ownership record must remain intact and active!
        let still_active = store.get_bucket_owner("gamma").unwrap().unwrap();
        assert_eq!(still_active, owner2);
    }
}
