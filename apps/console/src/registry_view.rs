//! Remote OCI registry browser adapter over `PooledObjectClient("protocol:registry")`
//! and `PooledStateClient("registry")` (zero local storage state).

use crate::encode_hex;
use auth::{identity::Identity, user::registry::Grants};
use contracts::{
    ObjectService, StateStore,
    registry::{Image, Manifest, Page, Registry, RegistryRole},
    usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage},
};
use model::{ChunkId, DatasetId, Error, Result, exec::global_fanout_pool};
use registry::Action;
use std::{collections::BTreeSet, sync::Arc};

const REGISTRY_FANOUT_CONCURRENCY: usize = 16;

pub struct RemoteRegistryView {
    console: registry::console::Console,
    roles: Vec<RegistryRole>,
    endpoint: String,
    revision: String,
}

impl RemoteRegistryView {
    pub fn new(
        objects: Arc<dyn ObjectService>,
        records: Arc<dyn StateStore>,
        endpoint: String,
        roles: Vec<RegistryRole>,
    ) -> Result<Arc<Self>> {
        let bytes = serde_json::to_vec(&roles).map_err(Error::backend)?;
        let revision = encode_hex(&ChunkId::from_bytes(&bytes).0);
        let mut cfg = registry::Config::stateless(DatasetId::SYSTEM);
        cfg.storage_workers = REGISTRY_FANOUT_CONCURRENCY;
        let console = registry::console::Console::new(objects, records, cfg)?;
        Ok(Arc::new(Self {
            console,
            roles,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            revision,
        }))
    }

    /// Collect bounded logical usage across OCI container registry repositories.
    /// Deduplicates layer digests per repository and marks `truncated` when scan caps are hit.
    pub fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_repos: usize,
        max_images_per_repo: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        let cap = max_repos.min(MAX_USAGE_SPACES);
        let mut repos = Vec::new();
        let mut list_truncated = false;

        if let Some(allowed) = filter {
            for repo in allowed {
                if repos.len() >= cap {
                    list_truncated = true;
                    break;
                }
                repos.push(repo.clone());
            }
        } else {
            let mut after: Option<String> = None;
            loop {
                let page = self.console.repositories("", after.as_deref(), 64)?;
                for (idx, repo) in page.items.iter().enumerate() {
                    repos.push(repo.clone());
                    if repos.len() >= cap {
                        list_truncated = idx + 1 < page.items.len() || page.next_cursor.is_some();
                        break;
                    }
                }
                if repos.len() >= cap {
                    break;
                }
                match page.next_cursor {
                    Some(cursor) if !page.items.is_empty() => after = Some(cursor),
                    _ => break,
                }
            }
        }

        let mut spaces = Vec::with_capacity(repos.len());
        let mut iter = repos.into_iter();
        loop {
            let batch: Vec<String> = iter.by_ref().take(REGISTRY_FANOUT_CONCURRENCY).collect();
            if batch.is_empty() {
                break;
            }
            let console = self.console.clone();
            let measured = global_fanout_pool().map(batch, move |repo| {
                measure_repository(&console, &repo, max_images_per_repo)
            })?;
            spaces.extend(measured);
        }
        Ok((spaces, list_truncated))
    }
}

fn measure_repository(
    console: &registry::console::Console,
    repo: &str,
    max_images: usize,
) -> StorageSpaceUsage {
    let mut after: Option<String> = None;
    let mut images_scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut any_measured = false;
    let mut truncated = false;
    let mut seen_layers = BTreeSet::new();

    loop {
        let Ok(page) = console.images(repo, true, after.as_deref(), 20) else {
            return StorageSpaceUsage {
                kind: StorageSpaceKind::Registry,
                id: repo.to_owned(),
                name: repo.to_owned(),
                dataset: None,
                logical_bytes: if any_measured {
                    Some(logical_bytes)
                } else {
                    None
                },
                stored_bytes: None,
                item_count: if images_scanned > 0 {
                    Some(images_scanned as u64)
                } else {
                    None
                },
                truncated: true,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            };
        };
        if page.items.is_empty() && images_scanned == 0 {
            return StorageSpaceUsage {
                kind: StorageSpaceKind::Registry,
                id: repo.to_owned(),
                name: repo.to_owned(),
                dataset: None,
                logical_bytes: Some(0),
                stored_bytes: None,
                item_count: Some(0),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            };
        }
        for (idx, img) in page.items.iter().enumerate() {
            images_scanned += 1;
            if let Ok(manifest) = console.manifest(repo, &img.digest) {
                any_measured = true;
                logical_bytes = logical_bytes.saturating_add(manifest.image.manifest_bytes);
                if manifest.layers.is_empty() {
                    if let Some(bytes) = manifest.image_bytes {
                        logical_bytes = logical_bytes.saturating_add(bytes);
                    }
                } else {
                    for layer in &manifest.layers {
                        if seen_layers.insert(layer.digest.clone()) {
                            logical_bytes = logical_bytes.saturating_add(layer.size);
                        }
                    }
                }
                truncated |= manifest.descriptors_truncated;
            } else {
                truncated = true;
            }
            if images_scanned >= max_images {
                truncated |= idx + 1 < page.items.len() || page.next_cursor.is_some();
                return StorageSpaceUsage {
                    kind: StorageSpaceKind::Registry,
                    id: repo.to_owned(),
                    name: repo.to_owned(),
                    dataset: None,
                    logical_bytes: if any_measured {
                        Some(logical_bytes)
                    } else {
                        None
                    },
                    stored_bytes: None,
                    item_count: Some(images_scanned as u64),
                    truncated,
                    read_only: false,
                    owner: None,
                    updated_at_ms: None,
                };
            }
        }
        match page.next_cursor {
            Some(cursor) if !page.items.is_empty() => after = Some(cursor),
            _ => break,
        }
    }

    StorageSpaceUsage {
        kind: StorageSpaceKind::Registry,
        id: repo.to_owned(),
        name: repo.to_owned(),
        dataset: None,
        logical_bytes: if any_measured || images_scanned == 0 {
            Some(logical_bytes)
        } else {
            None
        },
        stored_bytes: None,
        item_count: Some(images_scanned as u64),
        truncated,
        read_only: false,
        owner: None,
        updated_at_ms: None,
    }
}

impl Registry for RemoteRegistryView {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        self.console.repositories(prefix, after, limit)
    }

    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        self.console.images(repo, manifests, after, limit)
    }

    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.console.manifest(repo, reference)
    }

    fn create_repository(&self, repo: &str) -> Result<()> {
        self.console.create_repository(repo)
    }

    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.console.delete(repo, reference, revision)
    }
}

impl auth::user::registry::Registry for RemoteRegistryView {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn policy_revision(&self) -> &str {
        &self.revision
    }

    fn grants(&self, identity: &Identity, repo: Option<&str>) -> Grants {
        let mut out = Grants::default();
        for role in self.roles.iter().filter(|r| selected(r, identity)) {
            out.any_access |= role.catalog
                || role
                    .repositories
                    .iter()
                    .any(|g| g.pull || g.push || g.delete);
            out.any_push |= role.repositories.iter().any(|g| g.push);
            out.any_pull |= role.repositories.iter().any(|g| g.pull);
            out.catalog |= role.catalog;
            if permitted(role, repo, Action::Pull) {
                out.pull = true;
                out.pull_aliases.push(role.name.clone());
            }
            if permitted(role, repo, Action::Push) {
                out.push = true;
                out.push_aliases.push(role.name.clone());
            }
            out.delete |= permitted(role, repo, Action::Delete);
        }
        out
    }
}

fn selected(role: &RegistryRole, identity: &Identity) -> bool {
    role.enabled
        && (role.allow_any_authenticated
            || role.subjects_any.contains(&identity.subject)
            || role.groups_any.iter().any(|g| identity.groups.contains(g))
            || role.roles_any.iter().any(|r| identity.roles.contains(r)))
}

fn permitted(role: &RegistryRole, repository: Option<&str>, action: Action) -> bool {
    match action {
        Action::Discover => true,
        Action::Catalog => role.catalog,
        Action::Pull | Action::Push | Action::Delete => repository.is_some_and(|repo| {
            role.repositories.iter().any(|grant| {
                model::pattern::glob_match(&grant.repository, repo)
                    && match action {
                        Action::Pull => grant.pull,
                        Action::Push => grant.push,
                        Action::Delete => grant.delete,
                        _ => false,
                    }
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{StateCondition, StateMutation, StatePage, StateStore, StateValue};
    use model::{ObjectCondition, ObjectInfo, ObjectPage};
    use parking_lot::{Condvar, Mutex};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        time::Duration,
    };

    struct EmptyObjects;
    impl ObjectService for EmptyObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
    }

    struct StubRecords {
        data: Mutex<BTreeMap<String, Vec<u8>>>,
        fail_prefixes: BTreeSet<String>,
        barrier_prefixes: BTreeSet<String>,
        arrived: Mutex<usize>,
        cv: Condvar,
    }

    impl StubRecords {
        fn new(fail_prefixes: BTreeSet<String>, barrier_prefixes: BTreeSet<String>) -> Self {
            Self {
                data: Mutex::new(BTreeMap::new()),
                fail_prefixes,
                barrier_prefixes,
                arrived: Mutex::new(0),
                cv: Condvar::new(),
            }
        }
    }

    impl StateStore for StubRecords {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self.data.lock().get(key).cloned().map(StateValue::from))
        }
        fn save(&self, key: &str, value: &[u8]) -> Result<()> {
            self.data.lock().insert(key.to_owned(), value.to_vec());
            Ok(())
        }
        fn remove(&self, key: &str) -> Result<()> {
            self.data.lock().remove(key);
            Ok(())
        }
        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            if self.barrier_prefixes.contains(prefix) {
                let mut guard = self.arrived.lock();
                *guard += 1;
                self.cv.notify_all();
                while *guard < self.barrier_prefixes.len() {
                    let res = self.cv.wait_for(&mut guard, Duration::from_secs(5));
                    assert!(
                        !res.timed_out(),
                        "expected {} parallel registry tasks, got {}",
                        self.barrier_prefixes.len(),
                        *guard
                    );
                }
            }
            if self.fail_prefixes.contains(prefix) {
                return Err(Error::Io(std::io::Error::other("injected list failure")));
            }
            let guard = self.data.lock();
            let mut keys = Vec::new();
            for key in guard.keys() {
                if key.starts_with(prefix) && after.is_none_or(|c| key.as_str() > c) {
                    keys.push(key.clone());
                    if keys.len() == limit {
                        break;
                    }
                }
            }
            let next_cursor = if keys.len() == limit {
                keys.last().cloned()
            } else {
                None
            };
            Ok(StatePage { keys, next_cursor })
        }
        fn apply(&self, mutations: &[StateMutation]) -> Result<()> {
            let mut guard = self.data.lock();
            for m in mutations {
                let exists = guard.contains_key(&m.key);
                if matches!(m.condition, StateCondition::Missing) && exists {
                    return Err(Error::Conflict("exists".into()));
                }
                match &m.value {
                    Some(v) => {
                        guard.insert(m.key.clone(), v.clone());
                    }
                    None => {
                        guard.remove(&m.key);
                    }
                }
            }
            Ok(())
        }
    }

    #[test]
    fn collect_usage_parallel_preserves_order_and_partial_errors() -> Result<()> {
        let bad_prefix = format!("m/{}/", model::hex::encode(b"repo-bad"));
        let pfx_a = format!("m/{}/", model::hex::encode(b"repo-a"));
        let pfx_c = format!("m/{}/", model::hex::encode(b"repo-c"));
        let records = Arc::new(StubRecords::new(
            BTreeSet::from([bad_prefix]),
            BTreeSet::from([pfx_a, pfx_c]),
        ));
        let view = RemoteRegistryView::new(
            Arc::new(EmptyObjects),
            records,
            "https://registry.local".into(),
            vec![],
        )?;

        let (empty, trunc_empty) = view.collect_usage(None, 16, 16)?;
        assert!(empty.is_empty() && !trunc_empty);
        let (empty_filter, _) = view.collect_usage(Some(&[]), 16, 16)?;
        assert!(empty_filter.is_empty());

        view.create_repository("repo-a")?;
        view.create_repository("repo-bad")?;
        view.create_repository("repo-c")?;

        let (single, _) = view.collect_usage(Some(&["repo-b-missing".into()]), 16, 16)?;
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].name, "repo-b-missing");
        assert!(single[0].logical_bytes.is_none() && single[0].truncated);

        let (spaces, trunc) = view.collect_usage(
            Some(&["repo-a".into(), "repo-bad".into(), "repo-c".into()]),
            16,
            16,
        )?;
        assert!(!trunc);
        let names: Vec<&str> = spaces.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["repo-a", "repo-bad", "repo-c"]);
        assert_eq!(spaces[0].logical_bytes, Some(0));
        assert!(!spaces[0].truncated);
        assert!(spaces[1].logical_bytes.is_none());
        assert!(spaces[1].truncated);
        assert_eq!(spaces[2].logical_bytes, Some(0));
        assert!(!spaces[2].truncated);
        Ok(())
    }
}
