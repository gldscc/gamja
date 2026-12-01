//! Lock-free container-list and export-info caches (`ArcSwap`/`ArcSwapOption`)
//! plus cache-backed share opening and stale-entry retry logic.

use super::{
    RemoteFilesStorage,
    io::{SingleShareAdapter, map_files_error},
    policy::RemoteFilesPolicy,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    containers::{Container, Directory as CatalogDirectory, Kind as ContainerKind},
    files::{FilesExportInfo, FilesPort},
};
use model::{DatasetId, Error, MutexExt, Result};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Default TTL for cached catalog container lists.
pub const SHARE_CACHE_TTL: Duration = Duration::from_secs(3);

struct CachedContainerList {
    items: Arc<[Container]>,
    cached_at: Instant,
}

/// Lock-free TTL cache for catalog container lists (`ArcSwapOption` on the hot read path).
pub struct ContainerListCache {
    kind: ContainerKind,
    ttl_ms: AtomicU64,
    epoch: AtomicU64,
    entry: ArcSwapOption<CachedContainerList>,
    write_lock: Mutex<()>,
}

impl ContainerListCache {
    pub fn new(kind: ContainerKind, ttl: Duration) -> Self {
        Self {
            kind,
            ttl_ms: AtomicU64::new(ttl.as_millis() as u64),
            epoch: AtomicU64::new(0),
            entry: ArcSwapOption::empty(),
            write_lock: Mutex::new(()),
        }
    }

    /// Returns `(containers, from_cache)` using a wait-free `ArcSwapOption` load when warm.
    pub fn get_or_load(&self, catalog: &dyn CatalogDirectory) -> Result<(Arc<[Container]>, bool)> {
        let ttl = Duration::from_millis(self.ttl_ms.load(Ordering::Acquire));
        if !ttl.is_zero() {
            let guard = self.entry.load();
            if let Some(cached) = guard.as_ref().filter(|c| c.cached_at.elapsed() < ttl) {
                return Ok((Arc::clone(&cached.items), true));
            }
        }
        let start_epoch = self.epoch.load(Ordering::Acquire);
        let items: Arc<[Container]> = catalog.containers(self.kind)?.into();
        let _guard = self.write_lock.lock_or_recover();
        if self.epoch.load(Ordering::Acquire) == start_epoch {
            self.entry.store(Some(Arc::new(CachedContainerList {
                items: Arc::clone(&items),
                cached_at: Instant::now(),
            })));
        }
        Ok((items, false))
    }

    /// Invalidates the cached list and bumps the epoch so in-flight loads do not repopulate stale data.
    pub fn invalidate(&self) {
        let _guard = self.write_lock.lock_or_recover();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.entry.store(None);
    }

    /// Invalidates and immediately reloads the container list from `catalog`.
    pub fn refresh(&self, catalog: &dyn CatalogDirectory) -> Result<Arc<[Container]>> {
        self.invalidate();
        let (items, _) = self.get_or_load(catalog)?;
        Ok(items)
    }

    /// Updates the cache TTL dynamically (for example in tests or runtime tuning).
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_ms.store(ttl.as_millis() as u64, Ordering::Release);
    }
}

pub(super) struct ExportInfoCache {
    entries: ArcSwap<HashMap<DatasetId, FilesExportInfo>>,
    write_lock: Mutex<()>,
}

impl ExportInfoCache {
    pub(super) fn new() -> Self {
        Self {
            entries: ArcSwap::from_pointee(HashMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    pub(super) fn get_or_load(
        &self,
        dataset: DatasetId,
        files: &Arc<dyn FilesPort>,
    ) -> Result<FilesExportInfo> {
        if let Some(info) = self.entries.load().get(&dataset).copied() {
            return Ok(info);
        }
        let info = files.export_info().map_err(map_files_error)?;
        let _guard = self.write_lock.lock_or_recover();
        let current = self.entries.load();
        if let Some(existing) = current.get(&dataset).copied() {
            return Ok(existing);
        }
        let mut next = (**current).clone();
        next.insert(dataset, info);
        self.entries.store(Arc::new(next));
        Ok(info)
    }

    pub(super) fn remove(&self, dataset: DatasetId) {
        let _guard = self.write_lock.lock_or_recover();
        let current = self.entries.load();
        if current.contains_key(&dataset) {
            let mut next = (**current).clone();
            next.remove(&dataset);
            self.entries.store(Arc::new(next));
        }
    }
}

pub(super) struct EnteredShare {
    pub(super) container: Container,
    pub(super) shares: Arc<[Container]>,
    pub(super) lease: Box<dyn Send + Sync>,
    pub(super) from_cache: bool,
}

pub(super) struct OpenedShare {
    pub(super) container: Container,
    pub(super) shares: Arc<[Container]>,
    pub(super) _lease: Box<dyn Send + Sync>,
    pub(super) adapter: SingleShareAdapter,
}

impl<P: RemoteFilesPolicy> RemoteFilesStorage<P> {
    /// Invalidates the cached share list so the next lookup refreshes from the catalog.
    pub fn invalidate_cache(&self) {
        self.shares_cache.invalidate();
    }

    /// Updates the share-list cache TTL.
    pub fn set_cache_ttl(&self, ttl: Duration) {
        self.shares_cache.set_ttl(ttl);
    }

    pub(super) fn refresh_shares(&self) -> Result<Arc<[Container]>> {
        self.shares_cache.refresh(self.catalog.as_ref())
    }

    fn lookup_share(&self, share: &str) -> Result<(Container, Arc<[Container]>, bool)> {
        let (shares, from_cache) = self.shares_cache.get_or_load(self.catalog.as_ref())?;
        if let Some(found) = shares
            .iter()
            .find(|c| c.id == share || c.name == share)
            .cloned()
        {
            return Ok((found, shares, from_cache));
        }
        if from_cache {
            let fresh = self.refresh_shares()?;
            if let Some(found) = fresh
                .iter()
                .find(|c| c.id == share || c.name == share)
                .cloned()
            {
                return Ok((found, fresh, false));
            }
        }
        Err(Error::NotFound)
    }

    pub(super) fn enter_share(&self, share: &str) -> Result<EnteredShare> {
        let (container, shares, from_cache) = self.lookup_share(share)?;
        match self.catalog.enter(DatasetId(container.dataset)) {
            Ok(lease) => Ok(EnteredShare {
                container,
                shares,
                lease,
                from_cache,
            }),
            Err(Error::NotFound | Error::Conflict(_)) if from_cache => {
                self.shares_cache.invalidate();
                let (fresh, fresh_shares, _) = self.lookup_share(share)?;
                let lease = self.catalog.enter(DatasetId(fresh.dataset))?;
                Ok(EnteredShare {
                    container: fresh,
                    shares: fresh_shares,
                    lease,
                    from_cache: false,
                })
            }
            Err(err) => Err(err),
        }
    }

    fn build_opened_share(
        &self,
        entered: EnteredShare,
        files: Arc<dyn FilesPort>,
        info: FilesExportInfo,
    ) -> OpenedShare {
        let read_only = self.policy.is_share_read_only(&entered.container);
        OpenedShare {
            container: entered.container,
            shares: entered.shares,
            _lease: entered.lease,
            adapter: SingleShareAdapter {
                files,
                root: info.root,
                read_only,
            },
        }
    }

    fn open_share_adapter(&self, share: &str) -> Result<OpenedShare> {
        let entered = self.enter_share(share)?;
        let dataset = DatasetId(entered.container.dataset);
        let files = (self.open_files)(dataset);
        match self.export_info_cache.get_or_load(dataset, &files) {
            Ok(info) => Ok(self.build_opened_share(entered, files, info)),
            Err(Error::NotFound | Error::Conflict(_)) if entered.from_cache => {
                drop(entered.lease);
                self.export_info_cache.remove(dataset);
                self.shares_cache.invalidate();
                let fresh = self.enter_share(share)?;
                let fresh_dataset = DatasetId(fresh.container.dataset);
                let fresh_files = (self.open_files)(fresh_dataset);
                let info = self
                    .export_info_cache
                    .get_or_load(fresh_dataset, &fresh_files)?;
                Ok(self.build_opened_share(fresh, fresh_files, info))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn with_share<T>(
        &self,
        share: &str,
        run: impl FnOnce(&SingleShareAdapter, &Container, &[Container]) -> Result<T>,
    ) -> Result<T> {
        let opened = self.open_share_adapter(share)?;
        let result = run(&opened.adapter, &opened.container, &opened.shares);
        if matches!(result, Err(Error::Conflict(_))) {
            self.shares_cache.invalidate();
        }
        result
    }

    pub(super) fn check_writable_path(
        &self,
        current: &Container,
        all_shares: &[Container],
        path: &str,
    ) -> Result<()> {
        self.policy
            .check_writable_path(current, all_shares, path, &|| self.refresh_shares())
    }
}
