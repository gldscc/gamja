#![forbid(unsafe_code)]
//! O(1) Zero-Copy Projection Catalog (`\x82proj/` & `\x82proj_inode/`) backed by `volume::Store`.

use super::{
    keys, overlay, read,
    tree_builder::{build_virtual_tree, encode_tree_kv_entries},
};
use crate::{blob::NativeBlob, branch::BranchStore};
use contracts::{
    BlobPort, OperationAllocator,
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    frames::FrameSink,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
        ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort,
        ProjectionRef,
    },
};
use model::{Error, Result, time::unix_now_ms};
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};
use volume::Store;

const WRITE_WAIT: Duration = Duration::from_secs(2);
const SCAN_PAGE: usize = volume::tree::MAX_SCAN;

/// Embedded cross-protocol zero-copy unified view catalog and POSIX/range engine.
#[derive(Clone)]
pub struct ProjectionStore {
    store: Arc<Store>,
    blob: Arc<dyn BlobPort + Send + Sync>,
    allocator: Arc<dyn OperationAllocator + Send + Sync>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    overlay_lock: Arc<Mutex<()>>,
}

impl ProjectionStore {
    /// Open a projection store backed by `volume::Store` and [`NativeBlob`].
    pub fn new(store: Arc<Store>, blob: Arc<NativeBlob>) -> Self {
        let allocator: Arc<dyn OperationAllocator + Send + Sync> =
            Arc::clone(&blob) as Arc<dyn OperationAllocator + Send + Sync>;
        let blob_port: Arc<dyn BlobPort + Send + Sync> = blob;
        Self {
            store,
            blob: blob_port,
            allocator,
            clock_ms: Arc::new(unix_now_ms),
            overlay_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Construct with an explicit [`BlobPort`] and [`OperationAllocator`] (useful for testing/spies).
    pub fn with_blob_port(
        store: Arc<Store>,
        blob: Arc<dyn BlobPort + Send + Sync>,
        allocator: Arc<dyn OperationAllocator + Send + Sync>,
    ) -> Self {
        Self {
            store,
            blob,
            allocator,
            clock_ms: Arc::new(unix_now_ms),
            overlay_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Attach a deterministic millisecond clock (useful for tests).
    pub fn with_clock(mut self, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock_ms = clock_ms;
        self
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }

    /// Mount a projection in `O(1)` data copy (`copied_bytes == 0`), building virtual POSIX
    /// inodes referencing existing source chunk receipts.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let spec = &req.spec;
        let now_ms = self.now_ms();
        let now_secs = now_ms / 1000;
        let built = build_virtual_tree(spec, now_secs)?;

        let projection_ref = ProjectionRef {
            projection_id: spec.projection_id.clone(),
            export_path: spec.export_path.clone(),
            source: spec.source.clone(),
            mode: spec.mode.clone(),
            rbac: spec.rbac.clone(),
            file_count: built.file_count,
            dir_count: built.dir_count,
            total_bytes: built.total_bytes,
            copied_bytes: 0,
            created_at_ms: now_ms,
        };

        let meta_key = keys::proj_meta_key(&spec.projection_id);
        if self.store.snapshot()?.get(&meta_key)?.is_some() {
            return Err(Error::Conflict(format!(
                "projection '{}' already exists",
                spec.projection_id
            )));
        }

        let kv_entries = encode_tree_kv_entries(&spec.projection_id, &built)?;
        let encoded_ref = keys::encode_projection_ref(&projection_ref)?;

        let max_ops = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .max(1);
        if kv_entries.len() < max_ops {
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                if tx.get(&meta_key)?.is_some() {
                    return Err(Error::Conflict(format!(
                        "projection '{}' already exists",
                        spec.projection_id
                    )));
                }
                for (k, v) in &kv_entries {
                    tx.put(k, v.as_slice())?;
                }
                tx.put(&meta_key, &encoded_ref)?;
                Ok(())
            })?;
        } else {
            for chunk in kv_entries.chunks(max_ops) {
                self.store.transaction_wait(WRITE_WAIT, |tx| {
                    for (k, v) in chunk {
                        tx.put(k, v.as_slice())?;
                    }
                    Ok(())
                })?;
            }
            if let Err(err) = self.store.transaction_wait(WRITE_WAIT, |tx| {
                if tx.get(&meta_key)?.is_some() {
                    return Err(Error::Conflict(format!(
                        "projection '{}' already exists",
                        spec.projection_id
                    )));
                }
                tx.put(&meta_key, &encoded_ref)
            }) {
                let _ = self.delete_inode_keys(&spec.projection_id);
                return Err(err);
            }
        }

        if let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode {
            let branches =
                BranchStore::with_clock(Arc::clone(&self.store), Arc::clone(&self.clock_ms));
            match branches.get_branch(branch_id) {
                Ok(existing) => {
                    if existing.status != BranchStatus::Active {
                        let _ = self.delete_projection(&DeleteProjectionReq {
                            projection_id: spec.projection_id.clone(),
                        });
                        return Err(Error::Conflict(format!(
                            "branch '{branch_id}' is not active"
                        )));
                    }
                }
                Err(Error::NotFound) => {
                    if let Err(err) = branches.create_branch(&CreateBranchReq {
                        branch_id: branch_id.clone(),
                        parent_branch: None,
                        scope: BranchScope::Namespace(format!("projection:{}", spec.projection_id)),
                        as_of: None,
                    }) {
                        let _ = self.delete_projection(&DeleteProjectionReq {
                            projection_id: spec.projection_id.clone(),
                        });
                        return Err(err);
                    }
                }
                Err(err) => {
                    let _ = self.delete_projection(&DeleteProjectionReq {
                        projection_id: spec.projection_id.clone(),
                    });
                    return Err(err);
                }
            }
        }

        Ok(projection_ref)
    }

    /// Fetch projection metadata by [`ProjectionId`].
    pub fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        let snap = self.store.snapshot()?;
        let raw = snap
            .get(&keys::proj_meta_key(projection_id))?
            .ok_or(Error::NotFound)?;
        keys::decode_projection_ref(&raw)
    }

    /// List all mounted projections ordered by `projection_id`.
    pub fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        let snap = self.store.snapshot()?;
        if !snap.may_contain_prefix(keys::PROJ_PREFIX) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(keys::PROJ_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
            if page.entries.is_empty() {
                break;
            }
            for (key, val) in &page.entries {
                if !key.starts_with(keys::PROJ_PREFIX) {
                    return Ok(out);
                }
                out.push(keys::decode_projection_ref(val)?);
            }
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        Ok(out)
    }

    /// Unmount and delete a projection catalog and its `\x82proj_inode/` records.
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        let meta_key = keys::proj_meta_key(&req.projection_id);
        if self.store.snapshot()?.get(&meta_key)?.is_none() {
            return Err(Error::NotFound);
        }
        self.delete_inode_keys(&req.projection_id)?;
        self.store
            .transaction_wait(WRITE_WAIT, |tx| tx.delete(&meta_key))?;
        Ok(())
    }

    fn delete_inode_keys(&self, projection_id: &ProjectionId) -> Result<()> {
        let prefix = keys::proj_inode_prefix(projection_id);
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.store.snapshot()?;
            let page = snap.scan_prefix(&prefix, cursor.as_deref(), batch_limit)?;
            if page.entries.is_empty() {
                break;
            }
            let mut batch_keys = Vec::with_capacity(page.entries.len());
            for (k, _) in &page.entries {
                if !k.starts_with(&prefix) {
                    break;
                }
                batch_keys.push(k.clone());
            }
            if batch_keys.is_empty() {
                break;
            }
            if let Some(last) = batch_keys.last() {
                cursor = Some(last.clone());
            }
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                for key in &batch_keys {
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            if page.next_cursor.is_none() || batch_keys.len() < page.entries.len() {
                break;
            }
        }
        Ok(())
    }

    /// Stream `[offset .. offset + length)` of a projected file into a zero-copy [`FrameSink`].
    pub fn read_range_frames(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        sink: &mut dyn FrameSink,
    ) -> Result<u64> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(actor.principal, actor.roles, false)?;
        let node = overlay::load_inode(&self.store, &record, inode)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(Error::InvalidArgument("cannot read directory inode"));
        }
        read::read_spans_frames(
            self.blob.as_ref(),
            &node.spans,
            node.size_bytes,
            offset,
            length,
            sink,
        )
    }

    fn lock_overlay(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.overlay_lock
            .lock()
            .map_err(|_| Error::ResourceExhausted("projection overlay lock poisoned".into()))
    }
}

impl ProjectionPort for ProjectionStore {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        Self::create_projection(self, req)
    }

    fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        Self::get_projection(self, projection_id)
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Self::list_projections(self)
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        Self::delete_projection(self, req)
    }

    fn getattr(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, false)?;
        overlay::load_inode(&self.store, &record, inode)
    }

    fn lookup(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, false)?;
        overlay::lookup_child(&self.store, &record, parent_inode, name)
    }

    fn readdir(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, false)?;
        overlay::list_dir(&self.store, &record, dir_inode)
    }

    fn readdir_page(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        after: Option<&str>,
        limit: usize,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedDirPage> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, false)?;
        overlay::list_dir_page(&self.store, &record, dir_inode, after, limit)
    }

    fn read_range(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        output: &mut dyn Write,
    ) -> Result<u64> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(actor.principal, actor.roles, false)?;
        let node = overlay::load_inode(&self.store, &record, inode)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(Error::InvalidArgument("cannot read directory inode"));
        }
        read::read_spans_range(
            self.blob.as_ref(),
            &node.spans,
            node.size_bytes,
            offset,
            length,
            output,
        )
    }

    fn write_overlay(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        data: &[u8],
        actor: ProjectionActor<'_>,
    ) -> Result<u64> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(actor.principal, actor.roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::write_file_overlay(
            overlay::OverlayWriteContext {
                store: &self.store,
                blob: self.blob.as_ref(),
                allocator: self.allocator.as_ref(),
            },
            &record,
            inode,
            offset,
            data,
            self.now_secs(),
        )
    }

    fn create_overlay_file(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::create_entry_overlay(
            &self.store,
            &record,
            parent_inode,
            name,
            ProjectedInodeKind::File,
            mode,
            self.now_secs(),
        )
    }

    fn mkdir_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::create_entry_overlay(
            &self.store,
            &record,
            parent_inode,
            name,
            ProjectedInodeKind::Directory,
            mode,
            self.now_secs(),
        )
    }

    fn unlink_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<()> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::unlink_entry_overlay(&self.store, &record, parent_inode, name)
    }

    fn rename_overlay(
        &self,
        projection_id: &ProjectionId,
        source_parent_inode: u64,
        source_name: &str,
        target_parent_inode: u64,
        target_name: &str,
        actor: ProjectionActor<'_>,
    ) -> Result<()> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(actor.principal, actor.roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::rename_entry_overlay(
            &self.store,
            &record,
            overlay::OverlayRename {
                src_parent: source_parent_inode,
                src_name: source_name,
                dst_parent: target_parent_inode,
                dst_name: target_name,
            },
            self.now_secs(),
        )
    }
}
