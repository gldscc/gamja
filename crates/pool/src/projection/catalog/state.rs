//! `ProjectionStore` state, read/list lookups, and `ProjectionPort` adapter methods.

use super::super::{keys, overlay, read};
use crate::blob::NativeBlob;
use contracts::{
    BlobPort, OperationAllocator,
    files::FilesError,
    frames::FrameSink,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
        ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionPort, ProjectionRef,
    },
};
use model::{Error, Result, time::now_ms};
use parking_lot::Mutex;
use std::{io::Write, sync::Arc};
use volume::Store;

/// Embedded cross-protocol zero-copy unified view catalog and POSIX/range engine.
#[derive(Clone)]
pub struct ProjectionStore {
    pub(super) store: Arc<Store>,
    pub(super) blob: Arc<dyn BlobPort + Send + Sync>,
    pub(super) allocator: Arc<dyn OperationAllocator + Send + Sync>,
    pub(super) durability: Arc<dyn KvDurabilityPort>,
    pub(super) clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub(super) overlay_lock: Arc<Mutex<()>>,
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
            durability: Arc::new(NoopKvDurabilityPort),
            clock_ms: Arc::new(now_ms),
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
            durability: Arc::new(NoopKvDurabilityPort),
            clock_ms: Arc::new(now_ms),
            overlay_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Attach a shard-scoped [`KvDurabilityPort`] for Tier-1 fencing and replication.
    pub fn with_durability(mut self, durability: Arc<dyn KvDurabilityPort>) -> Self {
        self.durability = durability;
        self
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

    pub(super) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    pub(super) fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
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
        let mut out = Vec::new();
        crate::scan_prefix_paged(&snap, keys::PROJ_PREFIX).visit(|_, val| {
            out.push(keys::decode_projection_ref(val)?);
            Ok(())
        })?;
        Ok(out)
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
            return Err(FilesError::IsDirectory.into());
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

    fn lock_overlay(&self) -> Result<parking_lot::MutexGuard<'_, ()>> {
        Ok(self.overlay_lock.lock())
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
            return Err(FilesError::IsDirectory.into());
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
                durability: &self.durability,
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
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
            },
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
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
            },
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
        overlay::unlink_entry_overlay(
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
            },
            &record,
            parent_inode,
            name,
        )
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
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
            },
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
