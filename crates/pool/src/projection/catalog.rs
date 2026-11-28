#![forbid(unsafe_code)]
//! O(1) Zero-Copy Projection Catalog (`\x82proj/` & `\x82proj_inode/`) backed by `volume::Store`.

use super::{keys, overlay, read};
use crate::{blob::NativeBlob, branch::BranchStore};
use contracts::{
    BlobPort, OperationAllocator,
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    frames::FrameSink,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedDirPage,
        ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode, ProjectionPort,
        ProjectionRef, normalize_relative_path,
    },
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use volume::Store;

const WRITE_WAIT: Duration = Duration::from_secs(2);
const SCAN_PAGE: usize = volume::tree::MAX_SCAN;
const ROOT_INODE: u64 = 1;

struct BuiltTree {
    inodes: Vec<ProjectedInode>,
    dentries: Vec<(u64, String, u64)>,
    file_count: u64,
    dir_count: u64,
    total_bytes: u64,
    next_inode: u64,
}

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
            clock_ms: Arc::new(system_now_ms),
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
            clock_ms: Arc::new(system_now_ms),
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

        enum KvValue {
            Bytes(Vec<u8>),
            U64Be([u8; 8]),
        }
        impl KvValue {
            fn as_slice(&self) -> &[u8] {
                match self {
                    Self::Bytes(bytes) => bytes,
                    Self::U64Be(bytes) => bytes,
                }
            }
        }

        let mut kv_entries: Vec<(Vec<u8>, KvValue)> =
            Vec::with_capacity(built.inodes.len() + built.dentries.len() + 2);
        for inode in &built.inodes {
            kv_entries.push((
                keys::proj_inode_key(&spec.projection_id, inode.inode),
                KvValue::Bytes(keys::encode_inode(inode)?),
            ));
        }
        for (parent, name, child) in &built.dentries {
            kv_entries.push((
                keys::proj_dentry_key(&spec.projection_id, *parent, name)?,
                KvValue::U64Be(child.to_be_bytes()),
            ));
        }
        kv_entries.push((
            keys::proj_next_inode_key(&spec.projection_id),
            KvValue::U64Be(built.next_inode.to_be_bytes()),
        ));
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
    #[allow(clippy::too_many_arguments)]
    pub fn read_range_frames(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        principal: &str,
        roles: &[String],
        sink: &mut dyn FrameSink,
    ) -> Result<u64> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, false)?;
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
        principal: &str,
        roles: &[String],
        output: &mut dyn Write,
    ) -> Result<u64> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, false)?;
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
        principal: &str,
        roles: &[String],
    ) -> Result<u64> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::write_file_overlay(
            &self.store,
            self.blob.as_ref(),
            self.allocator.as_ref(),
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
        principal: &str,
        roles: &[String],
    ) -> Result<()> {
        let record = self.get_projection(projection_id)?;
        record.rbac.authorize(principal, roles, true)?;
        let _guard = self.lock_overlay()?;
        overlay::rename_entry_overlay(
            &self.store,
            &record,
            source_parent_inode,
            source_name,
            target_parent_inode,
            target_name,
            self.now_secs(),
        )
    }
}

fn build_virtual_tree(spec: &MountProjectionSpec, now_secs: u64) -> Result<BuiltTree> {
    let dir_mode = if spec.mode.is_read_only() {
        0o555
    } else {
        0o755
    };
    let file_mode = if spec.mode.is_read_only() {
        0o444
    } else {
        0o644
    };

    let mut inodes = vec![ProjectedInode {
        inode: ROOT_INODE,
        parent_inode: ROOT_INODE,
        name: "/".to_owned(),
        full_path: "/".to_owned(),
        kind: ProjectedInodeKind::Directory,
        size_bytes: 0,
        mode: dir_mode,
        mtime_secs: now_secs,
        spans: Vec::new(),
    }];
    let mut dentries = Vec::new();
    let mut dir_map: BTreeMap<(u64, String), u64> = BTreeMap::new();
    let mut next_inode = ROOT_INODE + 1;
    let mut dir_count = 1u64;
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;

    for entry in &spec.entries {
        let segments = normalize_relative_path(&entry.logical_path)?;
        let mut parent = ROOT_INODE;
        let mut path_acc = String::new();
        for seg in &segments[..segments.len() - 1] {
            path_acc.push('/');
            path_acc.push_str(seg);
            if let Some(&existing_dir) = dir_map.get(&(parent, seg.clone())) {
                parent = existing_dir;
                continue;
            }
            let dir_id = next_inode;
            next_inode = next_inode.checked_add(1).ok_or_else(|| {
                Error::ResourceExhausted("projected inode space exhausted".into())
            })?;
            dir_map.insert((parent, seg.clone()), dir_id);
            dentries.push((parent, seg.clone(), dir_id));
            inodes.push(ProjectedInode {
                inode: dir_id,
                parent_inode: parent,
                name: seg.clone(),
                full_path: path_acc.clone(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: dir_mode,
                mtime_secs: now_secs,
                spans: Vec::new(),
            });
            dir_count += 1;
            parent = dir_id;
        }

        let file_name = &segments[segments.len() - 1];
        path_acc.push('/');
        path_acc.push_str(file_name);
        let file_id = next_inode;
        next_inode = next_inode
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("projected inode space exhausted".into()))?;
        dentries.push((parent, file_name.clone(), file_id));
        inodes.push(ProjectedInode {
            inode: file_id,
            parent_inode: parent,
            name: file_name.clone(),
            full_path: path_acc,
            kind: ProjectedInodeKind::File,
            size_bytes: entry.size_bytes,
            mode: file_mode,
            mtime_secs: now_secs,
            spans: entry.chunks.clone(),
        });
        file_count += 1;
        total_bytes = total_bytes
            .checked_add(entry.size_bytes)
            .ok_or(Error::InvalidArgument("projection total_bytes overflow"))?;
    }

    Ok(BuiltTree {
        inodes,
        dentries,
        file_count,
        dir_count,
        total_bytes,
        next_inode,
    })
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
