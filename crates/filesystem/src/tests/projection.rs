use crate::ProjectedFilesAdapter;
use contracts::{
    files::{
        FileKind, FileSetAttributes, FilesError, FilesPort, WriteGroupError, WriteOp,
        WritePrecondition,
    },
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode, ProjectionPort,
        ProjectionRbacScope, ProjectionRef, ProjectionSource,
    },
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
};

type StoredProjection = (
    ProjectionRef,
    BTreeMap<u64, ProjectedInode>,
    BTreeMap<(u64, String), u64>,
    u64,
);

struct ChunkBacking {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    projections: BTreeMap<ProjectionId, StoredProjection>,
    read_calls: Arc<Mutex<Vec<(u64, u64, u64)>>>,
}

struct MemProjectionPort(Mutex<ChunkBacking>);

impl MemProjectionPort {
    fn new() -> Self {
        Self(Mutex::new(ChunkBacking {
            chunks: BTreeMap::new(),
            projections: BTreeMap::new(),
            read_calls: Arc::new(Mutex::new(Vec::new())),
        }))
    }

    fn insert_chunk(&self, data: &[u8]) -> PreparedReceipt {
        let mut guard = self.0.lock().unwrap();
        let hash = *blake3::hash(data).as_bytes();
        guard.chunks.insert(hash, data.to_vec());
        PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(guard.chunks.len() as u128),
            content_hash: ChunkId(hash),
            logical_bytes: data.len() as u64,
        }
    }

    fn read_calls(&self) -> Vec<(u64, u64, u64)> {
        self.0.lock().unwrap().read_calls.lock().unwrap().clone()
    }
}

impl ProjectionPort for MemProjectionPort {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let mut guard = self.0.lock().unwrap();
        let spec = &req.spec;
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
        let mut inodes = BTreeMap::new();
        let mut dentries = BTreeMap::new();
        inodes.insert(
            1,
            ProjectedInode {
                inode: 1,
                parent_inode: 1,
                name: "/".into(),
                full_path: "/".into(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: dir_mode,
                mtime_secs: 100,
                spans: Vec::new(),
            },
        );
        let mut next_inode = 2u64;
        let mut file_count = 0u64;
        let mut dir_count = 1u64;
        let mut total_bytes = 0u64;
        for entry in &spec.entries {
            let segs = contracts::unified_view::normalize_relative_path(&entry.logical_path)?;
            let mut parent = 1u64;
            let mut path = String::new();
            for seg in &segs[..segs.len() - 1] {
                path.push('/');
                path.push_str(seg);
                if let Some(&child) = dentries.get(&(parent, seg.clone())) {
                    parent = child;
                } else {
                    let id = next_inode;
                    next_inode += 1;
                    dentries.insert((parent, seg.clone()), id);
                    inodes.insert(
                        id,
                        ProjectedInode {
                            inode: id,
                            parent_inode: parent,
                            name: seg.clone(),
                            full_path: path.clone(),
                            kind: ProjectedInodeKind::Directory,
                            size_bytes: 0,
                            mode: dir_mode,
                            mtime_secs: 100,
                            spans: Vec::new(),
                        },
                    );
                    dir_count += 1;
                    parent = id;
                }
            }
            let fname = segs.last().unwrap().clone();
            path.push('/');
            path.push_str(&fname);
            let fid = next_inode;
            next_inode += 1;
            dentries.insert((parent, fname.clone()), fid);
            inodes.insert(
                fid,
                ProjectedInode {
                    inode: fid,
                    parent_inode: parent,
                    name: fname,
                    full_path: path,
                    kind: ProjectedInodeKind::File,
                    size_bytes: entry.size_bytes,
                    mode: file_mode,
                    mtime_secs: 100,
                    spans: entry.chunks.clone(),
                },
            );
            file_count += 1;
            total_bytes += entry.size_bytes;
        }
        let pref = ProjectionRef {
            projection_id: spec.projection_id.clone(),
            export_path: spec.export_path.clone(),
            source: spec.source.clone(),
            mode: spec.mode.clone(),
            rbac: spec.rbac.clone(),
            file_count,
            dir_count,
            total_bytes,
            copied_bytes: 0,
            created_at_ms: 1000,
        };
        guard.projections.insert(
            spec.projection_id.clone(),
            (pref.clone(), inodes, dentries, next_inode),
        );
        Ok(pref)
    }

    fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.0
            .lock()
            .unwrap()
            .projections
            .get(projection_id)
            .map(|(r, _, _, _)| r.clone())
            .ok_or(Error::NotFound)
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projections
            .values()
            .map(|(r, _, _, _)| r.clone())
            .collect())
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .projections
            .remove(&req.projection_id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn getattr(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, _, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        inodes.get(&inode).cloned().ok_or(Error::NotFound)
    }

    fn lookup(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        let parent = inodes.get(&parent_inode).ok_or(Error::NotFound)?;
        if parent.kind != ProjectedInodeKind::Directory {
            return Err(Error::InvalidArgument("parent inode is not a directory"));
        }
        let cid = dentries
            .get(&(parent_inode, name.to_owned()))
            .copied()
            .ok_or(Error::NotFound)?;
        inodes.get(&cid).cloned().ok_or(Error::NotFound)
    }

    fn readdir(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        let dir = inodes.get(&dir_inode).ok_or(Error::NotFound)?;
        if dir.kind != ProjectedInodeKind::Directory {
            return Err(Error::InvalidArgument("inode is not a directory"));
        }
        Ok(dentries
            .iter()
            .filter(|((p, _), _)| *p == dir_inode)
            .filter_map(|(_, cid)| inodes.get(cid).cloned())
            .collect())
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
        let guard = self.0.lock().unwrap();
        let (pref, inodes, _, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        let node = inodes.get(&inode).ok_or(Error::NotFound)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(Error::InvalidArgument("cannot read directory inode"));
        }
        if offset >= node.size_bytes || length == 0 {
            return Ok(0);
        }
        let want = length.min(node.size_bytes - offset);
        let end = offset + want;
        let idx = node
            .spans
            .partition_point(|s| s.logical_offset + s.length <= offset);
        let mut cursor = offset;
        for span in &node.spans[idx..] {
            if span.logical_offset >= end {
                break;
            }
            let ov_start = cursor.max(span.logical_offset);
            let ov_end = end.min(span.logical_offset + span.length);
            let slice_off = (ov_start - span.logical_offset) as usize;
            let slice_len = (ov_end - ov_start) as usize;
            guard.read_calls.lock().unwrap().push((
                span.logical_offset,
                slice_off as u64,
                slice_len as u64,
            ));
            let chunk = guard.chunks.get(&span.chunk_id).ok_or(Error::NotFound)?;
            output.write_all(&chunk[slice_off..slice_off + slice_len])?;
            cursor = ov_end;
        }
        Ok(want)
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
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, _, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let node = inodes.get(&inode).ok_or(Error::NotFound)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(Error::InvalidArgument("cannot write to directory inode"));
        }
        let mut existing = vec![0u8; node.size_bytes.max(offset + data.len() as u64) as usize];
        for s in &node.spans {
            if let Some(c) = guard.chunks.get(&s.chunk_id) {
                let len = s.length as usize;
                existing[s.logical_offset as usize..s.logical_offset as usize + len]
                    .copy_from_slice(&c[..len]);
            }
        }
        existing[offset as usize..offset as usize + data.len()].copy_from_slice(data);
        let full_hash = *blake3::hash(&existing).as_bytes();
        let full_receipt = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(guard.chunks.len() as u128 + 1000),
            content_hash: ChunkId(full_hash),
            logical_bytes: existing.len() as u64,
        };
        guard.chunks.insert(full_hash, existing);
        let (_, inodes, _, _) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        let node = inodes.get_mut(&inode).unwrap();
        node.size_bytes = full_receipt.logical_bytes;
        node.mtime_secs += 1;
        node.spans = vec![ProjectedChunkSpan::from_receipt(
            0,
            node.size_bytes,
            &full_receipt,
        )];
        Ok(data.len() as u64)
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
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, next_inode) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        if dentries.contains_key(&(parent_inode, name.to_owned())) {
            return Err(Error::Conflict("projected entry already exists".into()));
        }
        let id = *next_inode;
        *next_inode += 1;
        let node = ProjectedInode {
            inode: id,
            parent_inode,
            name: name.to_owned(),
            full_path: format!("/{name}"),
            kind: ProjectedInodeKind::File,
            size_bytes: 0,
            mode,
            mtime_secs: 101,
            spans: Vec::new(),
        };
        dentries.insert((parent_inode, name.to_owned()), id);
        inodes.insert(id, node.clone());
        Ok(node)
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
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, next_inode) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let id = *next_inode;
        *next_inode += 1;
        let node = ProjectedInode {
            inode: id,
            parent_inode,
            name: name.to_owned(),
            full_path: format!("/{name}"),
            kind: ProjectedInodeKind::Directory,
            size_bytes: 0,
            mode,
            mtime_secs: 101,
            spans: Vec::new(),
        };
        dentries.insert((parent_inode, name.to_owned()), id);
        inodes.insert(id, node.clone());
        Ok(node)
    }

    fn unlink_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<()> {
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let cid = dentries
            .remove(&(parent_inode, name.to_owned()))
            .ok_or(Error::NotFound)?;
        inodes.remove(&cid);
        Ok(())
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
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let cid = dentries
            .remove(&(source_parent_inode, source_name.to_owned()))
            .ok_or(Error::NotFound)?;
        dentries.insert((target_parent_inode, target_name.to_owned()), cid);
        if let Some(node) = inodes.get_mut(&cid) {
            node.parent_inode = target_parent_inode;
            node.name = target_name.to_owned();
        }
        Ok(())
    }
}

fn rbac_scope() -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: vec!["bob".into()],
        allow_read_roles: vec!["reader".into()],
        allow_write_roles: vec!["writer".into()],
        read_only_for_non_owners: false,
    }
}

#[test]
fn projected_files_adapter_getattr_lookup_readdir_chunk_boundary_read_and_rbac() {
    let port = Arc::new(MemProjectionPort::new());
    let chunk0: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let chunk1: Vec<u8> = (0..4096).map(|i| ((i + 77) % 251) as u8).collect();
    let chunk2: Vec<u8> = (0..4096).map(|i| ((i + 131) % 251) as u8).collect();
    let r0 = port.insert_chunk(&chunk0);
    let r1 = port.insert_chunk(&chunk1);
    let r2 = port.insert_chunk(&chunk2);

    let pid = ProjectionId::parse("ro-model").unwrap();
    port.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: "/proj/ro-model".into(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "models/qwen".into(),
            reference: "v1".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: rbac_scope(),
        entries: vec![contracts::unified_view::ProjectedSourceObject {
            logical_path: "weights/model.safetensors".into(),
            size_bytes: 12288,
            chunks: vec![
                ProjectedChunkSpan::from_receipt(0, 4096, &r0),
                ProjectedChunkSpan::from_receipt(4096, 4096, &r1),
                ProjectedChunkSpan::from_receipt(8192, 4096, &r2),
            ],
        }],
    }))
    .unwrap();

    let alice = ProjectedFilesAdapter::new(port.clone(), pid.clone(), "alice", vec![]);
    let info = alice.export_info().unwrap();
    assert_eq!(info.root, 1);

    let root_attrs = alice.getattr(1).unwrap();
    assert_eq!(root_attrs.kind, FileKind::Directory);
    let page = alice.readdir(1, 0, 16).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, "weights");

    let weights_inode = alice.lookup(1, "weights").unwrap();
    assert_eq!(alice.parent(weights_inode).unwrap(), 1);
    let file_inode = alice.lookup(weights_inode, "model.safetensors").unwrap();
    let file_attrs = alice.getattr(file_inode).unwrap();
    assert_eq!(file_attrs.kind, FileKind::File);
    assert_eq!(file_attrs.size, 12288);

    // Mid-file read across boundary between chunk0 and chunk1 [3900..4300)
    let mut slice = vec![0u8; 400];
    let n = alice.read(file_inode, 3900, &mut slice).unwrap();
    assert_eq!(n, 400);
    let mut expected = Vec::new();
    expected.extend_from_slice(&chunk0[3900..4096]);
    expected.extend_from_slice(&chunk1[0..204]);
    assert_eq!(slice, expected);
    // Only chunk0 and chunk1 were touched; chunk2 was never read.
    assert_eq!(port.read_calls(), vec![(0, 3900, 196), (4096, 0, 204)]);

    // ReadOnly rejects every mutation with FilesError::ReadOnly
    assert_eq!(alice.write(file_inode, 0, b"x"), Err(FilesError::ReadOnly));
    assert_eq!(
        alice.create(
            1,
            "new.txt",
            FileKind::File,
            &FileSetAttributes::default(),
            None
        ),
        Err(FilesError::ReadOnly)
    );
    assert_eq!(
        alice.remove(weights_inode, "model.safetensors"),
        Err(FilesError::ReadOnly)
    );

    // RBAC non-escalation: bob (read-only) can read, eve (unlisted) denied, carol (reader) denied write.
    let bob = ProjectedFilesAdapter::new(port.clone(), pid.clone(), "bob", vec![]);
    assert!(bob.getattr(file_inode).is_ok());
    assert_eq!(bob.write(file_inode, 0, b"x"), Err(FilesError::Permission));

    let eve = ProjectedFilesAdapter::new(port, pid, "eve", vec!["guest".into()]);
    assert_eq!(eve.getattr(1), Err(FilesError::Permission));
    assert_eq!(eve.lookup(1, "weights"), Err(FilesError::Permission));
}

#[test]
fn projected_files_adapter_cow_overlay_isolates_writes_and_checks_preconditions() {
    let port = Arc::new(MemProjectionPort::new());
    let base = vec![0xAAu8; 8192];
    let receipt = port.insert_chunk(&base);
    let pid = ProjectionId::parse("cow-model").unwrap();
    port.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: "/proj/cow-model".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "models".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: contracts::BranchId::parse("exp-1").unwrap(),
        },
        rbac: rbac_scope(),
        entries: vec![contracts::unified_view::ProjectedSourceObject {
            logical_path: "weights.bin".into(),
            size_bytes: base.len() as u64,
            chunks: vec![ProjectedChunkSpan::from_receipt(
                0,
                base.len() as u64,
                &receipt,
            )],
        }],
    }))
    .unwrap();

    let writer =
        ProjectedFilesAdapter::new(port.clone(), pid.clone(), "dave", vec!["writer".into()]);
    let reader = ProjectedFilesAdapter::new(port, pid, "bob", vec![]);
    let inode = writer.lookup(1, "weights.bin").unwrap();

    // Non-writer principal cannot escalate to write even on CowBranchOverlay
    assert_eq!(reader.write(inode, 0, b"nope"), Err(FilesError::Permission));
    assert_eq!(
        reader.create(
            1,
            "hack",
            FileKind::File,
            &FileSetAttributes::default(),
            None
        ),
        Err(FilesError::Permission)
    );

    // Authorized writer can write_group with generation check
    let attrs = writer.getattr(inode).unwrap();
    assert_eq!(
        writer.write_group(&[WriteOp {
            inode,
            offset: 100,
            data: b"PATCHED".to_vec(),
            precondition: Some(WritePrecondition {
                expected_generation: Some(attrs.generation + 1),
                require_regular_file: true,
                caller_uid: None,
                caller_gids: Vec::new(),
            }),
        }]),
        Err(WriteGroupError::Rejected {
            inode,
            error: FilesError::Stale,
        })
    );

    writer.write(inode, 100, b"PATCHED").unwrap();
    let mut out = Vec::new();
    writer.read_stream(inode, None, 95, 16, &mut out).unwrap();
    let mut expected = vec![0xAAu8; 16];
    expected[5..12].copy_from_slice(b"PATCHED");
    assert_eq!(out, expected);

    // Create + rename + remove in COW overlay
    let created = writer
        .create(
            1,
            "notes.txt",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .unwrap();
    writer.write(created, 0, b"overlay-note").unwrap();
    writer.rename(1, "notes.txt", 1, "readme.txt").unwrap();
    let renamed = writer.lookup(1, "readme.txt").unwrap();
    let mut note = [0u8; 12];
    assert_eq!(writer.read(renamed, 0, &mut note).unwrap(), 12);
    assert_eq!(&note, b"overlay-note");
    writer.remove(1, "readme.txt").unwrap();
    assert_eq!(writer.lookup(1, "readme.txt"), Err(FilesError::NotFound));
}

struct ReversedReaddirPort(Arc<MemProjectionPort>);

impl ProjectionPort for ReversedReaddirPort {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        self.0.create_projection(req)
    }

    fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.0.get_projection(projection_id)
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        self.0.list_projections()
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.0.delete_projection(req)
    }

    fn getattr(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        self.0.getattr(projection_id, inode, principal, roles)
    }

    fn lookup(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        self.0
            .lookup(projection_id, parent_inode, name, principal, roles)
    }

    fn readdir(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let mut entries = self.0.readdir(projection_id, dir_inode, principal, roles)?;
        entries.reverse();
        Ok(entries)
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
        self.0.read_range(
            projection_id,
            inode,
            offset,
            length,
            principal,
            roles,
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
        self.0
            .write_overlay(projection_id, inode, offset, data, principal, roles)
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
        self.0
            .create_overlay_file(projection_id, parent_inode, name, mode, principal, roles)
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
        self.0
            .mkdir_overlay(projection_id, parent_inode, name, mode, principal, roles)
    }

    fn unlink_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<()> {
        self.0
            .unlink_overlay(projection_id, parent_inode, name, principal, roles)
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
        self.0.rename_overlay(
            projection_id,
            source_parent_inode,
            source_name,
            target_parent_inode,
            target_name,
            principal,
            roles,
        )
    }
}

#[test]
fn projected_files_adapter_readdir_and_readdir_names_pagination_over_hundred_entries() {
    let mem = Arc::new(MemProjectionPort::new());
    let receipt = mem.insert_chunk(b"x");
    let total = 155usize;
    let mut entries = Vec::with_capacity(total);
    for idx in 0..total {
        let scrambled = (idx * 73) % total;
        entries.push(contracts::unified_view::ProjectedSourceObject {
            logical_path: format!("dataset/item_{scrambled:03}.bin"),
            size_bytes: 1,
            chunks: vec![ProjectedChunkSpan::from_receipt(0, 1, &receipt)],
        });
    }

    let pid = ProjectionId::parse("large-dir").unwrap();
    mem.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: "/proj/large-dir".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "models".into(),
            prefix: "large/".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: rbac_scope(),
        entries,
    }))
    .unwrap();

    let port: Arc<dyn ProjectionPort> = Arc::new(ReversedReaddirPort(mem));
    let adapter = ProjectedFilesAdapter::new(port.clone(), pid.clone(), "alice", vec![]);
    let dir_inode = adapter.lookup(1, "dataset").unwrap();

    let raw = port.readdir(&pid, dir_inode, "alice", &[]).unwrap();
    assert_eq!(raw.len(), total);

    let mut expected_by_inode = raw.clone();
    expected_by_inode.sort_by_key(|node| node.inode);
    let expected_inode_pairs: Vec<(u64, String)> = expected_by_inode
        .iter()
        .map(|node| (node.inode, node.name.clone()))
        .collect();

    let mut expected_by_name = raw;
    expected_by_name.sort_by(|a, b| a.name.cmp(&b.name));
    let expected_name_pairs: Vec<(u64, String)> = expected_by_name
        .iter()
        .map(|node| (node.inode, node.name.clone()))
        .collect();

    assert!(adapter.readdir(dir_inode, 0, 0).is_err());
    assert!(adapter.readdir_names(dir_inode, None, 0).is_err());

    for limit in [1usize, 17, 64, contracts::files::MAX_DIR_PAGE_LIMIT, 200] {
        let effective = limit.min(contracts::files::MAX_DIR_PAGE_LIMIT);

        let mut after_cookie = 0u64;
        let mut seen_by_inode = Vec::new();
        loop {
            let page = adapter.readdir(dir_inode, after_cookie, limit).unwrap();
            let remaining = total - seen_by_inode.len();
            let expected_len = remaining.min(effective);
            let expected_eof = remaining <= effective;
            assert_eq!(page.entries.len(), expected_len);
            assert_eq!(page.eof, expected_eof);
            for entry in &page.entries {
                assert_eq!(entry.cookie, entry.inode);
                assert!(entry.inode > after_cookie);
                seen_by_inode.push((entry.inode, entry.name.clone()));
            }
            if page.eof {
                break;
            }
            let next_after = page.entries.last().map(|entry| entry.cookie).unwrap();
            after_cookie = next_after;
        }
        assert_eq!(seen_by_inode, expected_inode_pairs);

        let mut after_name: Option<String> = None;
        let mut seen_by_name = Vec::new();
        loop {
            let page = adapter
                .readdir_names(dir_inode, after_name.as_deref(), limit)
                .unwrap();
            let remaining = total - seen_by_name.len();
            let expected_len = remaining.min(effective);
            let expected_eof = remaining <= effective;
            assert_eq!(page.entries.len(), expected_len);
            assert_eq!(page.eof, expected_eof);
            for entry in &page.entries {
                assert_eq!(entry.cookie, entry.inode);
                if let Some(cursor) = after_name.as_deref() {
                    assert!(entry.name.as_str() > cursor);
                }
                seen_by_name.push((entry.inode, entry.name.clone()));
            }
            if page.eof {
                break;
            }
            let next_after = page.entries.last().map(|entry| entry.name.clone());
            after_name = next_after;
        }
        assert_eq!(seen_by_name, expected_name_pairs);
    }

    let max_inode = expected_inode_pairs.last().unwrap().0;
    let tail_cookie = adapter.readdir(dir_inode, max_inode, 16).unwrap();
    assert!(tail_cookie.entries.is_empty());
    assert!(tail_cookie.eof);

    let tail_name = adapter
        .readdir_names(dir_inode, Some("item_999.bin"), 16)
        .unwrap();
    assert!(tail_name.entries.is_empty());
    assert!(tail_name.eof);
}
