#![forbid(unsafe_code)]
//! Virtual POSIX directory/inode tree construction for `O(1)` zero-copy projections.

use super::keys;
use contracts::{
    files::ROOT_INODE,
    unified_view::{
        MountProjectionSpec, ProjectedInode, ProjectedInodeKind, ProjectionId,
        normalize_relative_path,
    },
};
use model::{Error, Result};
use std::collections::HashMap;

pub(super) struct BuiltTree {
    pub inodes: Vec<ProjectedInode>,
    pub dentries: Vec<(u64, String, u64)>,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    pub next_inode: u64,
}

pub(super) enum KvValue {
    Bytes(Vec<u8>),
    U64Be([u8; 8]),
}

impl KvValue {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::U64Be(bytes) => bytes,
        }
    }
}

struct TreeBuilderState {
    inodes: Vec<ProjectedInode>,
    dentries: Vec<(u64, String, u64)>,
    dir_map: HashMap<u64, HashMap<String, u64>>,
    next_inode: u64,
    dir_count: u64,
    file_count: u64,
    total_bytes: u64,
    dir_mode: u32,
    file_mode: u32,
    now_secs: u64,
}

impl TreeBuilderState {
    fn new(spec: &MountProjectionSpec, now_secs: u64) -> Self {
        let (dir_mode, file_mode) = if spec.mode.is_read_only() {
            (0o555, 0o444)
        } else {
            (0o755, 0o644)
        };
        let root = ProjectedInode {
            inode: ROOT_INODE,
            parent_inode: ROOT_INODE,
            name: "/".to_owned(),
            full_path: "/".to_owned(),
            kind: ProjectedInodeKind::Directory,
            size_bytes: 0,
            mode: dir_mode,
            mtime_secs: now_secs,
            spans: Vec::new(),
        };
        Self {
            inodes: vec![root],
            dentries: Vec::new(),
            dir_map: HashMap::new(),
            next_inode: ROOT_INODE + 1,
            dir_count: 1,
            file_count: 0,
            total_bytes: 0,
            dir_mode,
            file_mode,
            now_secs,
        }
    }

    fn alloc_inode(&mut self) -> Result<u64> {
        let id = self.next_inode;
        self.next_inode = self
            .next_inode
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("projected inode space exhausted".into()))?;
        Ok(id)
    }

    fn ensure_dir_chain(&mut self, dir_segments: &[String]) -> Result<(u64, String)> {
        let mut parent = ROOT_INODE;
        let mut path_acc = String::new();
        for seg in dir_segments {
            path_acc.push('/');
            path_acc.push_str(seg);
            if let Some(&existing_dir) = self
                .dir_map
                .get(&parent)
                .and_then(|children| children.get(seg.as_str()))
            {
                parent = existing_dir;
                continue;
            }
            let dir_id = self.alloc_inode()?;
            self.dir_map
                .entry(parent)
                .or_default()
                .insert(seg.clone(), dir_id);
            self.dentries.push((parent, seg.clone(), dir_id));
            self.inodes.push(ProjectedInode {
                inode: dir_id,
                parent_inode: parent,
                name: seg.clone(),
                full_path: path_acc.clone(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: self.dir_mode,
                mtime_secs: self.now_secs,
                spans: Vec::new(),
            });
            self.dir_count += 1;
            parent = dir_id;
        }
        Ok((parent, path_acc))
    }

    fn add_file(
        &mut self,
        parent: u64,
        mut path_acc: String,
        file_name: &str,
        size_bytes: u64,
        spans: Vec<contracts::unified_view::ProjectedChunkSpan>,
    ) -> Result<()> {
        path_acc.push('/');
        path_acc.push_str(file_name);
        let file_id = self.alloc_inode()?;
        self.dentries.push((parent, file_name.to_owned(), file_id));
        self.inodes.push(ProjectedInode {
            inode: file_id,
            parent_inode: parent,
            name: file_name.to_owned(),
            full_path: path_acc,
            kind: ProjectedInodeKind::File,
            size_bytes,
            mode: self.file_mode,
            mtime_secs: self.now_secs,
            spans,
        });
        self.file_count += 1;
        self.total_bytes =
            self.total_bytes
                .checked_add(size_bytes)
                .ok_or(Error::InvalidArgument(
                    "projection total_bytes overflow".into(),
                ))?;
        Ok(())
    }

    fn finish(self) -> BuiltTree {
        BuiltTree {
            inodes: self.inodes,
            dentries: self.dentries,
            file_count: self.file_count,
            dir_count: self.dir_count,
            total_bytes: self.total_bytes,
            next_inode: self.next_inode,
        }
    }
}

pub(super) fn build_virtual_tree(spec: &MountProjectionSpec, now_secs: u64) -> Result<BuiltTree> {
    let mut state = TreeBuilderState::new(spec, now_secs);
    for entry in &spec.entries {
        let segments = normalize_relative_path(&entry.logical_path)?;
        let (parent, path_acc) = state.ensure_dir_chain(&segments[..segments.len() - 1])?;
        let file_name = &segments[segments.len() - 1];
        state.add_file(
            parent,
            path_acc,
            file_name,
            entry.size_bytes,
            entry.chunks.clone(),
        )?;
    }
    Ok(state.finish())
}

pub(super) fn encode_tree_kv_entries(
    projection_id: &ProjectionId,
    built: &BuiltTree,
) -> Result<Vec<(Vec<u8>, KvValue)>> {
    let mut kv_entries = Vec::with_capacity(built.inodes.len() + built.dentries.len() + 2);
    for inode in &built.inodes {
        kv_entries.push((
            keys::proj_inode_key(projection_id, inode.inode),
            KvValue::Bytes(keys::encode_inode(inode)?),
        ));
    }
    for (parent, name, child) in &built.dentries {
        kv_entries.push((
            keys::proj_dentry_key(projection_id, *parent, name)?,
            KvValue::U64Be(child.to_be_bytes()),
        ));
    }
    kv_entries.push((
        keys::proj_next_inode_key(projection_id),
        KvValue::U64Be(built.next_inode.to_be_bytes()),
    ));
    Ok(kv_entries)
}
