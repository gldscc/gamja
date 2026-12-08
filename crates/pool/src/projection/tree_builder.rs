#![forbid(unsafe_code)]
//! Virtual POSIX directory/inode tree construction for `O(1)` zero-copy projections.

use super::keys::{self, ProjectedInodeRef};
use contracts::{
    files::ROOT_INODE,
    unified_view::{
        MountProjectionSpec, ProjectedChunkSpan, ProjectedInodeKind, ProjectionId,
        normalize_relative_path,
    },
};
use model::{Error, Result};
use std::collections::HashMap;

/// Compact `O(1)`-per-node tree entry storing only `(parent_inode, name)` without
/// duplicating ancestor path prefixes; full paths are materialized lazily at encoding boundaries.
pub(super) struct TreeNode {
    pub inode: u64,
    pub parent_inode: u64,
    pub name: String,
    pub kind: ProjectedInodeKind,
    pub size_bytes: u64,
    pub mode: u32,
    pub mtime_secs: u64,
    pub spans: Vec<ProjectedChunkSpan>,
}

pub(super) struct BuiltTree {
    pub nodes: Vec<TreeNode>,
    pub dentries: Vec<(u64, String, u64)>,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    pub next_inode: u64,
}

impl BuiltTree {
    /// Lazily materializes the full POSIX path of `self.nodes[node_idx]` into `out`
    /// by walking `(parent_inode, name)` links in `O(depth)` time using caller-owned scratch.
    pub(super) fn materialize_path_into<'a>(
        &'a self,
        node_idx: usize,
        segments: &mut Vec<&'a str>,
        out: &mut String,
    ) {
        segments.clear();
        out.clear();
        let mut cur = node_idx;
        while cur > 0 {
            let node = &self.nodes[cur];
            segments.push(node.name.as_str());
            cur = usize::try_from(node.parent_inode.saturating_sub(ROOT_INODE)).unwrap_or(0);
        }
        if segments.is_empty() {
            out.push('/');
            return;
        }
        let total_len: usize = segments.iter().map(|s| 1 + s.len()).sum();
        out.reserve(total_len);
        for seg in segments.iter().rev() {
            out.push('/');
            out.push_str(seg);
        }
    }

    #[cfg(test)]
    pub(super) fn materialize_path(&self, inode: u64) -> Option<String> {
        let idx = usize::try_from(inode.checked_sub(ROOT_INODE)?).ok()?;
        if idx >= self.nodes.len() {
            return None;
        }
        let mut segments = Vec::new();
        let mut out = String::new();
        self.materialize_path_into(idx, &mut segments, &mut out);
        Some(out)
    }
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
    nodes: Vec<TreeNode>,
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
        let root = TreeNode {
            inode: ROOT_INODE,
            parent_inode: ROOT_INODE,
            name: "/".to_owned(),
            kind: ProjectedInodeKind::Directory,
            size_bytes: 0,
            mode: dir_mode,
            mtime_secs: now_secs,
            spans: Vec::new(),
        };
        Self {
            nodes: vec![root],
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

    fn ensure_dir_chain(&mut self, dir_segments: &[String]) -> Result<u64> {
        let mut parent = ROOT_INODE;
        for seg in dir_segments {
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
            self.nodes.push(TreeNode {
                inode: dir_id,
                parent_inode: parent,
                name: seg.clone(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: self.dir_mode,
                mtime_secs: self.now_secs,
                spans: Vec::new(),
            });
            self.dir_count += 1;
            parent = dir_id;
        }
        Ok(parent)
    }

    fn add_file(
        &mut self,
        parent: u64,
        file_name: &str,
        size_bytes: u64,
        spans: Vec<ProjectedChunkSpan>,
    ) -> Result<()> {
        let file_id = self.alloc_inode()?;
        self.dentries.push((parent, file_name.to_owned(), file_id));
        self.nodes.push(TreeNode {
            inode: file_id,
            parent_inode: parent,
            name: file_name.to_owned(),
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
            nodes: self.nodes,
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
        let parent = state.ensure_dir_chain(&segments[..segments.len() - 1])?;
        let file_name = &segments[segments.len() - 1];
        state.add_file(parent, file_name, entry.size_bytes, entry.chunks.clone())?;
    }
    Ok(state.finish())
}

pub(super) fn encode_tree_kv_entries(
    projection_id: &ProjectionId,
    built: &BuiltTree,
) -> Result<Vec<(Vec<u8>, KvValue)>> {
    let mut kv_entries = Vec::with_capacity(built.nodes.len() + built.dentries.len() + 2);
    let mut segments = Vec::new();
    let mut path_buf = String::new();
    for (idx, node) in built.nodes.iter().enumerate() {
        built.materialize_path_into(idx, &mut segments, &mut path_buf);
        let inode_ref = ProjectedInodeRef {
            inode: node.inode,
            parent_inode: node.parent_inode,
            name: &node.name,
            full_path: &path_buf,
            kind: node.kind,
            size_bytes: node.size_bytes,
            mode: node.mode,
            mtime_secs: node.mtime_secs,
            spans: &node.spans,
        };
        kv_entries.push((
            keys::proj_inode_key(projection_id, node.inode),
            KvValue::Bytes(keys::encode_inode_ref(&inode_ref)?),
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
