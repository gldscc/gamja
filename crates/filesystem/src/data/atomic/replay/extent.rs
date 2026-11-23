use super::*;
use std::ops::Range;

/// One WRITE updates one inode version, even when its payload crosses blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovedWrite {
    pub inode: u64,
    pub generation: u64,
    pub predecessor_change: u64,
    pub timestamp: Time,
    pub offset: u64,
    pub bytes: u32,
}

impl ApprovedWrite {
    pub fn end(self) -> Result<u64> {
        if self.bytes == 0 || self.bytes as usize > MAX_IO {
            return Err(Error::Invalid);
        }
        self.offset
            .checked_add(u64::from(self.bytes))
            .ok_or(Error::Invalid)
    }

    pub(super) fn project(self, node: &mut Node) -> Result<()> {
        let end = self.validate(node)?;
        self.apply(node, end);
        Ok(())
    }

    pub(super) fn validate(self, node: &Node) -> Result<u64> {
        if self.inode != node.attrs.inode
            || self.generation != node.attrs.generation
            || self.predecessor_change != node.attrs.change
        {
            return Err(Error::Stale);
        }
        let end = self.end()?;
        if node.attrs.kind != Kind::File
            || node.attrs.nlink == 0
            || node.attrs.change == u64::MAX
            || self.timestamp.nanos >= 1_000_000_000
        {
            return Err(Error::Invalid);
        }
        Ok(end)
    }

    pub(super) fn apply(self, node: &mut Node, end: u64) {
        node.attrs.size = node.attrs.size.max(end);
        node.attrs.change += 1;
        node.data_change = node.attrs.change;
        node.attrs.mtime = self.timestamp;
        node.attrs.ctime = self.timestamp;
    }
}

#[derive(Clone, Copy)]
enum Edit {
    Block(JournalBlockEdit),
    Write(ApprovedWrite),
}

/// An approved edit and its pinned immutable payload.
#[derive(Clone)]
pub struct ApprovedEdit {
    edit: Edit,
    pub(crate) payload: Arc<dyn ApprovedPayload>,
}

impl ApprovedEdit {
    pub fn block(edit: JournalBlockEdit, payload: Arc<dyn ApprovedPayload>) -> Self {
        Self {
            edit: Edit::Block(edit),
            payload,
        }
    }

    pub fn write(edit: ApprovedWrite, payload: Arc<dyn ApprovedPayload>) -> Result<Self> {
        edit.end()?;
        Ok(Self {
            edit: Edit::Write(edit),
            payload,
        })
    }

    pub(crate) fn inode(&self) -> u64 {
        match self.edit {
            Edit::Block(edit) => edit.inode,
            Edit::Write(edit) => edit.inode,
        }
    }

    pub(crate) fn range(&self) -> Range<u64> {
        match self.edit {
            Edit::Block(edit) => edit.offset..edit.offset.saturating_add(BLOCK_BYTES as u64),
            Edit::Write(edit) => edit.offset..edit.offset + u64::from(edit.bytes),
        }
    }

    pub(crate) fn project(&self, node: &mut Node) -> Result<()> {
        match self.edit {
            Edit::Block(edit) => edit.project(node).map(|_| ()),
            Edit::Write(edit) => edit.project(node),
        }
    }
}
