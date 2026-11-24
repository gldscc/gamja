//! Authorize bounded Files writes against an admitted approval view.
use super::*;
use std::ops::Range;

fn eligible_inode(tx: &kv::ReadTransaction, attrs: &Attributes) -> Result<bool> {
    if attrs.kind != Kind::File || attrs.nlink == 0 {
        return Ok(false);
    }
    Ok(tx
        .open_table(TRUNCATES)
        .map_err(backend)?
        .get(attrs.inode)
        .map_err(backend)?
        .is_none())
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Authorize an exact byte range against the inode version selected for approval.
    pub fn describe_approved_write(
        &self,
        snapshot: kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        range: Range<u64>,
        timestamp: Time,
        check: impl FnOnce(&Attributes) -> Result<()>,
    ) -> Result<ApprovedWrite> {
        let bytes = range
            .end
            .checked_sub(range.start)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or(Error::Invalid)?;
        let tx = self.database.begin_read_at(snapshot).map_err(backend)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        check(&node.attrs)?;
        if !eligible_inode(&tx, &node.attrs)? {
            return Err(Error::Conflict);
        }
        let edit = ApprovedWrite {
            inode,
            generation: node.attrs.generation,
            offset: range.start,
            bytes,
            predecessor_change: node.attrs.change,
            timestamp,
        };
        edit.validate(&node)?;
        Ok(edit)
    }

    /// Authorize an exact byte range for journal approval, returning `Ok(None)` specifically
    /// when a regular file inode is ineligible due to open-unlinked (`nlink == 0`) or a
    /// pending `TRUNCATES` cleanup and should fall back to barriered COW.
    pub fn describe_approved_write_or_fallback(
        &self,
        snapshot: kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        range: Range<u64>,
        timestamp: Time,
        check: impl FnOnce(&Attributes) -> Result<()>,
    ) -> Result<Option<ApprovedWrite>> {
        let bytes = range
            .end
            .checked_sub(range.start)
            .filter(|&len| len > 0 && len <= ApprovedWrite::MAX_BYTES as u64)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or(Error::Invalid)?;
        if range.end > i64::MAX as u64 || timestamp.nanos >= 1_000_000_000 {
            return Err(Error::Invalid);
        }
        let tx = self.database.begin_read_at(snapshot).map_err(backend)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        check(&node.attrs)?;
        if node.attrs.kind != Kind::File {
            return Err(if node.attrs.kind == Kind::Directory {
                Error::IsDirectory
            } else {
                Error::Invalid
            });
        }
        if !eligible_inode(&tx, &node.attrs)? {
            return Ok(None);
        }
        let edit = ApprovedWrite {
            inode,
            generation: node.attrs.generation,
            offset: range.start,
            bytes,
            predecessor_change: node.attrs.change,
            timestamp,
        };
        edit.validate(&node)?;
        Ok(Some(edit))
    }
}
