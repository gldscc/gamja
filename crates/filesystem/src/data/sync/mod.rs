use crate::{FileSystem, model::*};
use contracts::{BlobPort, NamespacePort};

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// All writes already persist data and metadata with FILE_SYNC semantics.
    pub fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        offset.checked_add(count as u64).ok_or(Error::Invalid)?;
        if self.getattr(inode)?.kind != Kind::File {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
