use crate::{
    Address, Error, PAGE_BYTES, Result,
    device::{Group, SnapshotReader},
    page::{PageRead, PageWrite},
};
pub(super) struct Writer<'a> {
    pub group: &'a mut Group,
    pub committed: SnapshotReader,
    pub inner: &'a super::super::Inner,
    pub appended: &'a mut usize,
    pub limit: usize,
}
impl PageRead for Writer<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if self.committed.committed_page_candidate(address)? {
            self.inner
                .cache
                .read(&self.committed, &self.inner.budget, address)
        } else {
            // New pages can be read during root collapse/key comparison, but remain unACKed.
            self.group.read_page(address)
        }
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        if self.committed.committed_page_candidate(address)? {
            self.inner
                .cache
                .read_verified(&self.committed, &self.inner.budget, address)
        } else {
            self.group.read_verified_page(address)
        }
    }
}
impl PageWrite for Writer<'_> {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        count_append(self.appended, PAGE_BYTES, self.limit)?;
        self.group.append_page(page)
    }
    fn packed_tree_pages(&self) -> bool {
        self.group.packed_tree_pages()
    }
}
pub(super) fn count_append(current: &mut usize, bytes: usize, limit: usize) -> Result<()> {
    let next = current
        .checked_add(bytes)
        .filter(|bytes| *bytes <= limit)
        .ok_or_else(|| {
            Error::ResourceExhausted("raw write batch exceeds appended-page budget".to_owned())
        })?;
    *current = next;
    Ok(())
}
