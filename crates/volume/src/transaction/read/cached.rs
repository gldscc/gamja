use super::Snapshot;
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::Class,
    page::{PageRead, VerifiedPage},
    tree,
};

struct Cached<'a>(&'a Snapshot);

impl PageRead for Cached<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        Ok(*self.read_verified_page(address)?.bytes())
    }

    fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
        let _epoch = self.0.enter_read_epoch()?;
        self.0
            .inner
            .cache
            .peek_verified(address)
            .ok_or_else(|| Error::Io(std::io::ErrorKind::WouldBlock.into()))
    }
}

impl Snapshot {
    /// A CPU-only scheduling hint. A miss, contended cache or invalid page is inconclusive.
    /// Reuse must still validate the current index entry and payload through an admitted reader.
    pub fn cached_key_absent(&self, key: &[u8]) -> bool {
        if self.pin.is_revoked() {
            return false;
        }
        if let Some(entry) = self.overlay.get(key) {
            return entry.is_none();
        }
        if !self.filter.may_contain_key(key) {
            return true;
        }
        let Ok(_working) = self
            .inner
            .reserve(tree::POINT_WORKING_BYTES, Class::General)
        else {
            return false;
        };
        matches!(self.tree.get(&Cached(self), key), Ok(None))
    }
}
