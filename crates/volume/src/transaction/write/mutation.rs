use super::Transaction;
use crate::{Error, Result};
impl Transaction<'_> {
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let bytes = key
            .len()
            .checked_add(value.len())
            .ok_or(Error::InvalidArgument("raw mutation length overflow"))?;
        self.run(bytes, |transaction| {
            transaction
                .overlay
                .set(transaction.inner, key, Some(value))?;
            transaction.dirty = true;
            Ok(())
        })
    }
    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.run(key.len(), |transaction| {
            transaction.overlay.set(transaction.inner, key, None)
        })
    }
}
