use super::Transaction;
use crate::{Error, Result};
impl Transaction<'_> {
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.put_if_changed(key, value)?;
        self.dirty = true;
        Ok(())
    }

    /// Stage a value and let the tree determine whether it changes the durable root.
    pub fn put_if_changed(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let bytes = key
            .len()
            .checked_add(value.len())
            .ok_or(Error::InvalidArgument(
                "raw mutation length overflow".into(),
            ))?;
        self.run(bytes, |transaction| {
            transaction.overlay.set(transaction.inner, key, Some(value))
        })
    }
    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.run(key.len(), |transaction| {
            transaction.overlay.set(transaction.inner, key, None)
        })
    }
}
