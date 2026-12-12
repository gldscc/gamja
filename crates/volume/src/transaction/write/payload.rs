use super::Transaction;
use super::writer::{appended_budget_exhausted, count_append};
use crate::{Address, Error, Result};
impl Transaction<'_> {
    pub fn append_bytes(&mut self, bytes: &[u8]) -> Result<Address> {
        self.run(bytes.len(), |transaction| {
            if bytes.len() > transaction.inner.budget.limits().max_transfer_bytes {
                return Err(Error::InvalidArgument(
                    "raw append transfer exceeds configured bound".into(),
                ));
            }
            count_append(
                &mut transaction.appended_bytes,
                bytes.len(),
                transaction.inner.budget.limits().max_write_bytes,
                appended_budget_exhausted,
            )?;
            let address = transaction.group.append_bytes(bytes)?;
            transaction.dirty = true;
            Ok(address)
        })
    }
    pub fn read_bytes(&mut self, address: Address, output: &mut [u8]) -> Result<()> {
        self.run(output.len(), |transaction| {
            if output.len() > transaction.inner.budget.limits().max_transfer_bytes {
                return Err(Error::InvalidArgument(
                    "raw read transfer exceeds configured bound".into(),
                ));
            }
            if crate::journal::is_segment_address(address) {
                return transaction.inner.read_journal_segment(address, output);
            }
            transaction.group.read_at(address, output)
        })
    }

    /// Read from the published root or an approved journal extent while this writer owns the Store.
    /// The callback borrows the writer's protection without admitting another read view.
    pub fn with_committed_payload_reader<T>(
        &self,
        read: impl FnOnce(&mut dyn FnMut(Address, &mut [u8]) -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        let reader = self.inner.published_reader()?;
        read(&mut |address, output| {
            super::super::read::read_payload(self.inner, &reader, address, output)
        })
    }
}
