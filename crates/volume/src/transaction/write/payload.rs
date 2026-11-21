use super::Transaction;
use super::writer::count_append;
use crate::{Address, Error, Result};
impl Transaction<'_> {
    pub fn append_bytes(&mut self, bytes: &[u8]) -> Result<Address> {
        self.run(bytes.len(), |transaction| {
            if bytes.len() > transaction.inner.budget.limits().max_transfer_bytes {
                return Err(Error::InvalidArgument(
                    "raw append transfer exceeds configured bound",
                ));
            }
            count_append(
                &mut transaction.appended_bytes,
                bytes.len(),
                transaction.inner.budget.limits().max_write_bytes,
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
                    "raw read transfer exceeds configured bound",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, PAGE_BYTES, Store, device::Group};

    #[test]
    fn writer_reads_only_committed_payload_with_all_public_views_held() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let group = Group::create_image(directory.path().join("pool.img"), 16 << 20)?;
        let store = Store::new(
            group,
            Limits {
                max_transfer_bytes: PAGE_BYTES,
                max_read_views: 1,
                ..Limits::default()
            },
        )?;
        let published = store.transaction(|tx| tx.append_bytes(&[7; PAGE_BYTES]))?;
        let view = store.snapshot()?;
        let mut tx = store.begin_write()?;
        let pending = tx.append_bytes(&[9; PAGE_BYTES])?;
        let cost = tx.write_cost();
        let before = store.telemetry();
        tx.with_committed_payload_reader(|read| {
            let mut output = [0; PAGE_BYTES];
            read(published, &mut output)?;
            assert_eq!(output, [7; PAGE_BYTES]);
            assert!(read(pending, &mut output).is_err());
            assert!(matches!(
                read(published, &mut [0; PAGE_BYTES + 1]),
                Err(Error::InvalidArgument(_))
            ));
            Ok(())
        })?;
        let after = store.telemetry();
        assert_eq!(tx.write_cost(), cost);
        assert_eq!(after.reads - before.reads, 3);
        assert_eq!(after.read_bytes - before.read_bytes, PAGE_BYTES as u64);
        assert_eq!(after.errors - before.errors, 2);
        assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
        tx.abort()?;
        drop(view);
        Ok(())
    }
}
