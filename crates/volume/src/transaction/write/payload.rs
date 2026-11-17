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
            transaction.group.read_at(address, output)
        })
    }
}
