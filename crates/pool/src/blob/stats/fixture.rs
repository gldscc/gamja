use super::NativeBlob;
use crate::blob::WRITER_WAIT;
use model::{DatasetId, Result};

impl NativeBlob {
    /// Batch small payloads through the normal Blob transaction path for stats RPC fixtures.
    #[doc(hidden)]
    pub fn prepare_stats_fixture_batch(&self, dataset: DatasetId, blocks: &[&[u8]]) -> Result<()> {
        let encoded = self.encode_many_small(dataset, blocks)?;
        let refs: Vec<_> = encoded.iter().collect();
        self.inner.store.transaction_wait(WRITER_WAIT, |tx| {
            self.prepare_many_encoded_in(tx, &refs)?;
            Ok(())
        })
    }
}
