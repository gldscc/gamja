//! Sparse page export for an offline owner with a fully checkpointed journal.
use super::*;

const INDEX_PREFIX: usize = PREFIX.len() + 16;

pub struct CheckpointedPages {
    rows: crate::Export,
    prefix: [u8; INDEX_PREFIX + live::KEY_BYTES],
    prefix_len: usize,
}

impl CheckpointedPages {
    pub(super) fn open(
        store: &crate::Store,
        index_prefix: &[u8; INDEX_PREFIX],
        scope: &[u8],
    ) -> Result<Self> {
        if scope.is_empty() || scope.len() > live::KEY_BYTES {
            return Err(Error::InvalidArgument(
                "checkpointed page scope exceeds bound",
            ));
        }
        let prefix_len = INDEX_PREFIX + scope.len();
        let mut prefix = [0; INDEX_PREFIX + live::KEY_BYTES];
        prefix[..INDEX_PREFIX].copy_from_slice(index_prefix);
        prefix[INDEX_PREFIX..prefix_len].copy_from_slice(scope);
        let rows = store.snapshot()?.export(Some(&prefix[..prefix_len]))?;
        Ok(Self {
            rows,
            prefix,
            prefix_len,
        })
    }

    /// Returns the logical key length after copying it into the caller's buffer.
    pub fn next_row(&mut self, key: &mut [u8]) -> Result<Option<(usize, crate::Row)>> {
        let Some(row) = self.rows.next_row()? else {
            return Ok(None);
        };
        if !row.key().starts_with(&self.prefix[..self.prefix_len]) {
            return Ok(None);
        }
        let logical = &row.key()[INDEX_PREFIX..];
        let out = key
            .get_mut(..logical.len())
            .ok_or_else(|| corrupt("checkpointed page key exceeds bound"))?;
        out.copy_from_slice(logical);
        Ok(Some((logical.len(), row)))
    }
}

impl Index {
    /// The caller must prevent journal writes and reuse while consuming this export.
    pub fn checkpointed_pages(&self, scope: &[u8]) -> Result<CheckpointedPages> {
        if self.pending_approvals()? != 0 {
            return Err(Error::Conflict(
                "page export requires a checkpointed journal".into(),
            ));
        }
        CheckpointedPages::open(&self.shard.store, &self.prefix, scope)
    }

    pub fn read_checkpointed_page(
        &self,
        row: &crate::Row,
        out: &mut [u8; PAGE_BYTES],
    ) -> Result<()> {
        read_page(row, out, |extent, out| self.read(extent, out))
    }
}

pub(super) fn read_page(
    row: &crate::Row,
    out: &mut [u8; PAGE_BYTES],
    read: impl FnOnce(Extent, &mut [u8; PAGE_BYTES]) -> Result<()>,
) -> Result<()> {
    if row.value().len() == PAGE_BYTES {
        out.copy_from_slice(row.value());
        Ok(())
    } else {
        read(Extent::decode(row.value())?, out)
    }
}
