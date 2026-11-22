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

    /// Delete materialized keys in bounded batches without checkpointing pending edits
    /// to unrelated keys. The caller has already closed admission to these keys.
    pub fn prune_checkpointed_pages<const N: usize>(&self, keys: &[[u8; N]]) -> Result<()> {
        let _writer = self.shard.lock_writer()?;
        let live = self
            .live
            .as_ref()
            .ok_or(Error::InvalidArgument("page pruning requires a live index"))?;
        {
            let live = live
                .read()
                .map_err(|_| corrupt("live index lock poisoned"))?;
            for key in keys {
                self.validate_write_key(key)?;
                if live.get(key).is_some() {
                    return Err(Error::Conflict(
                        "page pruning overlaps a pending approval".into(),
                    ));
                }
            }
        }
        self.shard
            .store
            .transaction_wait(Duration::from_secs(2), |tx| {
                for key in keys {
                    let _memory = self
                        .shard
                        .store
                        .reserve_memory(self.prefix.len() + key.len())?;
                    tx.delete(&self.base_key(key))?;
                }
                Ok(())
            })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruning_a_base_key_preserves_unrelated_pending_edits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let group = crate::device::Group::create_image(dir.path().join("pool"), 64 << 20)?;
        let store = std::sync::Arc::new(crate::Store::new(group, Default::default())?);
        let index = Index::with_live_projection(Shard::create_segmented(
            &dir.path().join("pages"),
            store,
            4,
        )?)?;

        index.put(b"retired", &[9; PAGE_BYTES])?;
        assert!(index.prune_checkpointed_pages(&[*b"retired"]).is_err());
        assert_eq!(index.checkpoint(1)?, 1);
        index.put(b"serving", &[11; PAGE_BYTES])?;
        index.prune_checkpointed_pages(&[*b"retired"])?;

        let mut output = [0; PAGE_BYTES];
        assert!(!index.read_page_value(b"retired", &mut output)?);
        assert!(index.read_page_value(b"serving", &mut output)?);
        assert_eq!(output, [11; PAGE_BYTES]);
        assert_eq!(index.pending_approvals()?, 1);
        Ok(())
    }
}
