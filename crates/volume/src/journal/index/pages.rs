//! Sparse page exports from fully checkpointed journal views.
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
        Self::at(store.snapshot()?, index_prefix, scope)
    }

    fn at(snapshot: Snapshot, index_prefix: &[u8; INDEX_PREFIX], scope: &[u8]) -> Result<Self> {
        let (prefix, prefix_len) = scoped_prefix(index_prefix, scope)?;
        let rows = snapshot.export(Some(&prefix[..prefix_len]))?;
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

fn scoped_prefix(
    index_prefix: &[u8; INDEX_PREFIX],
    scope: &[u8],
) -> Result<([u8; INDEX_PREFIX + live::KEY_BYTES], usize)> {
    if scope.is_empty() || scope.len() > live::KEY_BYTES {
        return Err(Error::InvalidArgument(
            "checkpointed page scope exceeds bound",
        ));
    }
    let prefix_len = INDEX_PREFIX + scope.len();
    let mut prefix = [0; INDEX_PREFIX + live::KEY_BYTES];
    prefix[..INDEX_PREFIX].copy_from_slice(index_prefix);
    prefix[INDEX_PREFIX..prefix_len].copy_from_slice(scope);
    Ok((prefix, prefix_len))
}

impl Index {
    /// Relocate a sealed key in the caller's exclusive offline transaction.
    pub fn stage_remove_checkpointed_page(
        &self,
        tx: &mut crate::Transaction<'_>,
        key: &[u8],
    ) -> Result<()> {
        if !tx.belongs_to(&self.shard.store) || self.pending_approvals()? != 0 {
            return Err(Error::Conflict(
                "page relocation requires a sealed source index".into(),
            ));
        }
        self.validate_write_key(key)?;
        tx.delete(&self.base_key(key))
    }

    /// Remove the journal binding only after all its checkpointed pages moved.
    pub fn stage_retire_empty_index(&self, tx: &mut crate::Transaction<'_>) -> Result<()> {
        if !tx.belongs_to(&self.shard.store) || self.pending_approvals()? != 0 {
            return Err(Error::Conflict(
                "index retirement requires a sealed source index".into(),
            ));
        }
        let page = tx.scan(Some(&self.prefix), 1)?;
        if page
            .entries
            .first()
            .is_some_and(|(key, _)| key.starts_with(&self.prefix))
        {
            return Err(Error::Conflict(
                "checkpointed index still contains pages".into(),
            ));
        }
        let key = self.shard.identity.checkpoint_key();
        let marker = tx
            .get_committed(&key)?
            .ok_or_else(|| corrupt("missing source index checkpoint"))?;
        if self.shard.identity.read_cursor(Some(&marker))? != self.shard.state()?.checkpointed {
            return Err(corrupt("source index checkpoint changed before retirement"));
        }
        tx.delete(&key)
    }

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
        read_page(row.value(), out, |extent, out| self.read(extent, out))
    }

    /// Walk a previously captured checkpoint. The caller serializes each extent read with GC.
    pub fn checkpointed_pages_at(
        &self,
        snapshot: Snapshot,
        scope: &[u8],
    ) -> Result<CheckpointedPages> {
        CheckpointedPages::at(snapshot, &self.prefix, scope)
    }

    /// Compare only the sector index rows belonging to this logical scope.
    pub fn visit_checkpointed_page_changes(
        &self,
        previous: &Snapshot,
        current: &Snapshot,
        scope: &[u8],
        mut visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let (prefix, len) = scoped_prefix(&self.prefix, scope)?;
        current.visit_prefix_changes(previous, &prefix[..len], |key, value| {
            visit(&key[INDEX_PREFIX..], value)
        })
    }

    /// Read a historical page while the caller excludes segment reclamation.
    /// Returns its extent if the file was absent. The output is only valid on success with None.
    pub fn read_page_if_resident(
        &self,
        value: &[u8],
        out: &mut [u8; PAGE_BYTES],
    ) -> Result<Option<Extent>> {
        let mut missing = None;
        read_page(value, out, |extent, out| {
            match self.shard.read_payload_version(extent, out) {
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing = Some(extent);
                    Ok(())
                }
                result => result,
            }
        })?;
        Ok(missing)
    }

    /// Classify an absent page after releasing the caller's request gate.
    pub fn missing_page(&self, extent: Extent) -> Result<()> {
        if self.retired_page_segment(extent)? {
            return Err(Error::Conflict(
                "page export checkpoint lost a superseded extent".into(),
            ));
        }
        Err(corrupt("published journal segment is missing"))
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
    value: &[u8],
    out: &mut [u8; PAGE_BYTES],
    read: impl FnOnce(Extent, &mut [u8; PAGE_BYTES]) -> Result<()>,
) -> Result<()> {
    if value.len() == PAGE_BYTES {
        out.copy_from_slice(value);
        Ok(())
    } else {
        read(Extent::decode(value)?, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_page_export_can_retry_after_gc_but_reports_missing_live_data() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let group = crate::device::Group::create_image(dir.path().join("pool"), 64 << 20)?;
        let store = std::sync::Arc::new(crate::Store::new(group, Default::default())?);
        let index = Index::with_live_projection(Shard::create_segmented(
            &dir.path().join("pages"),
            store.clone(),
            4,
        )?)?;
        let sector = b"volume/first";
        let anchor = b"volume/anchor";
        index.put(sector, &[9; PAGE_BYTES])?;
        index.put(anchor, &[10; PAGE_BYTES])?;
        index.checkpoint(2)?;
        let old = store.snapshot()?.get(&index.base_key(sector))?.unwrap();

        let filler = vec![42; 1 << 20];
        for _ in 0..crate::SEGMENT_BYTES / filler.len() as u64 {
            index.put(b"filler", &filler)?;
        }
        index.checkpoint(SLOTS as usize)?;
        index.delete(b"filler")?;
        index.put(sector, &[11; PAGE_BYTES])?;
        index.checkpoint(2)?;

        let mut output = [0; PAGE_BYTES];
        let current = store.snapshot()?.get(&index.base_key(sector))?.unwrap();
        assert!(
            index
                .read_page_if_resident(&current, &mut output)?
                .is_none()
        );
        assert_eq!(output, [11; PAGE_BYTES]);
        let unavailable = dir.path().join("unavailable");
        let mut original = None;
        index
            .shard
            .segments
            .as_ref()
            .unwrap()
            .visit_files(|address, path| {
                if address.segment == 0 {
                    std::fs::rename(path, &unavailable)?;
                    original = Some(path.to_owned());
                }
                Ok(())
            })?;
        // The old key changed, but another current key still needs that segment.
        assert!(matches!(
            index.missing_page(index.read_page_if_resident(&old, &mut output)?.unwrap()),
            Err(Error::Corruption(_))
        ));
        std::fs::rename(&unavailable, original.unwrap())?;

        index.delete(anchor)?;
        index.checkpoint(1)?;
        assert_eq!(index.reclaim_empty_page_segments()?, 1);
        assert!(matches!(
            index.missing_page(index.read_page_if_resident(&old, &mut output)?.unwrap()),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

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
