use super::*;

/// Memory-only one-shot preparation. Its native participant owns a Snapshot pin and payload
/// leases. Drop publishes nothing; retaining it may block drain, exactly like retaining a Snapshot.
pub struct PreparedBatch {
    dataset: model::DatasetId,
    export: [u8; 16],
    store: [u8; 16],
    inode: u64,
    generation: u64,
    offsets: [u64; 4],
    hashes: [model::ChunkId; 4],
    counts: Vec<usize>,
    end: u64,
    plan: Box<dyn AtomicBlockPlan>,
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Full-block preparation takes no inode/recovery/writer guard across encoding.
    /// None is capability/shape refusal only. No operation ID or namespace decision is published.
    pub fn prepare_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Result<Option<PreparedBatch>> {
        let Some(end) = self.atomic_batch_end(writes) else {
            return Ok(None);
        };
        let node = self.node(inode)?;
        if node.attrs.kind != Kind::File {
            return Err(if node.attrs.kind == Kind::Directory {
                Error::IsDirectory
            } else {
                Error::Invalid
            });
        }
        let mut offsets = [0; 4];
        let mut hashes = [model::ChunkId([0; 32]); 4];
        let mut views = [&[][..]; 4];
        for (index, &(offset, bytes)) in writes.iter().enumerate() {
            offsets[index] = offset;
            views[index] = bytes;
        }
        let mut counts = Vec::new();
        counts
            .try_reserve_exact(writes.len())
            .map_err(|_| Error::Resource)?;
        counts.resize(writes.len(), BLOCK_BYTES);
        let Some(plan) = self
            .atomic_writer
            .as_ref()
            .ok_or(Error::Invalid)?
            .prepare_encode(self.dataset, &views[..writes.len()])?
        else {
            return Ok(None);
        };
        for (index, &(_, bytes)) in writes.iter().enumerate() {
            hashes[index] = model::ChunkId::from_bytes(bytes);
        }
        Ok(Some(PreparedBatch {
            dataset: self.dataset,
            export: self.export_id()?,
            store: self.database.raw_store().ok_or(Error::Invalid)?.id(),
            inode,
            generation: node.attrs.generation,
            offsets,
            hashes,
            counts,
            end,
            plan,
        }))
    }
    /// Publication is the linearization point. Concurrent truncate/rename may precede it;
    /// preserve the latest base_visible/attributes and overwrite only the explicit full blocks.
    pub fn publish_prepared(&self, prepared: PreparedBatch) -> Result<Vec<usize>> {
        self.publish_prepared_checked(prepared, |_| Ok(()))
    }
    /// The callback runs on authoritative attributes in the WriteTransaction before payload
    /// publication. It must be pure: never acquire protocol/state locks or perform I/O.
    pub fn publish_prepared_checked(
        &self,
        mut prepared: PreparedBatch,
        mut check: impl FnMut(&Attributes) -> Result<()>,
    ) -> Result<Vec<usize>> {
        if prepared.dataset != self.dataset
            || prepared.export != self.export_id()?
            || self.database.raw_store().map(|store| store.id()) != Some(prepared.store)
        {
            return Err(Error::Invalid);
        }
        prepared.plan.refresh()?;
        let _recovery = self.recovery.read().map_err(|_| Error::Resource)?;
        let _inode = self.locks[prepared.inode as usize % 64]
            .lock()
            .map_err(|_| Error::Resource)?;
        self.finish_truncate(prepared.inode)?;
        let count = prepared.counts.len();
        let mut authorize = |node: &Node| {
            if node.attrs.generation != prepared.generation {
                return Err(Error::Stale);
            }
            if node.attrs.kind != Kind::File {
                return Err(Error::Invalid);
            }
            check(&node.attrs)
        };
        self.commit_atomic_plan_checked(
            prepared.inode,
            prepared.end,
            &prepared.offsets[..count],
            &prepared.hashes[..count],
            prepared.plan.as_ref(),
            Some(&mut authorize),
        )?;
        Ok(prepared.counts)
    }
}
