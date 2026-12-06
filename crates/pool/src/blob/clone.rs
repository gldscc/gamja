//! Validate source manifests completely, then share large immutable bodies in the caller's root.
use super::{
    NativeBlob,
    atomic::EncodedBlob,
    batch::{release_extents, write_manifest},
    encoded::Chunk,
    format::{Block, ManifestId, SharedManifest, Stage, StageKind, merkle_digest_for_chunks},
    gc, identity, keys,
    stage::transaction_stage,
};
use contracts::slab::ExtentPtr;
use model::{ChunkId, Error, PreparedReceipt, Result, cdc::SuperFeatureSketch};
use volume::{Transaction, budget::MemoryLease};

enum ClonePlan {
    Inline(Vec<ExtentPtr>),
    Shared {
        canonical: ManifestId,
        has_header: bool,
    },
}

impl NativeBlob {
    pub fn clone_receipt_in(
        &self,
        tx: &mut Transaction<'_>,
        source: &PreparedReceipt,
    ) -> Result<PreparedReceipt> {
        self.clone_receipt_kv(tx, source)
    }

    pub fn clone_receipt_kv(
        &self,
        tx: &mut dyn kv::RawKv,
        source: &PreparedReceipt,
    ) -> Result<PreparedReceipt> {
        let stage = self.validate_clone_source(tx, source)?;
        let share = stage.shared.is_some() || stage.chunks >= 5;
        let _active = if share { Some(self.enter()?) } else { None };
        let memory = self.reserve_clone_memory(&stage, share)?;
        let plan = collect_clone_plan(tx, source, &stage, share)?;
        match plan {
            ClonePlan::Inline(ptrs) => {
                let chunks: Vec<Chunk> = ptrs
                    .into_iter()
                    .map(|ptr| Chunk {
                        hash: ChunkId(ptr.content_id.0),
                        sketch: SuperFeatureSketch::ZERO,
                        logical: ptr.raw_len,
                        payload: None,
                        journal: None,
                        verified: Some(ptr),
                        staged: None,
                    })
                    .collect();
                self.prepare_encoded_kv(
                    tx,
                    &EncodedBlob {
                        store_id: self.store().id(),
                        dataset: source.dataset_id,
                        hash: source.content_hash,
                        logical: source.logical_bytes,
                        chunks,
                        body_backing: None,
                        _verified_view: None,
                        _journal_reuse: None,
                        _memory: memory,
                    },
                )
            }
            ClonePlan::Shared {
                canonical,
                has_header,
            } => commit_shared_clone(tx, source, &stage, canonical, has_header),
        }
    }

    pub fn release_extents(&self, ptrs: &[ExtentPtr]) {
        release_extents(self.inner.slab.as_ref(), ptrs);
    }

    /// Concatenate verified [`PreparedReceipt`] manifests in order via `pin_extent` +
    /// `write_manifest` without reading or recompressing any payload bytes (`SF-51` / `SF-64`).
    pub fn compose_receipts_kv(
        &self,
        tx: &mut dyn kv::RawKv,
        receipts: &[PreparedReceipt],
        pinned_out: &mut Vec<ExtentPtr>,
    ) -> Result<PreparedReceipt> {
        if receipts.is_empty() {
            return Err(Error::InvalidArgument(
                "compose requires at least one source receipt".into(),
            ));
        }
        if receipts.len() == 1 {
            return self.clone_receipt_kv(tx, &receipts[0]);
        }
        let dataset = receipts[0].dataset_id;
        let _active = self.enter()?;
        let mut total_logical = 0u64;
        let mut ptrs = Vec::new();
        let mut memory = self.store().reserve_memory(4096)?;
        for source in receipts {
            if source.dataset_id != dataset {
                return Err(Error::InvalidArgument(
                    "compose sources must share one dataset".into(),
                ));
            }
            let stage = self.validate_clone_source(tx, source)?;
            total_logical = total_logical
                .checked_add(source.logical_bytes)
                .ok_or_else(|| Error::InvalidArgument("composed object size overflow".into()))?;
            if stage.chunks == 0 {
                continue;
            }
            let extra = stage.chunks as usize * std::mem::size_of::<ExtentPtr>();
            memory.resize(ptrs.len() * std::mem::size_of::<ExtentPtr>() + extra + 4096)?;
            ptrs.reserve(stage.chunks as usize);
            collect_manifest_ptrs(tx, source, &stage, &mut ptrs)?;
        }
        if ptrs.is_empty() {
            return self.prepare_encoded_kv(
                tx,
                &EncodedBlob {
                    store_id: self.store().id(),
                    dataset,
                    hash: ChunkId::from_bytes(&[]),
                    logical: 0,
                    chunks: Vec::new(),
                    body_backing: None,
                    _verified_view: None,
                    _journal_reuse: None,
                    _memory: memory,
                },
            );
        }
        pinned_out.reserve(ptrs.len());
        for ptr in &ptrs {
            self.inner.slab.pin_extent(ptr)?;
            pinned_out.push(*ptr);
        }
        let mut next = identity::counter(tx)?;
        let operation = identity::choose(tx, dataset, &mut next)?;
        write_manifest(tx, dataset, operation, 0, &ptrs)?;
        let hash =
            merkle_digest_for_chunks(ptrs.iter().map(|p| (ChunkId(p.content_id.0), p.raw_len)));
        let stage = Stage {
            kind: StageKind::Committed,
            merkle_digest: true,
            epoch: 2,
            logical: total_logical,
            chunks: ptrs.len() as u64,
            hash,
            shared: None,
        };
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        stage.receipt(dataset, operation)
    }

    fn validate_clone_source(
        &self,
        tx: &mut dyn kv::RawKv,
        source: &PreparedReceipt,
    ) -> Result<Stage> {
        if tx.store_id() != self.store().id() {
            return Err(Error::InvalidArgument("native clone domain differs".into()));
        }
        let stage = transaction_stage(tx, source.dataset_id, source.operation_id)?
            .ok_or(Error::NotFound)?;
        if stage.receipt(source.dataset_id, source.operation_id)? != *source
            || tx
                .get(&gc::retired_key(source.dataset_id, source.operation_id))?
                .is_some()
        {
            return Err(Error::Conflict(
                "native clone source is not readable".into(),
            ));
        }
        Ok(stage)
    }

    fn reserve_clone_memory(&self, stage: &Stage, share: bool) -> Result<MemoryLease> {
        self.store().reserve_memory(if share {
            4096
        } else {
            stage.chunks as usize * std::mem::size_of::<ExtentPtr>() + 4096
        })
    }
}

fn collect_clone_plan(
    tx: &mut dyn kv::RawKv,
    source: &PreparedReceipt,
    stage: &Stage,
    share: bool,
) -> Result<ClonePlan> {
    let canonical = stage.manifest_id(source.operation_id);
    let header_key = keys::shared_manifest(source.dataset_id, canonical);
    let existing = tx.get(&header_key)?;
    if let Some(bytes) = &existing {
        SharedManifest::decode(bytes)?.check_stage(stage)?;
    } else if stage.shared.is_some() {
        return Err(Error::corruption("shared Manifest header missing"));
    }
    let has_header = existing.is_some();
    drop(existing);

    // `Shared` clones bind to the canonical `SharedManifest` directly in O(1)
    // without re-scanning potentially hundreds of thousands of manifest blocks.
    if share {
        return Ok(ClonePlan::Shared {
            canonical,
            has_header,
        });
    }

    let mut ptrs = Vec::with_capacity(stage.chunks as usize);
    collect_manifest_ptrs(tx, source, stage, &mut ptrs)?;
    Ok(ClonePlan::Inline(ptrs))
}

fn collect_manifest_ptrs(
    tx: &mut dyn kv::RawKv,
    source: &PreparedReceipt,
    stage: &Stage,
    ptrs: &mut Vec<ExtentPtr>,
) -> Result<()> {
    let canonical = stage.manifest_id(source.operation_id);
    let prefix = keys::manifest_prefix(source.dataset_id, canonical);
    let mut after_buf = [0u8; keys::MANIFEST_KEY_BYTES];
    let mut after_len = prefix.len();
    after_buf[..after_len].copy_from_slice(&prefix);
    let (mut position, mut count) = (0u64, 0u64);

    loop {
        let entries = tx.scan_raw(Some(&after_buf[..after_len]), 16)?;
        let mut last_key: Option<&[u8]> = None;
        for (key, value) in &entries {
            if !key.starts_with(&prefix) {
                break;
            }
            if keys::offset(key, &prefix)? != position {
                return Err(Error::corruption("native clone manifest gap"));
            }
            let block = Block::decode(value)?;
            if block.ptrs.is_empty() {
                return Err(Error::corruption("native clone manifest lacks ExtentPtrs"));
            }
            for ptr in &block.ptrs {
                if count >= stage.chunks {
                    return Err(Error::corruption("native clone manifest has extra chunks"));
                }
                ptr.validate()?;
                position = position
                    .checked_add(u64::from(ptr.raw_len))
                    .filter(|end| *end <= source.logical_bytes)
                    .ok_or_else(|| Error::corruption("native clone manifest exceeds receipt"))?;
                count += 1;
                ptrs.push(*ptr);
            }
            last_key = Some(key.as_slice());
        }
        let Some(last) = last_key else {
            break;
        };
        after_buf[..last.len()].copy_from_slice(last);
        after_len = last.len();
    }
    if position != source.logical_bytes || count != stage.chunks {
        return Err(Error::corruption("native clone manifest is truncated"));
    }
    Ok(())
}

fn commit_shared_clone(
    tx: &mut dyn kv::RawKv,
    source: &PreparedReceipt,
    stage: &Stage,
    canonical: ManifestId,
    has_header: bool,
) -> Result<PreparedReceipt> {
    if !has_header {
        let header_key = keys::shared_manifest(source.dataset_id, canonical);
        tx.put(&header_key, &SharedManifest::from_stage(stage).encode())?;
    }
    let mut next = identity::counter(tx)?;
    let operation = identity::choose(tx, source.dataset_id, &mut next)?;
    let cloned = Stage {
        kind: StageKind::Committed,
        merkle_digest: stage.merkle_digest,
        epoch: 1,
        logical: stage.logical,
        chunks: stage.chunks,
        hash: stage.hash,
        shared: Some(canonical),
    };
    tx.put(&keys::stage(source.dataset_id, operation), &cloned.encode())?;
    tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
    cloned.receipt(source.dataset_id, operation)
}

#[cfg(test)]
mod cache_tests;
