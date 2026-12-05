use super::{
    encoded::Chunk,
    format::{self, Item, Locator, MAX_BLOCK_CHUNKS},
    keys,
};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use volume::{Snapshot, Store, Transaction, budget::MemoryLease};

pub(crate) struct Plan {
    unique: Vec<Unique>,
    assignments: Vec<Vec<usize>>,
    counters: Vec<(DatasetId, u64)>,
}
struct Unique {
    dataset: DatasetId,
    hash: ChunkId,
    handle: u64,
    location: Option<Locator>,
    existing: bool,
    source: usize,
    chunk: usize,
}
pub(crate) enum Check {
    Ready(Plan),
    Verify(Vec<(usize, usize, Locator)>),
}
impl Check {
    pub fn ready(self) -> Result<Plan> {
        match self {
            Self::Ready(plan) => Ok(plan),
            Self::Verify(_) => Err(Error::Conflict(
                "native deduplication changed; encode outside the writer and retry".into(),
            )),
        }
    }
}

pub(crate) fn plan(tx: &mut Transaction<'_>, sources: &[(DatasetId, &[Chunk])]) -> Result<Check> {
    plan_sources(tx, sources, None, false)
}

pub(super) fn plan_projection(
    tx: &mut Transaction<'_>,
    sources: &[(DatasetId, &[Chunk])],
    store: &Store,
    reuse_canonical: bool,
) -> Result<Plan> {
    let mut reader = if reuse_canonical {
        ProjectionReader::Writer(store, None)
    } else {
        ProjectionReader::Snapshot(store, None)
    };
    plan_sources(tx, sources, Some(&mut reader), reuse_canonical)?.ready()
}

enum ProjectionReader<'a> {
    Snapshot(&'a Store, Option<(Snapshot, MemoryLease)>),
    Writer(&'a Store, Option<MemoryLease>),
}

impl ProjectionReader<'_> {
    fn with_bytes<T>(
        &mut self,
        tx: &Transaction<'_>,
        writer_scratch: usize,
        read: impl FnOnce(&mut dyn FnMut(volume::Address, &mut [u8]) -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        match self {
            Self::Writer(store, scratch) => tx.with_committed_payload_reader(|committed| {
                read(&mut |address, output| {
                    match scratch {
                        Some(lease) if lease.bytes() < writer_scratch => {
                            lease.resize(writer_scratch)?
                        }
                        Some(_) => {}
                        None => *scratch = Some(store.reserve_memory(writer_scratch)?),
                    }
                    committed(address, output)
                })
            }),
            Self::Snapshot(store, view) => read(&mut |address, output| {
                let (snapshot, _) = match view {
                    Some(pinned) => pinned,
                    None => {
                        view.insert((store.snapshot()?, store.reserve_memory(super::READ_BYTES)?))
                    }
                };
                snapshot.read_bytes(address, output)
            }),
        }
    }
}

fn needs_verification(
    tx: &mut Transaction<'_>,
    chunk: &Chunk,
    location: Locator,
    projection: Option<&mut ProjectionReader<'_>>,
    canonical: Option<&mut Option<(Locator, Vec<u8>)>>,
) -> Result<bool> {
    if chunk.verified == Some(location) {
        return Ok(false);
    }
    let Some(reader) = projection else {
        return Ok(true);
    };
    // A persisted dedup reference has no body of its own. The caller already checked
    // the chosen locator against its full hash and length in the transaction.
    if chunk.payload.is_none() && chunk.journal.is_none() {
        return Ok(false);
    }
    if let ProjectionReader::Writer(store, scratch) = reader
        && !volume::journal::is_segment_address(location.address)
        && tx.has_pending_prefix(&keys::locator(location.dataset_id, location.handle))
    {
        let bytes = comparison_bytes(chunk, location);
        match scratch {
            Some(lease) if lease.bytes() < bytes => lease.resize(bytes)?,
            Some(_) => {}
            None => *scratch = Some(store.reserve_memory(bytes)?),
        }
        chunk.verify_contents_reusing(
            &mut |address, output| tx.read_bytes(address, output),
            location,
            canonical,
        )?;
        return Ok(false);
    }
    reader.with_bytes(tx, comparison_bytes(chunk, location), |read| {
        chunk.verify_contents_reusing(read, location, canonical)
    })?;
    Ok(false)
}

fn comparison_bytes(chunk: &Chunk, location: Locator) -> usize {
    let raw_journal = chunk.journal.is_some_and(|frame| {
        frame.codec == crate::blob::compression::RAW && frame.stored == chunk.logical
    });
    if raw_journal
        && location.codec == crate::blob::compression::RAW
        && location.stored_bytes == location.logical_bytes
    {
        // RAW verification holds the approved frame and one canonical body.
        2 * chunk.logical as usize + volume::PAGE_BYTES
    } else {
        super::READ_BYTES
    }
}

struct PlanCtx<'a, 'r, 'tx> {
    tx: &'a mut Transaction<'tx>,
    sources: &'a [(DatasetId, &'a [Chunk])],
    projection: Option<&'a mut ProjectionReader<'r>>,
    reuse_canonical: bool,
    unique: Vec<Unique>,
    counters: Vec<(DatasetId, u64)>,
    verify: Vec<(usize, usize, Locator)>,
    canonical: Option<(Locator, Vec<u8>)>,
}

impl<'a, 'r, 'tx> PlanCtx<'a, 'r, 'tx> {
    fn plan_chunk(
        &mut self,
        dataset: DatasetId,
        source_index: usize,
        chunk_index: usize,
        chunk: &Chunk,
    ) -> Result<usize> {
        if let Some(index) = self
            .unique
            .iter()
            .position(|entry| entry.dataset == dataset && entry.hash == chunk.hash)
        {
            self.verify_duplicate_in_batch(index, source_index, chunk_index, chunk)?;
            return Ok(index);
        }

        let stored = self.tx.get(&keys::index(dataset, chunk.hash))?;
        let (location, handle) = if let Some(stored) = stored {
            let handle = format::handle(stored.as_ref())?;
            drop(stored);
            self.load_stored_locator(dataset, source_index, chunk_index, chunk, handle)?
        } else {
            let handle = self.allocate_new_handle(dataset, chunk)?;
            (None, handle)
        };

        let index = self.unique.len();
        self.unique.push(Unique {
            dataset,
            hash: chunk.hash,
            handle,
            location,
            existing: location.is_some(),
            source: source_index,
            chunk: chunk_index,
        });
        Ok(index)
    }

    fn verify_duplicate_in_batch(
        &mut self,
        index: usize,
        source_index: usize,
        chunk_index: usize,
        chunk: &Chunk,
    ) -> Result<()> {
        let previous = &self.unique[index];
        if let Some(location) = previous.location {
            if location.logical_bytes != chunk.logical {
                return Err(Error::corruption("deduplication candidate length differs"));
            }
            if needs_verification(
                self.tx,
                chunk,
                location,
                self.projection.as_deref_mut(),
                self.reuse_canonical.then_some(&mut self.canonical),
            )? {
                self.verify.push((source_index, chunk_index, location));
            }
            return Ok(());
        }

        let other = &self.sources[previous.source].1[previous.chunk];
        let equal = if let Some(reader) = self.projection.as_deref_mut() {
            // Published frames use the read budget even when a writer protects them.
            reader.with_bytes(self.tx, 2 * volume::PAGE_BYTES, |read| {
                chunk.same_payload(other, read)
            })?
        } else {
            chunk.same_payload(other, |address, output| self.tx.read_bytes(address, output))?
        };
        if !equal {
            return Err(Error::corruption("hash collision inside native batch"));
        }
        Ok(())
    }

    fn load_stored_locator(
        &mut self,
        dataset: DatasetId,
        source_index: usize,
        chunk_index: usize,
        chunk: &Chunk,
        handle: u64,
    ) -> Result<(Option<Locator>, u64)> {
        let value = self
            .tx
            .get(&keys::locator(dataset, handle))?
            .ok_or_else(|| Error::corruption("hash index references missing native locator"))?;
        let location = Locator::decode(dataset, handle, value.as_ref())?;
        if location.hash != chunk.hash || location.logical_bytes != chunk.logical {
            return Err(Error::corruption(
                "native hash index and encoded chunk disagree",
            ));
        }
        if needs_verification(
            self.tx,
            chunk,
            location,
            self.projection.as_deref_mut(),
            self.reuse_canonical.then_some(&mut self.canonical),
        )? {
            self.verify.push((source_index, chunk_index, location));
        }
        Ok((Some(location), handle))
    }

    fn allocate_new_handle(&mut self, dataset: DatasetId, chunk: &Chunk) -> Result<u64> {
        if self.projection.is_some() && chunk.payload.is_none() && chunk.journal.is_none() {
            return Err(Error::corruption(
                "approved deduplication frame lost its source",
            ));
        }
        if chunk.verified.is_some() || (chunk.payload.is_none() && chunk.journal.is_none()) {
            return Err(super::gc::ChunkRetired::EncodeAgain.into());
        }
        let index = if let Some(index) = self.counters.iter().position(|(id, _)| *id == dataset) {
            index
        } else {
            let next = match self.tx.get(&keys::handle_counter(dataset))? {
                Some(value) => format::handle(value.as_ref())?,
                None => 1,
            };
            self.counters.push((dataset, next));
            self.counters.len() - 1
        };
        let handle = self.counters[index].1;
        self.counters[index].1 = handle
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("native chunk handles exhausted".into()))?;
        if self.tx.get(&keys::locator(dataset, handle))?.is_some() {
            return Err(Error::corruption(
                "native chunk handle counter would collide",
            ));
        }
        Ok(handle)
    }

    fn into_check(self, assignments: Vec<Vec<usize>>) -> Result<Check> {
        if self.verify.is_empty() {
            Ok(Check::Ready(Plan {
                unique: self.unique,
                assignments,
                counters: self.counters,
            }))
        } else {
            Ok(Check::Verify(self.verify))
        }
    }
}

fn plan_sources(
    tx: &mut Transaction<'_>,
    sources: &[(DatasetId, &[Chunk])],
    projection: Option<&mut ProjectionReader<'_>>,
    reuse_canonical: bool,
) -> Result<Check> {
    let mut ctx = PlanCtx {
        tx,
        sources,
        projection,
        reuse_canonical,
        unique: Vec::new(),
        counters: Vec::new(),
        verify: Vec::new(),
        canonical: None,
    };
    let mut assignments = Vec::with_capacity(sources.len());
    for (source_index, (dataset, chunks)) in sources.iter().enumerate() {
        let mut row = Vec::with_capacity(chunks.len());
        for (chunk_index, chunk) in chunks.iter().enumerate() {
            row.push(ctx.plan_chunk(*dataset, source_index, chunk_index, chunk)?);
        }
        assignments.push(row);
    }
    ctx.into_check(assignments)
}

pub(crate) fn append_and_publish(
    tx: &mut Transaction<'_>,
    sources: &[(DatasetId, &[Chunk])],
    mut plan: Plan,
) -> Result<Vec<Vec<u64>>> {
    // Do not insert any metadata page until every packed payload in this batch was appended.
    for entry in &mut plan.unique {
        if entry.location.is_none() {
            let chunk = &sources[entry.source].1[entry.chunk];
            let (address, codec, stored_bytes) = if let Some(frame) = chunk.journal {
                (frame.address, frame.codec, frame.stored)
            } else {
                let payload = chunk
                    .payload
                    .as_ref()
                    .ok_or_else(|| Error::corruption("new native chunk lacks encoded payload"))?;
                let stored_len = model::binary::checked_u32_len(
                    payload.as_slice().len(),
                    "blob_chunk_stored_bytes",
                )?;
                (
                    tx.append_bytes(payload.as_slice())?,
                    payload.codec(),
                    stored_len,
                )
            };
            entry.location = Some(Locator {
                dataset_id: entry.dataset,
                handle: entry.handle,
                address,
                stored_bytes,
                logical_bytes: chunk.logical,
                codec,
                hash: chunk.hash,
            });
        }
    }
    for entry in &plan.unique {
        if entry.existing {
            continue;
        }
        let location = entry
            .location
            .ok_or_else(|| Error::corruption("native chunk append missing locator"))?;
        tx.put(
            &keys::index(entry.dataset, entry.hash),
            &entry.handle.to_be_bytes(),
        )?;
        tx.put(
            &keys::locator(entry.dataset, entry.handle),
            &location.encode(),
        )?;
    }
    for (dataset, next) in plan.counters {
        tx.put(&keys::handle_counter(dataset), &next.to_be_bytes())?;
    }
    Ok(plan
        .assignments
        .into_iter()
        .map(|row| {
            row.into_iter()
                .map(|index| plan.unique[index].handle)
                .collect()
        })
        .collect())
}

pub(crate) fn write_manifest(
    tx: &mut Transaction<'_>,
    dataset: DatasetId,
    operation: OperationId,
    mut offset: u64,
    chunks: &[Chunk],
    handles: &[u64],
) -> Result<()> {
    if chunks.len() != handles.len() {
        return Err(Error::corruption(
            "native Manifest assignment length mismatch",
        ));
    }
    for (chunk_group, handle_group) in chunks
        .chunks(MAX_BLOCK_CHUNKS)
        .zip(handles.chunks(MAX_BLOCK_CHUNKS))
    {
        let mut items = [Item::default(); MAX_BLOCK_CHUNKS];
        for (index, (chunk, handle)) in chunk_group.iter().zip(handle_group).enumerate() {
            items[index] = Item {
                handle: *handle,
                length: chunk.logical,
            };
        }
        tx.put(
            &keys::manifest_key(dataset, operation, offset),
            &super::format::Block::encode(&items[..chunk_group.len()])?,
        )?;
        for chunk in chunk_group {
            offset = offset
                .checked_add(u64::from(chunk.logical))
                .ok_or(Error::InvalidArgument(
                    "native Manifest offset overflow".into(),
                ))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::encoded::JournalFrame;
    use volume::{Limits, device::Group, journal::Shard};

    #[test]
    fn frame_comparison_does_not_consume_the_projection_write_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = std::sync::Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let shard = Shard::create_segmented(&dir.path().join("shard"), store.clone(), 0)?;
        let chunk_bytes = 64 << 10;
        let mut body = vec![0; 1 << 20];
        for (index, chunk) in body.chunks_mut(chunk_bytes).enumerate() {
            chunk[0] = index as u8;
        }
        let first = shard.append(&body)?.publish(b"first")?;
        let second = shard.append(&body)?.publish(b"second")?;
        let dataset = DatasetId(3);
        let restore = |extent| -> Result<Vec<Chunk>> {
            body.chunks_exact(chunk_bytes)
                .enumerate()
                .map(|(index, raw)| {
                    let hash = ChunkId::from_bytes(raw);
                    let raw_len = model::binary::checked_u32_len(raw.len(), "blob batch chunk")?;
                    Ok(Chunk {
                        hash,
                        logical: raw_len,
                        payload: None,
                        journal: Some(JournalFrame {
                            address: shard.segment_address(
                                extent,
                                (index * chunk_bytes) as u64,
                                raw.len(),
                            )?,
                            codec: crate::blob::compression::RAW,
                            stored: raw_len,
                            checksum: hash,
                        }),
                        verified: None,
                    })
                })
                .collect()
        };
        let first = restore(first.extent())?;
        let second = restore(second.extent())?;
        let sources = [(dataset, first.as_slice()), (dataset, second.as_slice())];
        let mut tx = store.begin_write()?;
        assert!(matches!(
            plan(&mut tx, &sources),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(tx.operations(), store.limits().max_write_operations);
        tx.abort()?;

        let mut tx = store.begin_write()?;
        let plan = plan_projection(&mut tx, &sources, &store, false)?;
        let handles = append_and_publish(&mut tx, &sources, plan)?;
        assert_eq!(handles[0], handles[1]);
        assert!(tx.operations() < store.limits().max_write_operations);
        tx.commit()?;
        Ok(())
    }
}
