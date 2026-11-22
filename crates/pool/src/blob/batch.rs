use super::{
    encoded::Chunk,
    format::{self, Item, Locator, MAX_BLOCK_CHUNKS},
    keys,
};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use volume::{
    Snapshot, Store, Transaction,
    budget::{MemoryLease, WriteCost},
};
mod preparation;
pub(crate) use preparation::ProjectionPreparation;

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
    plan_sources(tx, sources, None, false, None)
}

pub(super) fn plan_projection(
    tx: &mut Transaction<'_>,
    sources: &[(DatasetId, &[Chunk])],
    store: &Store,
    reuse_canonical: bool,
    prepared: Option<&ProjectionPreparation<'_>>,
) -> Result<Plan> {
    let mut reader = if reuse_canonical {
        ProjectionReader::Writer(store, None)
    } else {
        ProjectionReader::Snapshot(store, None)
    };
    plan_sources(tx, sources, Some(&mut reader), reuse_canonical, prepared)?.ready()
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
    tx: &Transaction<'_>,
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
    reader.with_bytes(tx, comparison_bytes(chunk, location), |read| {
        chunk.verify_contents_reusing(read, location, canonical)
    })?;
    Ok(false)
}

fn comparison_bytes(chunk: &Chunk, location: Locator) -> usize {
    let raw_journal = chunk.journal.is_some_and(|frame| {
        frame.codec == ::blob::compression::RAW && frame.stored == chunk.logical
    });
    if raw_journal
        && location.codec == ::blob::compression::RAW
        && location.stored_bytes == location.logical_bytes
    {
        // RAW verification holds the approved frame and one canonical body.
        2 * chunk.logical as usize + volume::PAGE_BYTES
    } else {
        super::READ_BYTES
    }
}

fn plan_sources(
    tx: &mut Transaction<'_>,
    sources: &[(DatasetId, &[Chunk])],
    mut projection: Option<&mut ProjectionReader<'_>>,
    reuse_canonical: bool,
    prepared: Option<&ProjectionPreparation<'_>>,
) -> Result<Check> {
    let prepared = prepared.filter(|plan| tx.belongs_to(plan.store));
    let cache_current = if let Some(plan) = prepared {
        tx.accept_prepared_lookups(plan.store, plan.generation, plan.root, plan.cost)?
    } else {
        false
    };
    let mut unique = Vec::<Unique>::new();
    let mut assignments = Vec::with_capacity(sources.len());
    let mut counters = Vec::<(DatasetId, u64)>::new();
    let mut verify = Vec::new();
    let mut canonical = None;
    for (source_index, (dataset, chunks)) in sources.iter().enumerate() {
        let mut row = Vec::with_capacity(chunks.len());
        for (chunk_index, chunk) in chunks.iter().enumerate() {
            let observed = prepared.map(|plan| plan.rows[source_index][chunk_index]);
            if let Some(index) = unique
                .iter()
                .position(|entry| entry.dataset == *dataset && entry.hash == chunk.hash)
            {
                let previous = &unique[index];
                if let Some(location) = previous.location {
                    if location.logical_bytes != chunk.logical {
                        return Err(format::corrupt("deduplication candidate length differs"));
                    }
                    if !observed.is_some_and(|proof| proof.verifies(location))
                        && needs_verification(
                            tx,
                            chunk,
                            location,
                            projection.as_deref_mut(),
                            reuse_canonical.then_some(&mut canonical),
                        )?
                    {
                        verify.push((source_index, chunk_index, location));
                    }
                } else {
                    let other = &sources[previous.source].1[previous.chunk];
                    let equal = if let Some(reader) = projection.as_deref_mut() {
                        // Published frames use the read budget even when a writer protects them.
                        reader.with_bytes(tx, 2 * volume::PAGE_BYTES, |read| {
                            chunk.same_payload(other, read)
                        })?
                    } else {
                        chunk
                            .same_payload(other, |address, output| tx.read_bytes(address, output))?
                    };
                    if !equal {
                        return Err(format::corrupt("hash collision inside native batch"));
                    }
                }
                row.push(index);
                continue;
            }
            let location = if cache_current {
                observed.and_then(|proof| proof.location)
            } else {
                locate(tx, *dataset, chunk.hash)?
            };
            let (location, handle) = if let Some(location) = location {
                if location.hash != chunk.hash || location.logical_bytes != chunk.logical {
                    return Err(format::corrupt(
                        "native hash index and encoded chunk disagree",
                    ));
                }
                if !observed.is_some_and(|proof| proof.verifies(location))
                    && needs_verification(
                        tx,
                        chunk,
                        location,
                        projection.as_deref_mut(),
                        reuse_canonical.then_some(&mut canonical),
                    )?
                {
                    verify.push((source_index, chunk_index, location));
                }
                (Some(location), location.handle)
            } else {
                if projection.is_some() && chunk.payload.is_none() && chunk.journal.is_none() {
                    return Err(format::corrupt(
                        "approved deduplication frame lost its source",
                    ));
                }
                if chunk.verified.is_some() || (chunk.payload.is_none() && chunk.journal.is_none())
                {
                    return Err(Error::Conflict(
                        "verified native chunk was retired; encode again after GC".into(),
                    ));
                }
                let index = if let Some(index) = counters.iter().position(|(id, _)| id == dataset) {
                    index
                } else {
                    let next = match tx.get(&keys::handle_counter(*dataset))? {
                        Some(value) => format::handle(value.as_ref())?,
                        None => 1,
                    };
                    counters.push((*dataset, next));
                    counters.len() - 1
                };
                let handle = counters[index].1;
                counters[index].1 = handle.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("native chunk handles exhausted".into())
                })?;
                if tx.get(&keys::locator(*dataset, handle))?.is_some() {
                    return Err(format::corrupt("native chunk handle counter would collide"));
                }
                (None, handle)
            };
            row.push(unique.len());
            unique.push(Unique {
                dataset: *dataset,
                hash: chunk.hash,
                handle,
                location,
                existing: location.is_some(),
                source: source_index,
                chunk: chunk_index,
            });
        }
        assignments.push(row);
    }
    if verify.is_empty() {
        Ok(Check::Ready(Plan {
            unique,
            assignments,
            counters,
        }))
    } else {
        Ok(Check::Verify(verify))
    }
}

fn locate(tx: &mut Transaction<'_>, dataset: DatasetId, hash: ChunkId) -> Result<Option<Locator>> {
    let Some(stored) = tx.get(&keys::index(dataset, hash))? else {
        return Ok(None);
    };
    let handle = format::handle(stored.as_ref())?;
    drop(stored);
    let value = tx
        .get(&keys::locator(dataset, handle))?
        .ok_or_else(|| format::corrupt("hash index references missing native locator"))?;
    Locator::decode(dataset, handle, value.as_ref()).map(Some)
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
                    .ok_or_else(|| format::corrupt("new native chunk lacks encoded payload"))?;
                (
                    tx.append_bytes(payload.as_slice())?,
                    payload.codec(),
                    payload.as_slice().len() as u32,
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
            .ok_or_else(|| format::corrupt("native chunk append missing locator"))?;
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
        return Err(format::corrupt(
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
                .ok_or(Error::InvalidArgument("native Manifest offset overflow"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{NativeBlob, encoded::JournalFrame, journal::Frame, read};
    use volume::{Limits, device::Group, journal::Shard};

    #[test]
    fn checkpoint_preparation_reuses_verified_bytes_and_revalidates_the_current_locator()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = std::sync::Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 128 << 20)?,
            Limits::default(),
        )?);
        let blobs = NativeBlob::initialize(store.clone())?;
        let shard = Shard::create_segmented(&dir.path().join("shard"), store.clone(), 0)?;
        let bytes = [5; 4096];
        let dataset = DatasetId(3);
        let body = blobs.encode_small(dataset, &bytes)?;
        let receipt = store.transaction(|tx| blobs.prepare_encoded_in(tx, &body))?;
        let old = read::lookup(&store.snapshot()?, dataset, receipt.content_hash)?.unwrap();
        let approved = shard.append(&bytes)?.publish(b"frame")?;
        let source = blobs.restore_encoded(
            &receipt,
            &[Frame::raw(receipt.content_hash, bytes.len() as u32)],
            |_, _| unreachable!(),
            Some(&|offset, length| shard.segment_address(approved.extent(), offset, length)),
        )?;
        let inputs = [&source];
        let sources = [(dataset, source.chunks.as_slice())];
        let prepared = ProjectionPreparation::build(&store, &inputs, true)?;
        let mut tx = store.begin_write()?;
        let before = store.telemetry();
        plan_projection(&mut tx, &sources, &store, true, None)?;
        assert_eq!(store.telemetry().reads - before.reads, 2);
        let original_cost = tx.write_cost();
        tx.abort()?;

        let mut tx = store.begin_write()?;
        let before = store.telemetry();
        let plan = plan_projection(&mut tx, &sources, &store, true, Some(&prepared))?;
        assert_eq!(store.telemetry().reads, before.reads);
        assert_eq!(plan.unique[0].location, Some(old));
        assert_eq!(tx.write_cost(), original_cost);
        tx.abort()?;

        // A mutation to the index inside this writer invalidates the negative
        // and positive lookup cache, even against the same base generation.
        let mut tx = store.begin_write()?;
        tx.delete(&keys::index(dataset, receipt.content_hash))?;
        let plan = plan_projection(&mut tx, &sources, &store, true, Some(&prepared))?;
        assert_eq!(plan.unique[0].location, None);
        assert_ne!(
            append_and_publish(&mut tx, &sources, plan)?[0][0],
            old.handle
        );
        tx.abort()?;

        // A preceding participant in a joint projection can stage a Locator
        // referring directly to an already approved journal frame.
        let mut tx = store.begin_write()?;
        let frame = source.chunks[0].journal.unwrap();
        let staged = Locator {
            address: frame.address,
            codec: frame.codec,
            stored_bytes: frame.stored,
            ..old
        };
        tx.put(&keys::locator(dataset, old.handle), &staged.encode())?;
        let before = store.telemetry();
        let plan = plan_projection(&mut tx, &sources, &store, true, Some(&prepared))?;
        assert_eq!(store.telemetry().reads - before.reads, 2);
        assert_eq!(plan.unique[0].location, Some(staged));
        tx.abort()?;

        let moved = store.transaction(|tx| {
            let mut moved = old;
            moved.address = tx.append_bytes(&bytes)?;
            moved.codec = ::blob::compression::RAW;
            moved.stored_bytes = bytes.len() as u32;
            tx.put(&keys::locator(dataset, old.handle), &moved.encode())?;
            Ok(moved)
        })?;
        let mut tx = store.begin_write()?;
        let before = store.telemetry();
        let plan = plan_projection(&mut tx, &sources, &store, true, Some(&prepared))?;
        assert_eq!(store.telemetry().reads - before.reads, 2);
        assert_eq!(plan.unique[0].location, Some(moved));
        tx.abort()?;
        Ok(())
    }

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
                    Ok(Chunk {
                        hash,
                        logical: raw.len() as u32,
                        payload: None,
                        journal: Some(JournalFrame {
                            address: shard.segment_address(
                                extent,
                                (index * chunk_bytes) as u64,
                                raw.len(),
                            )?,
                            codec: ::blob::compression::RAW,
                            stored: raw.len() as u32,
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
        let plan = plan_projection(&mut tx, &sources, &store, false, None)?;
        let handles = append_and_publish(&mut tx, &sources, plan)?;
        assert_eq!(handles[0], handles[1]);
        assert!(tx.operations() < store.limits().max_write_operations);
        tx.commit()?;
        Ok(())
    }
}
