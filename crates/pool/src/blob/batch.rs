use super::{
    encoded::Chunk,
    format::{self, Item, Locator, MAX_BLOCK_CHUNKS},
    keys,
};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use volume::{Snapshot, Store, Transaction, budget::MemoryLease};

mod proof;
pub(crate) use proof::ProjectionProofs;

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
    proofs: Option<&ProjectionProofs<'_>>,
) -> Result<Plan> {
    let mut reader = if reuse_canonical {
        ProjectionReader::Writer(store, None)
    } else {
        ProjectionReader::Snapshot(store, None)
    };
    plan_sources(tx, sources, Some(&mut reader), reuse_canonical, proofs)?.ready()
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
    proofs: Option<&ProjectionProofs<'_>>,
) -> Result<bool> {
    if chunk.verified == Some(location)
        || proofs.is_some_and(|proofs| proofs.verifies(chunk, location))
    {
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
    proofs: Option<&ProjectionProofs<'_>>,
) -> Result<Check> {
    let mut unique = Vec::<Unique>::new();
    let mut assignments = Vec::with_capacity(sources.len());
    let mut counters = Vec::<(DatasetId, u64)>::new();
    let mut verify = Vec::new();
    let mut canonical = None;
    for (source_index, (dataset, chunks)) in sources.iter().enumerate() {
        let mut row = Vec::with_capacity(chunks.len());
        for (chunk_index, chunk) in chunks.iter().enumerate() {
            if let Some(index) = unique
                .iter()
                .position(|entry| entry.dataset == *dataset && entry.hash == chunk.hash)
            {
                let previous = &unique[index];
                if let Some(location) = previous.location {
                    if location.logical_bytes != chunk.logical {
                        return Err(format::corrupt("deduplication candidate length differs"));
                    }
                    if needs_verification(
                        tx,
                        chunk,
                        location,
                        projection.as_deref_mut(),
                        reuse_canonical.then_some(&mut canonical),
                        proofs,
                    )? {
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
            let stored = tx.get(&keys::index(*dataset, chunk.hash))?;
            let (location, handle) = if let Some(stored) = stored {
                let handle = format::handle(stored.as_ref())?;
                drop(stored);
                let value = tx.get(&keys::locator(*dataset, handle))?.ok_or_else(|| {
                    format::corrupt("hash index references missing native locator")
                })?;
                let location = Locator::decode(*dataset, handle, value.as_ref())?;
                if location.hash != chunk.hash || location.logical_bytes != chunk.logical {
                    return Err(format::corrupt(
                        "native hash index and encoded chunk disagree",
                    ));
                }
                if needs_verification(
                    tx,
                    chunk,
                    location,
                    projection.as_deref_mut(),
                    reuse_canonical.then_some(&mut canonical),
                    proofs,
                )? {
                    verify.push((source_index, chunk_index, location));
                }
                (Some(location), handle)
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
    fn repeated_frame_proofs_share_no_lookup_authority_with_the_writer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = std::sync::Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let blobs = NativeBlob::initialize(store.clone())?;
        let shard = Shard::create_segmented(&dir.path().join("shard"), store.clone(), 0)?;
        let bytes = [9; 4096];
        let dataset = DatasetId(3);
        let body = blobs.encode_small(dataset, &bytes)?;
        let receipt = store.transaction(|tx| blobs.prepare_encoded_in(tx, &body))?;
        let old = read::lookup(&store.snapshot()?, dataset, receipt.content_hash)?.unwrap();
        let restore = |label: &[u8]| -> Result<_> {
            let approved = shard.append(&bytes)?.publish(label)?;
            blobs.restore_encoded(
                &receipt,
                &[Frame::raw(receipt.content_hash, bytes.len() as u32)],
                |_, _| unreachable!(),
                Some(&|offset, length| shard.segment_address(approved.extent(), offset, length)),
            )
        };
        let first = restore(b"first")?;
        let second = restore(b"second")?;
        let sources = [
            (dataset, first.chunks.as_slice()),
            (dataset, second.chunks.as_slice()),
        ];
        let views = (0..store.limits().max_read_views)
            .map(|_| store.snapshot())
            .collect::<Result<Vec<_>>>()?;
        let reads = store.telemetry().reads;
        assert!(ProjectionProofs::build(&store, &[&first])?.is_none());
        assert_eq!(store.telemetry().reads, reads);
        assert!(matches!(
            ProjectionProofs::build(&store, &[&first, &second]),
            Err(Error::ResourceExhausted(_))
        ));
        let mut tx = store.begin_write()?;
        plan_projection(&mut tx, &sources, &store, true, None)?;
        tx.abort()?;
        drop(views);

        let proofs = ProjectionProofs::build(&store, &[&first, &second])?.unwrap();
        let mut tx = store.begin_write()?;
        let before = store.telemetry();
        plan_projection(&mut tx, &sources, &store, true, None)?;
        assert_eq!(store.telemetry().reads - before.reads, 3);
        let original = tx.write_cost();
        tx.abort()?;

        let mut tx = store.begin_write()?;
        let before = store.telemetry();
        plan_projection(&mut tx, &sources, &store, true, Some(&proofs))?;
        assert_eq!(store.telemetry().reads, before.reads);
        assert_eq!(tx.write_cost(), original);
        tx.abort()?;

        let mut tx = store.begin_write()?;
        let frame = second.chunks[0].journal.unwrap();
        let staged = Locator {
            address: frame.address,
            codec: frame.codec,
            stored_bytes: frame.stored,
            ..old
        };
        tx.put(&keys::locator(dataset, old.handle), &staged.encode())?;
        let before = store.telemetry();
        let plan = plan_projection(&mut tx, &sources, &store, true, Some(&proofs))?;
        assert_eq!(store.telemetry().reads - before.reads, 3);
        assert_eq!(plan.unique[0].location, Some(staged));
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
