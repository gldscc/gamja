use super::{
    encoded::Chunk,
    format::{self, Item, Locator, MAX_BLOCK_CHUNKS},
    keys,
};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use volume::Transaction;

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
    let mut unique = Vec::<Unique>::new();
    let mut assignments = Vec::with_capacity(sources.len());
    let mut counters = Vec::<(DatasetId, u64)>::new();
    let mut verify = Vec::new();
    for (source_index, (dataset, chunks)) in sources.iter().enumerate() {
        let mut row = Vec::with_capacity(chunks.len());
        for (chunk_index, chunk) in chunks.iter().enumerate() {
            if let Some(index) = unique
                .iter()
                .position(|entry| entry.dataset == *dataset && entry.hash == chunk.hash)
            {
                let previous = &unique[index];
                if let Some(location) = previous.location {
                    if chunk.verified != Some(location) {
                        verify.push((source_index, chunk_index, location));
                    }
                } else if !chunk.same_payload(&sources[previous.source].1[previous.chunk])? {
                    return Err(format::corrupt("hash collision inside native batch"));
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
                if chunk.verified != Some(location) {
                    verify.push((source_index, chunk_index, location));
                }
                (Some(location), handle)
            } else {
                if chunk.verified.is_some() || chunk.payload.is_none() {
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
            let payload = chunk
                .payload
                .as_ref()
                .ok_or_else(|| format::corrupt("new native chunk lacks encoded payload"))?;
            let address = tx.append_bytes(&payload.bytes)?;
            entry.location = Some(Locator {
                dataset_id: entry.dataset,
                handle: entry.handle,
                address,
                stored_bytes: payload.bytes.len() as u32,
                logical_bytes: chunk.logical,
                codec: payload.codec,
                hash: entry.hash,
            });
        }
    }
    for entry in &plan.unique {
        let chunk = &sources[entry.source].1[entry.chunk];
        if chunk.verified.is_some() {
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
            &keys::manifest(dataset, operation, offset),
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
