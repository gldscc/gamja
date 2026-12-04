//! Blob metadata lookup and `O(log chunks)` byte-range streaming across CDC chunk spans.

use super::schema::{CdcBlobRecord, CdcChunkSpan, blob_meta_key, chunk_object_key};
use crate::{
    server::State,
    storage,
    wire::{Error, Result},
};
use contracts::{ObjectService, StateStore};
use model::DatasetId;
use std::io::Write;

pub(super) fn load_overflow_spans(
    objects: &dyn ObjectService,
    dataset: DatasetId,
    okey: &str,
) -> model::Result<Vec<CdcChunkSpan>> {
    let obj = objects.head_object(dataset, okey)?;
    let mut buf = Vec::with_capacity(obj.size as usize);
    objects.get_range(&obj, 0, obj.size, &mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|_| model::Error::Corruption("invalid CDC overflow manifest".into()))
}

pub(crate) fn head_blob(state: &State, repo: &str, digest: &str) -> Result<Option<u64>> {
    Ok(
        storage::load::<CdcBlobRecord>(state, &blob_meta_key(repo, digest))?
            .map(|(rec, _)| rec.total_bytes),
    )
}

pub(crate) fn load_blob(
    state: &State,
    repo: &str,
    digest: &str,
) -> Result<Option<(u64, Vec<CdcChunkSpan>)>> {
    load_blob_from_ports(
        state.objects.as_ref(),
        state.records.as_ref(),
        state.config.dataset,
        repo,
        digest,
    )
    .map_err(Error::from)
}

pub(crate) fn load_blob_from_ports(
    objects: &dyn ObjectService,
    records: &dyn StateStore,
    dataset: DatasetId,
    repo: &str,
    digest: &str,
) -> model::Result<Option<(u64, Vec<CdcChunkSpan>)>> {
    let Some(raw) = records.load(&blob_meta_key(repo, digest))? else {
        return Ok(None);
    };
    let rec: CdcBlobRecord = serde_json::from_slice(&raw)
        .map_err(|_| model::Error::Corruption("invalid CDC blob metadata".into()))?;
    if let Some(okey) = &rec.overflow_key {
        let spans = load_overflow_spans(objects, dataset, okey)?;
        return Ok(Some((rec.total_bytes, spans)));
    }
    Ok(Some((rec.total_bytes, rec.chunks)))
}

/// Stream `[offset .. offset + length)` using `O(log chunks)` seek, reading ONLY intersecting chunks.
pub(crate) fn stream_range(
    objects: &dyn ObjectService,
    dataset: DatasetId,
    chunks: &[CdcChunkSpan],
    total_bytes: u64,
    offset: u64,
    length: u64,
    output: &mut dyn Write,
) -> model::Result<()> {
    if offset >= total_bytes || length == 0 {
        return Ok(());
    }
    let req_end = offset.checked_add(length.min(total_bytes - offset)).ok_or(
        model::Error::InvalidArgument("CDC read range overflow".into()),
    )?;
    let mut idx = chunks.partition_point(|c| c.offset.saturating_add(c.length) <= offset);
    let mut cursor = offset;

    while cursor < req_end && idx < chunks.len() {
        let span = &chunks[idx];
        if span.offset >= req_end {
            break;
        }
        let span_end = span
            .offset
            .checked_add(span.length)
            .ok_or_else(|| model::Error::Corruption("CDC chunk offset overflow".into()))?;
        if span_end <= cursor {
            idx += 1;
            continue;
        }
        let ov_start = cursor.max(span.offset);
        let ov_end = req_end.min(span_end);
        let chunk_offset = ov_start - span.offset;
        let take_len = ov_end - ov_start;
        let obj = objects.head_object(dataset, &chunk_object_key(&span.chunk_sha256))?;
        objects.get_range(&obj, chunk_offset, take_len, output)?;
        cursor = ov_end;
        idx += 1;
    }
    Ok(())
}
