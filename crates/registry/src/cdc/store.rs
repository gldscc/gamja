#![forbid(unsafe_code)]
//! FastCDC deduplicated CAS chunk store and `O(log chunks)` range reader.

use super::chunker;
use crate::{
    server::{State, shard},
    storage::{self, encoded},
    upload::Upload,
    wire::{Error, Result},
};
use contracts::{ObjectService, StateStore};
use model::{DatasetId, ObjectCondition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

const INLINE_CHUNK_LIMIT: usize = 256;
const STATE_BATCH_LIMIT: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CdcChunkSpan {
    pub offset: u64,
    pub length: u64,
    pub chunk_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CdcBlobRecord {
    digest: String,
    total_bytes: u64,
    #[serde(default)]
    chunks: Vec<CdcChunkSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    overflow_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CdcChunkMeta {
    key: String,
    size: u64,
}

pub(crate) fn chunk_object_key(chunk_hex: &str) -> String {
    format!("cdc/chunks/{chunk_hex}")
}

fn chunk_meta_key(chunk_hex: &str) -> String {
    format!("cdc-chunk/{chunk_hex}")
}

fn chunk_use_key(chunk_hex: &str, repo: &str, digest: &str) -> String {
    format!("cdc-use/{chunk_hex}/{}/{}", hex::encode(repo), &digest[7..])
}

fn chunk_use_prefix(chunk_hex: &str) -> String {
    format!("cdc-use/{chunk_hex}/")
}

fn blob_meta_key(repo: &str, digest: &str) -> String {
    format!("cdc-blob/{}/{}", hex::encode(repo), &digest[7..])
}

fn overflow_manifest_key(repo: &str, digest: &str) -> String {
    format!("cdc/manifests/{}/{}", hex::encode(repo), &digest[7..])
}

struct PartReader<'a> {
    state: &'a State,
    value: &'a Upload,
    next_part: u32,
    current_data: Vec<u8>,
    current_pos: usize,
    full_hash: Sha256,
    total_bytes: u64,
}

impl<'a> PartReader<'a> {
    fn new(state: &'a State, value: &'a Upload) -> Self {
        Self {
            state,
            value,
            next_part: 0,
            current_data: Vec::new(),
            current_pos: 0,
            full_hash: Sha256::new(),
            total_bytes: 0,
        }
    }

    fn load_next_part(&mut self) -> Result<bool> {
        if self.next_part >= self.value.parts {
            return Ok(false);
        }
        let pkey = format!("part/{}/{:08}", self.value.id, self.next_part);
        let (part, _) = storage::load::<PartRef>(self.state, &pkey)?
            .ok_or_else(|| Error::new(500, "UNKNOWN", "upload part metadata missing"))?;
        let object = self
            .state
            .objects
            .head_object(self.state.config.dataset, &part.key)?;
        if object.size != part.bytes {
            return Err(Error::new(500, "UNKNOWN", "upload part size mismatch"));
        }
        self.current_data.clear();
        self.current_data.reserve(object.size as usize);
        self.state
            .objects
            .get_range(&object, 0, object.size, &mut self.current_data)?;
        self.current_pos = 0;
        self.next_part += 1;
        Ok(true)
    }
}

#[derive(Deserialize)]
struct PartRef {
    key: String,
    bytes: u64,
}

impl Read for PartReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.current_pos < self.current_data.len() {
                let avail = &self.current_data[self.current_pos..];
                let take = avail.len().min(out.len());
                out[..take].copy_from_slice(&avail[..take]);
                self.full_hash.update(&out[..take]);
                self.current_pos += take;
                self.total_bytes += take as u64;
                return Ok(take);
            }
            match self.load_next_part() {
                Ok(true) => continue,
                Ok(false) => return Ok(0),
                Err(err) => return Err(std::io::Error::other(err.message)),
            }
        }
    }
}

/// Stream uploaded parts once through FastCDC, deduplicating identical chunks across tags and repos.
pub(crate) fn publish_upload(
    state: &State,
    value: &Upload,
    repo: &str,
    digest: &str,
) -> Result<Option<u64>> {
    let mut reader = PartReader::new(state, value);
    let mut spans = Vec::new();
    let mut offset = 0u64;
    let mut newly_added_uses: Vec<String> = Vec::new();
    let mut seen_chunks = BTreeSet::new();

    let mut wire_err: Option<Error> = None;
    let chunk_res = chunker::stream_chunks(&mut reader, |chunk| {
        match publish_single_chunk(
            state,
            repo,
            digest,
            &mut offset,
            chunk,
            &mut seen_chunks,
            &mut newly_added_uses,
            &mut spans,
        ) {
            Ok(()) => Ok(()),
            Err(err) => {
                wire_err = Some(err);
                Err(model::Error::Io(std::io::Error::other(
                    "registry CDC chunk publish failed",
                )))
            }
        }
    });

    if let Err(err) = chunk_res {
        let _ = rollback_uses(state, &newly_added_uses);
        if let Some(werr) = wire_err {
            return Err(werr);
        }
        return Err(err.into());
    }

    let computed = format!("sha256:{}", hex::encode(reader.full_hash.finalize()));
    if computed != digest || offset != value.bytes {
        let _ = rollback_uses(state, &newly_added_uses);
        return Ok(None);
    }

    persist_blob_record(state, repo, digest, offset, spans)?;
    Ok(Some(offset))
}

#[allow(clippy::too_many_arguments)]
fn publish_single_chunk(
    state: &State,
    repo: &str,
    digest: &str,
    offset: &mut u64,
    chunk: &[u8],
    seen_chunks: &mut BTreeSet<String>,
    newly_added_uses: &mut Vec<String>,
    spans: &mut Vec<CdcChunkSpan>,
) -> Result<()> {
    let chunk_hex = hex::encode(Sha256::digest(chunk));
    let len = chunk.len() as u64;
    let obj_key = chunk_object_key(&chunk_hex);
    let meta_key = chunk_meta_key(&chunk_hex);
    let use_key = chunk_use_key(&chunk_hex, repo, digest);

    let _guard = state.cdc_chunks[shard(&chunk_hex)]
        .lock()
        .map_err(|_| Error::busy())?;
    let exists = match storage::load::<CdcChunkMeta>(state, &meta_key)? {
        Some((meta, _)) if meta.size == len => state
            .objects
            .head_object(state.config.dataset, &obj_key)
            .is_ok_and(|obj| obj.size == len),
        _ => false,
    };
    if !exists {
        state.objects.put_object_bytes(
            state.config.dataset,
            &obj_key,
            chunk,
            ObjectCondition::Any,
            &[],
        )?;
        let meta = CdcChunkMeta {
            key: obj_key,
            size: len,
        };
        state
            .records
            .apply(&[storage::any(meta_key, Some(encoded(&meta)?))])?;
    }
    if seen_chunks.insert(chunk_hex.clone()) {
        let had_use = state.records.load(&use_key)?.is_some();
        state
            .records
            .apply(&[storage::any(use_key.clone(), Some(vec![1]))])?;
        if !had_use {
            newly_added_uses.push(use_key);
        }
    }
    spans.push(CdcChunkSpan {
        offset: *offset,
        length: len,
        chunk_sha256: chunk_hex,
    });
    *offset = offset
        .checked_add(len)
        .ok_or_else(|| Error::new(413, "SIZE_INVALID", "blob size overflow"))?;
    Ok(())
}

fn persist_blob_record(
    state: &State,
    repo: &str,
    digest: &str,
    total_bytes: u64,
    spans: Vec<CdcChunkSpan>,
) -> Result<()> {
    let record = if spans.len() <= INLINE_CHUNK_LIMIT {
        CdcBlobRecord {
            digest: digest.to_owned(),
            total_bytes,
            chunks: spans,
            overflow_key: None,
        }
    } else {
        let okey = overflow_manifest_key(repo, digest);
        let raw = serde_json::to_vec(&spans)
            .map_err(|_| Error::new(500, "UNKNOWN", "failed to encode CDC manifest"))?;
        state.objects.put_object_bytes(
            state.config.dataset,
            &okey,
            &raw,
            ObjectCondition::Any,
            digest.as_bytes(),
        )?;
        CdcBlobRecord {
            digest: digest.to_owned(),
            total_bytes,
            chunks: Vec::new(),
            overflow_key: Some(okey),
        }
    };
    state.records.apply(&[
        storage::any(blob_meta_key(repo, digest), Some(encoded(&record)?)),
        storage::mark_repo(repo),
    ])?;
    Ok(())
}

fn rollback_uses(state: &State, use_keys: &[String]) -> Result<()> {
    for use_key in use_keys {
        let Some(chunk_hex) = use_key.split('/').nth(1) else {
            continue;
        };
        let _guard = state.cdc_chunks[shard(chunk_hex)]
            .lock()
            .map_err(|_| Error::busy())?;
        state
            .records
            .apply(&[storage::any(use_key.clone(), None)])?;
        if state
            .records
            .list(&chunk_use_prefix(chunk_hex), None, 1)?
            .keys
            .is_empty()
        {
            state
                .records
                .apply(&[storage::any(chunk_meta_key(chunk_hex), None)])?;
            let _ = state.objects.delete_object(
                state.config.dataset,
                &chunk_object_key(chunk_hex),
                ObjectCondition::Any,
            );
        }
    }
    Ok(())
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
        let obj = objects.head_object(dataset, okey)?;
        let mut buf = Vec::with_capacity(obj.size as usize);
        objects.get_range(&obj, 0, obj.size, &mut buf)?;
        let spans: Vec<CdcChunkSpan> = serde_json::from_slice(&buf)
            .map_err(|_| model::Error::Corruption("invalid CDC overflow manifest".into()))?;
        return Ok(Some((rec.total_bytes, spans)));
    }
    Ok(Some((rec.total_bytes, rec.chunks)))
}

/// Zero-copy cross-repository mount for a FastCDC-deduplicated blob.
pub(crate) fn mount_blob(
    state: &State,
    from_repo: &str,
    to_repo: &str,
    digest: &str,
) -> Result<bool> {
    let Some((total_bytes, spans)) = load_blob(state, from_repo, digest)? else {
        return Ok(false);
    };
    let unique: BTreeSet<&str> = spans.iter().map(|s| s.chunk_sha256.as_str()).collect();
    let chunk_list: Vec<&str> = unique.into_iter().collect();
    for batch in chunk_list.chunks(STATE_BATCH_LIMIT) {
        let mut mutations = Vec::with_capacity(batch.len());
        let mut guards = Vec::with_capacity(batch.len());
        for chunk_hex in batch {
            guards.push(
                state.cdc_chunks[shard(chunk_hex)]
                    .lock()
                    .map_err(|_| Error::busy())?,
            );
            mutations.push(storage::any(
                chunk_use_key(chunk_hex, to_repo, digest),
                Some(vec![1]),
            ));
        }
        state.records.apply(&mutations)?;
    }
    persist_blob_record(state, to_repo, digest, total_bytes, spans)?;
    Ok(true)
}

pub(crate) fn delete_blob(state: &State, repo: &str, digest: &str) -> Result<bool> {
    let key = blob_meta_key(repo, digest);
    let Some((rec, _)) = storage::load::<CdcBlobRecord>(state, &key)? else {
        return Ok(false);
    };
    let spans = if let Some(okey) = &rec.overflow_key {
        let obj = state.objects.head_object(state.config.dataset, okey)?;
        let mut buf = Vec::with_capacity(obj.size as usize);
        state.objects.get_range(&obj, 0, obj.size, &mut buf)?;
        let spans: Vec<CdcChunkSpan> = serde_json::from_slice(&buf)
            .map_err(|_| Error::new(500, "UNKNOWN", "invalid CDC overflow manifest"))?;
        let _ = state
            .objects
            .delete_object(state.config.dataset, okey, ObjectCondition::Any);
        spans
    } else {
        rec.chunks
    };
    state.records.apply(&[storage::any(key, None)])?;

    let unique: BTreeSet<&str> = spans.iter().map(|s| s.chunk_sha256.as_str()).collect();
    for chunk_hex in unique {
        let _guard = state.cdc_chunks[shard(chunk_hex)]
            .lock()
            .map_err(|_| Error::busy())?;
        state
            .records
            .apply(&[storage::any(chunk_use_key(chunk_hex, repo, digest), None)])?;
        if state
            .records
            .list(&chunk_use_prefix(chunk_hex), None, 1)?
            .keys
            .is_empty()
        {
            state
                .records
                .apply(&[storage::any(chunk_meta_key(chunk_hex), None)])?;
            match state.objects.delete_object(
                state.config.dataset,
                &chunk_object_key(chunk_hex),
                ObjectCondition::Any,
            ) {
                Ok(()) | Err(model::Error::NotFound) => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(true)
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
    let req_end = offset
        .checked_add(length.min(total_bytes - offset))
        .ok_or(model::Error::InvalidArgument("CDC read range overflow"))?;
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
