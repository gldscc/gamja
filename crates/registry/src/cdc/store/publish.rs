//! Transactional CDC upload publication, rollback, cross-repo mounting, and GC deletion.

use super::{
    super::chunker,
    range::{load_blob, load_overflow_spans},
    reader::PartReader,
    schema::{
        CdcBlobRecord, CdcChunkMeta, CdcChunkSpan, INLINE_CHUNK_LIMIT, STATE_BATCH_LIMIT,
        blob_meta_key, chunk_meta_key, chunk_object_key, chunk_use_key, chunk_use_prefix,
        overflow_manifest_key,
    },
};
use crate::{
    server::{State, shard},
    storage::{self, encoded},
    upload::Upload,
    wire::{Error, Result},
};
use model::ObjectCondition;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Stream uploaded parts once through FastCDC, deduplicating identical chunks across tags and repos.
pub(crate) fn publish_upload(
    state: &State,
    value: &Upload,
    repo: &str,
    digest: &str,
) -> Result<Option<u64>> {
    let mut reader = PartReader::new(state, value);
    let mut pub_ctx = ChunkPublishContext {
        state,
        repo,
        digest,
        offset: 0,
        seen_chunks: BTreeSet::new(),
        newly_added_uses: Vec::new(),
        spans: Vec::new(),
    };

    let mut wire_err: Option<Error> = None;
    let chunk_res = chunker::stream_chunks(&mut reader, |chunk| {
        match publish_single_chunk(&mut pub_ctx, chunk) {
            Ok(()) => Ok(()),
            Err(err) => {
                wire_err = Some(err);
                Err(model::Error::Io(std::io::Error::other(
                    "registry CDC chunk publish failed",
                )))
            }
        }
    });

    let ChunkPublishContext {
        offset,
        newly_added_uses,
        spans,
        ..
    } = pub_ctx;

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

struct ChunkPublishContext<'a> {
    state: &'a State,
    repo: &'a str,
    digest: &'a str,
    offset: u64,
    seen_chunks: BTreeSet<String>,
    newly_added_uses: Vec<String>,
    spans: Vec<CdcChunkSpan>,
}

fn publish_single_chunk(ctx: &mut ChunkPublishContext<'_>, chunk: &[u8]) -> Result<()> {
    let state = ctx.state;
    let repo = ctx.repo;
    let digest = ctx.digest;
    let offset = &mut ctx.offset;
    let seen_chunks = &mut ctx.seen_chunks;
    let newly_added_uses = &mut ctx.newly_added_uses;
    let spans = &mut ctx.spans;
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

pub(super) fn persist_blob_record(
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

fn cleanup_unreferenced_chunk(
    state: &State,
    chunk_hex: &str,
    use_key: &str,
    ignore_delete_error: bool,
) -> Result<()> {
    let _guard = state.cdc_chunks[shard(chunk_hex)]
        .lock()
        .map_err(|_| Error::busy())?;
    state
        .records
        .apply(&[storage::any(use_key.to_owned(), None)])?;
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
            Err(err) if !ignore_delete_error => return Err(err.into()),
            Err(_) => {}
        }
    }
    Ok(())
}

fn rollback_uses(state: &State, use_keys: &[String]) -> Result<()> {
    for use_key in use_keys {
        let Some(chunk_hex) = use_key.split('/').nth(1) else {
            continue;
        };
        cleanup_unreferenced_chunk(state, chunk_hex, use_key, true)?;
    }
    Ok(())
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
        // Acquire each unique shard mutex once in ascending index order to prevent
        // same-thread self-deadlock on bucket collisions and cross-thread AB-BA deadlocks.
        let mut shard_indices: Vec<usize> =
            batch.iter().map(|chunk_hex| shard(chunk_hex)).collect();
        shard_indices.sort_unstable();
        shard_indices.dedup();
        let mut guards = Vec::with_capacity(shard_indices.len());
        for idx in shard_indices {
            guards.push(state.cdc_chunks[idx].lock().map_err(|_| Error::busy())?);
        }

        let mut mutations = Vec::with_capacity(batch.len());
        for chunk_hex in batch {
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
        let spans = load_overflow_spans(state.objects.as_ref(), state.config.dataset, okey)?;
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
        let use_key = chunk_use_key(chunk_hex, repo, digest);
        cleanup_unreferenced_chunk(state, chunk_hex, &use_key, false)?;
    }
    Ok(true)
}
