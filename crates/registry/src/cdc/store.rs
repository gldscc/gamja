#![forbid(unsafe_code)]
//! FastCDC deduplicated CAS chunk store and `O(log chunks)` range reader.

use super::chunker;
use crate::{
    server::{State, shard},
    storage::{self, encoded},
    upload::Upload,
    wire::{self, Error, Result},
};
use contracts::{ObjectService, StateStore};
use model::{DatasetId, ObjectCondition, ObjectInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

const INLINE_CHUNK_LIMIT: usize = 256;
const STATE_BATCH_LIMIT: usize = contracts::state::MAX_STATE_MUTATIONS;
const PART_STREAM_WINDOW_BYTES: u64 = 1024 * 1024;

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
    format!(
        "cdc-use/{chunk_hex}/{}/{}",
        hex::encode(repo),
        wire::digest_hex(digest)
    )
}

fn chunk_use_prefix(chunk_hex: &str) -> String {
    format!("cdc-use/{chunk_hex}/")
}

fn blob_meta_key(repo: &str, digest: &str) -> String {
    format!(
        "cdc-blob/{}/{}",
        hex::encode(repo),
        wire::digest_hex(digest)
    )
}

fn overflow_manifest_key(repo: &str, digest: &str) -> String {
    format!(
        "cdc/manifests/{}/{}",
        hex::encode(repo),
        wire::digest_hex(digest)
    )
}

struct PartReader<'a> {
    objects: &'a dyn ObjectService,
    records: &'a dyn StateStore,
    dataset: DatasetId,
    upload_id: &'a str,
    parts: u32,
    next_part: u32,
    current_object: Option<ObjectInfo>,
    current_offset: u64,
    current_data: Vec<u8>,
    current_pos: usize,
    full_hash: Sha256,
    total_bytes: u64,
}

impl<'a> PartReader<'a> {
    fn new(state: &'a State, value: &'a Upload) -> Self {
        Self::from_ports(
            state.objects.as_ref(),
            state.records.as_ref(),
            state.config.dataset,
            &value.id,
            value.parts,
        )
    }

    fn from_ports(
        objects: &'a dyn ObjectService,
        records: &'a dyn StateStore,
        dataset: DatasetId,
        upload_id: &'a str,
        parts: u32,
    ) -> Self {
        Self {
            objects,
            records,
            dataset,
            upload_id,
            parts,
            next_part: 0,
            current_object: None,
            current_offset: 0,
            current_data: Vec::new(),
            current_pos: 0,
            full_hash: Sha256::new(),
            total_bytes: 0,
        }
    }

    fn load_next_part(&mut self) -> Result<bool> {
        loop {
            if let Some(object) = &self.current_object {
                let remaining = object.size.saturating_sub(self.current_offset);
                if remaining > 0 {
                    let take = remaining.min(PART_STREAM_WINDOW_BYTES);
                    let needed = usize::try_from(take).map_err(|_| {
                        Error::new(
                            500,
                            "UNKNOWN",
                            "stream window size exceeds addressable memory",
                        )
                    })?;
                    self.current_data.clear();
                    if self.current_data.capacity() < needed {
                        self.current_data.reserve_exact(needed);
                    }
                    self.objects.get_range(
                        object,
                        self.current_offset,
                        take,
                        &mut self.current_data,
                    )?;
                    if self.current_data.len() as u64 != take {
                        return Err(Error::new(500, "UNKNOWN", "upload part short read"));
                    }
                    self.current_offset += take;
                    self.current_pos = 0;
                    return Ok(true);
                }
                self.current_object = None;
                self.current_offset = 0;
            }

            if self.next_part >= self.parts {
                return Ok(false);
            }
            let pkey = format!("part/{}/{:08}", self.upload_id, self.next_part);
            let (part, _) = storage::load_from::<PartRef>(self.records, &pkey)?
                .ok_or_else(|| Error::new(500, "UNKNOWN", "upload part metadata missing"))?;
            let object = self.objects.head_object(self.dataset, &part.key)?;
            if object.size != part.bytes {
                return Err(Error::new(500, "UNKNOWN", "upload part size mismatch"));
            }
            self.next_part += 1;
            self.current_object = Some(object);
            self.current_offset = 0;
        }
    }
}

#[derive(Deserialize)]
struct PartRef {
    key: String,
    bytes: u64,
}

impl Read for PartReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Gateway, manifest};
    use std::sync::{Arc, Barrier, Mutex};

    struct Allow;

    #[async_trait::async_trait]
    impl crate::Authorizer for Allow {
        async fn authorize(
            &self,
            _: std::net::IpAddr,
            _: &http::HeaderMap,
            _: Option<&str>,
            _: crate::Action,
        ) -> model::Result<Option<String>> {
            Ok(Some("test".into()))
        }

        fn challenge(&self, _: Option<&str>, _: crate::Action) -> String {
            "Basic realm=\"test\"".into()
        }
    }

    struct WindowSpyObjects {
        inner: Arc<dyn ObjectService>,
        part_ranges: Mutex<Vec<(u64, u64)>>,
    }

    impl WindowSpyObjects {
        fn new(inner: Arc<dyn ObjectService>) -> Self {
            Self {
                inner,
                part_ranges: Mutex::new(Vec::new()),
            }
        }
    }

    impl ObjectService for WindowSpyObjects {
        fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
            self.inner.cloning()
        }

        fn head_object(&self, dataset: DatasetId, key: &str) -> model::Result<ObjectInfo> {
            self.inner.head_object(dataset, key)
        }

        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &mut dyn Read,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> model::Result<ObjectInfo> {
            self.inner
                .put_object(dataset, key, input, condition, metadata)
        }

        fn put_object_bytes(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &[u8],
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> model::Result<ObjectInfo> {
            self.inner
                .put_object_bytes(dataset, key, input, condition, metadata)
        }

        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> model::Result<()> {
            if object.key.starts_with("parts/") {
                self.part_ranges.lock().unwrap().push((offset, length));
            }
            self.inner.get_range(object, offset, length, output)
        }

        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            condition: ObjectCondition,
        ) -> model::Result<()> {
            self.inner.delete_object(dataset, key, condition)
        }

        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> model::Result<model::ObjectPage> {
            self.inner.list_objects(dataset, prefix, after, limit)
        }

        fn rename_object(
            &self,
            dataset: DatasetId,
            source: &str,
            destination: &str,
        ) -> model::Result<()> {
            self.inner.rename_object(dataset, source, destination)
        }
    }

    fn fill_pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for byte in &mut out {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = seed as u8;
        }
        out
    }

    #[test]
    fn mount_blob_concurrent_100_chunks_no_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let pool = pool::Pool::create_image(
            dir.path().join("pool"),
            128 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let dataset = DatasetId(7);
        let gateway = Gateway::new(
            pool.tenant_protocol_objects("cdc-mount").unwrap(),
            pool.protocol_records("cdc-mount").unwrap(),
            Config::new(dataset, dir.path().join("spool")),
            Arc::new(Allow),
        )
        .unwrap();

        let all_chunks: Vec<String> = (0u32..128)
            .map(|i| hex::encode(Sha256::digest(i.to_le_bytes())))
            .collect();
        let build_spans = |slice: &[String]| -> Vec<CdcChunkSpan> {
            slice
                .iter()
                .enumerate()
                .map(|(i, chunk_sha256)| CdcChunkSpan {
                    offset: (i as u64) * 64,
                    length: 64,
                    chunk_sha256: chunk_sha256.clone(),
                })
                .collect()
        };

        let digest_a = format!("sha256:{}", "a".repeat(64));
        let digest_b = format!("sha256:{}", "b".repeat(64));
        let spans_a = build_spans(&all_chunks[..120]);
        let spans_b = build_spans(&all_chunks[8..]);
        persist_blob_record(&gateway.state, "src-repo", &digest_a, 120 * 64, spans_a).unwrap();
        persist_blob_record(&gateway.state, "src-repo", &digest_b, 120 * 64, spans_b).unwrap();

        const THREADS: usize = 8;
        const ROUNDS: usize = 5;
        let barrier = Barrier::new(THREADS);
        std::thread::scope(|scope| {
            for tid in 0..THREADS {
                let state = &gateway.state;
                let barrier = &barrier;
                let digest_a = &digest_a;
                let digest_b = &digest_b;
                scope.spawn(move || {
                    barrier.wait();
                    for round in 0..ROUNDS {
                        let digest = if (tid + round).is_multiple_of(2) {
                            digest_a
                        } else {
                            digest_b
                        };
                        let to_repo = format!("dst-repo-{tid}-{round}");
                        assert!(mount_blob(state, "src-repo", &to_repo, digest).unwrap());
                    }
                });
            }
        });

        assert_eq!(
            head_blob(&gateway.state, "dst-repo-0-0", &digest_a).unwrap(),
            Some(120 * 64)
        );
        let (_, mounted_spans) = load_blob(&gateway.state, "dst-repo-1-0", &digest_b)
            .unwrap()
            .unwrap();
        assert_eq!(mounted_spans.len(), 120);
    }

    #[test]
    fn part_reader_streams_multi_window_part_with_fastcdc_parity() {
        let dir = tempfile::tempdir().unwrap();
        let pool =
            pool::Pool::create_image(dir.path().join("pool"), 64 << 20, volume::Limits::default())
                .unwrap();
        let dataset = DatasetId(7);
        let spy = Arc::new(WindowSpyObjects::new(
            pool.tenant_protocol_objects("cdc-stream").unwrap(),
        ));
        let gateway = Gateway::new(
            spy.clone(),
            pool.protocol_records("cdc-stream").unwrap(),
            Config::new(dataset, dir.path().join("spool")),
            Arc::new(Allow),
        )
        .unwrap();

        let part0 = fill_pseudo_random(2 * 1024 * 1024 + 512 * 1024 + 137, 0x9e37_79b9_7f4a_7c15);
        let part1: Vec<u8> = Vec::new();
        let part2 = fill_pseudo_random(17_321, 0x243f_6a88_85a3_08d3);

        let mut full_payload = Vec::with_capacity(part0.len() + part2.len());
        full_payload.extend_from_slice(&part0);
        full_payload.extend_from_slice(&part2);
        let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(&full_payload)));

        let upload_id = "upload-stream-test";
        let parts_data: [&[u8]; 3] = [&part0, &part1, &part2];
        let mut state_mutations = Vec::new();
        for (idx, bytes) in parts_data.iter().enumerate() {
            let obj_key = format!("parts/{upload_id}/{idx:08}");
            spy.put_object_bytes(dataset, &obj_key, bytes, ObjectCondition::Any, &[])
                .unwrap();
            let part_ref = serde_json::to_vec(&serde_json::json!({
                "key": obj_key,
                "bytes": bytes.len() as u64,
            }))
            .unwrap();
            state_mutations.push(storage::any(
                format!("part/{upload_id}/{idx:08}"),
                Some(part_ref),
            ));
        }
        gateway.state.records.apply(&state_mutations).unwrap();

        let upload = Upload {
            id: upload_id.into(),
            repo: "stream-repo".into(),
            owner: "test".into(),
            bytes: full_payload.len() as u64,
            parts: 3,
            phase: "open".into(),
            expires: u64::MAX,
            digest: None,
            cleanup: 0,
        };

        let mut reader = PartReader::new(&gateway.state, &upload);
        let mut streamed = Vec::new();
        reader.read_to_end(&mut streamed).unwrap();
        assert_eq!(streamed, full_payload);
        assert_eq!(reader.total_bytes, full_payload.len() as u64);
        assert!(reader.current_data.capacity() <= PART_STREAM_WINDOW_BYTES as usize);
        assert_eq!(
            format!("sha256:{}", hex::encode(reader.full_hash.finalize())),
            expected_digest
        );

        let recorded_ranges = spy.part_ranges.lock().unwrap().clone();
        assert_eq!(
            recorded_ranges,
            vec![
                (0, PART_STREAM_WINDOW_BYTES),
                (PART_STREAM_WINDOW_BYTES, PART_STREAM_WINDOW_BYTES),
                (2 * PART_STREAM_WINDOW_BYTES, 512 * 1024 + 137),
                (0, 17_321),
            ]
        );
        assert!(
            recorded_ranges
                .iter()
                .all(|(_, len)| *len <= PART_STREAM_WINDOW_BYTES)
        );

        let collect_chunks = |input: &mut dyn Read| -> Vec<(usize, [u8; 32])> {
            let mut out = Vec::new();
            chunker::stream_chunks(input, |chunk| {
                out.push((chunk.len(), Sha256::digest(chunk).into()));
                Ok(())
            })
            .unwrap();
            out
        };
        let mut parity_reader = PartReader::new(&gateway.state, &upload);
        let streamed_chunks = collect_chunks(&mut parity_reader);
        let mut cursor = std::io::Cursor::new(&full_payload);
        let baseline_chunks = collect_chunks(&mut cursor);
        assert_eq!(streamed_chunks, baseline_chunks);

        let published =
            publish_upload(&gateway.state, &upload, "stream-repo", &expected_digest).unwrap();
        assert_eq!(published, Some(full_payload.len() as u64));
        let (total_bytes, spans) = load_blob(&gateway.state, "stream-repo", &expected_digest)
            .unwrap()
            .unwrap();
        assert_eq!(total_bytes, full_payload.len() as u64);
        let mut restored = Vec::new();
        stream_range(
            gateway.state.objects.as_ref(),
            dataset,
            &spans,
            total_bytes,
            0,
            total_bytes,
            &mut restored,
        )
        .unwrap();
        assert_eq!(restored, full_payload);
    }

    #[test]
    fn digest_hex_handles_canonical_short_and_malformed_inputs() {
        assert_eq!(wire::digest_hex("sha256:abc"), "abc");
        assert_eq!(wire::digest_hex("sha256:"), "");
        assert_eq!(wire::digest_hex("sha256"), "sha256");
        assert_eq!(wire::digest_hex(""), "");
        assert_eq!(wire::digest_hex("deadbeef"), "deadbeef");
        assert_eq!(wire::digest_hex("sha512:deadbeef"), "sha512:deadbeef");

        for sample in ["sha256:abc", "sha256", "", "deadbeef"] {
            let _ = chunk_use_key("chunk0", "repo", sample);
            let _ = blob_meta_key("repo", sample);
            let _ = overflow_manifest_key("repo", sample);
            let _ = manifest::mkey("repo", sample);
            let _ = manifest::fprefix("repo", sample);
            let _ = wire::blob_key("repo", sample);
            let _ = wire::manifest_key("repo", sample);
        }
    }
}
