#![forbid(unsafe_code)]
//! `volume::Store` keyspace encoding and `SlabPort`-backed overflow persistence for Auto-RAG.

use super::object_digest_hex;
use crate::engine::codec::{TaggedPayload, decode_tagged_or_slab};
use contracts::{
    auto_rag::{
        AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX,
        AutoRagPolicy, AutoRagStats, DocChunkIndexRecord,
        codec::{
            AutoRagDlqRecord, decode_chunk_index, decode_dlq_record, decode_policy, decode_stats,
            encode_chunk_index_with_prefix, encode_dlq_record_with_prefix, encode_policy,
            encode_stats,
        },
    },
    slab::SlabPort,
};
use model::{Error, Result};
use volume::{Snapshot, tree::MAX_VALUE_BYTES};

fn build_prefixed_key(prefix: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + a.len() + 1 + b.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(a);
    if !b.is_empty() {
        out.push(b'/');
        out.extend_from_slice(b);
    }
    out
}

pub(crate) fn policy_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_POLICY_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn stats_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_STATS_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_IDX_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_IDX_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn idx_key(policy_id: &str, bucket: &str, object_key: &str) -> Vec<u8> {
    let digest = object_digest_hex(bucket, object_key);
    build_prefixed_key(AUTO_RAG_IDX_PREFIX, policy_id.as_bytes(), digest.as_bytes())
}

pub(crate) fn dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_DLQ_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_DLQ_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    build_prefixed_key(
        AUTO_RAG_DLQ_PREFIX,
        policy_id.as_bytes(),
        entry_id.as_bytes(),
    )
}

fn check_inline_bound(bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "serialized Auto-RAG metadata exceeds Store max value bytes".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn encode_policy_inline(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    check_inline_bound(encode_policy(policy)?)
}

pub(crate) fn encode_stats_inline(stats: &AutoRagStats) -> Result<Vec<u8>> {
    check_inline_bound(encode_stats(stats)?)
}

pub(crate) fn encode_tagged_dlq(record: &AutoRagDlqRecord) -> Result<TaggedPayload> {
    TaggedPayload::encode(|prefix| encode_dlq_record_with_prefix(record, prefix))
}

pub(crate) fn encode_tagged_index(record: &DocChunkIndexRecord) -> Result<TaggedPayload> {
    TaggedPayload::encode(|prefix| encode_chunk_index_with_prefix(record, prefix))
}

pub(crate) fn read_tagged_dlq_snap(slab: &dyn SlabPort, raw: &[u8]) -> Result<AutoRagDlqRecord> {
    decode_dlq_record(&decode_tagged_or_slab(slab, raw)?)
}

pub(crate) fn load_idx_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let key = idx_key(policy_id, bucket, object_key);
    snap.get_with(&key, |raw| {
        decode_chunk_index(&decode_tagged_or_slab(slab, raw)?)
    })
}

pub(crate) fn load_stats_snap(snap: &Snapshot, policy_id: &str) -> Result<AutoRagStats> {
    Ok(snap
        .get_with(&stats_key(policy_id), decode_stats)?
        .unwrap_or_else(|| AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        }))
}

pub(crate) fn load_policy_snap(snap: &Snapshot, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
    snap.get_with(&policy_key(policy_id), decode_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            TableEngine,
            codec::{decode_slab_row_ptrs, release_slab_blob_tx},
        },
        test_support::{open_store, slab_live_extent_count, temp_store},
    };
    use contracts::{
        auto_rag::{
            AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent,
            codec::{encode_chunk_index, encode_dlq_record},
        },
        slab::{Codec, ExtentPtr},
    };
    use replication::slab::SlabFabric;
    use std::sync::Arc;
    use volume::Store;

    fn fixture(
        name: &str,
    ) -> Result<(tempfile::TempDir, Arc<Store>, Arc<SlabFabric>, TableEngine)> {
        let (dir, store) = temp_store(name, 32 << 20)?;
        let (slab, engine) = open_engine(&store)?;
        Ok((dir, store, slab, engine))
    }

    fn open_engine(store: &Arc<Store>) -> Result<(Arc<SlabFabric>, TableEngine)> {
        let slab = Arc::new(SlabFabric::open_embedded_container(
            store.block_container(),
            None,
        )?);
        let engine = TableEngine::new(store.clone(), slab.clone());
        Ok((slab, engine))
    }

    fn dlq_record_at_size(size: usize, seed: u8) -> Result<AutoRagDlqRecord> {
        let mut rec = AutoRagDlqRecord {
            entry: AutoRagDlqEntry {
                entry_id: "failure".into(),
                policy_id: "policy".into(),
                event_type: "object.put".into(),
                bucket: "bucket".into(),
                object_key: "file".into(),
                error: "embedder unavailable".into(),
                retry_count: 0,
                failed_at_ms: 1,
            },
            event: AutoRagObjectEvent {
                event_id: "event".into(),
                kind: AutoRagEventKind::Put,
                bucket: "bucket".into(),
                object_key: "file".into(),
                etag: None,
                content_type: None,
                timestamp_ms: 1,
                payload: Some(Vec::new()),
                source_chunks: None,
            },
        };
        let mut body = vec![0; size - encode_dlq_record(&rec)?.len()];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut body);
        rec.event.payload = Some(body);
        assert_eq!(encode_dlq_record(&rec)?.len(), size);
        Ok(rec)
    }

    fn write_record(engine: &TableEngine, key: &[u8], payload: TaggedPayload) -> Result<()> {
        engine.commit_auto_rag_tx(|tx| {
            let old = tx.get(key)?;
            let stored = payload.store_tx(tx, old.as_deref())?;
            tx.put_auto_rag_kv(key, stored)
        })
    }

    fn delete_record(engine: &TableEngine, key: &[u8]) -> Result<()> {
        engine.commit_auto_rag_tx(|tx| {
            let old = tx.get(key)?;
            release_slab_blob_tx(tx, old.as_deref())?;
            tx.delete_auto_rag_kv(key)
        })
    }

    // Pin the original persisted format independently of the encoder's private
    // constants: 0x00 || body, 0x03 || ptr, or 0x04 || u16 count || ptrs.
    fn assert_legacy_envelope(
        slab: &dyn SlabPort,
        raw: &[u8],
        payload: &[u8],
        tag: u8,
        chunks: usize,
    ) -> Result<Vec<ExtentPtr>> {
        let ptrs = decode_slab_row_ptrs(raw)?;
        assert_eq!(ptrs.len(), chunks);
        let mut expected = vec![tag];
        if chunks == 0 {
            expected.extend_from_slice(payload);
        } else {
            if chunks > 1 {
                expected.extend_from_slice(&(chunks as u16).to_be_bytes());
            }
            for (ptr, body) in ptrs.iter().zip(payload.chunks(256 * 1024)) {
                ptr.encode_into(&mut expected)?;
                assert_eq!(slab.get(ptr)?.as_ref(), body);
            }
        }
        assert_eq!(raw, expected);
        Ok(ptrs)
    }

    fn assert_released(slab: &dyn SlabPort, ptrs: &[ExtentPtr]) {
        for ptr in ptrs.iter().filter(|ptr| ptr.codec != Codec::Zero) {
            assert!(matches!(slab.pin(ptr), Err(Error::NotFound)));
        }
    }

    #[test]
    fn tagged_dlq_bytes_roundtrip_at_spill_boundaries_and_release_exactly() -> Result<()> {
        let name = "tagged-dlq.img";
        let (dir, store, slab, engine) = fixture(name)?;
        let key = dlq_key("policy", "failure");
        let mut old_ptrs = Vec::new();
        let cases = [
            (4095, 0x00, 0),
            (4096, 0x03, 1),
            (256 * 1024, 0x03, 1),
            (256 * 1024 + 1, 0x04, 2),
            (4095, 0x00, 0),
            (256 * 1024 + 1, 0x04, 2),
        ];
        for (i, (size, tag, chunks)) in cases.into_iter().enumerate() {
            let rec = dlq_record_at_size(size, i as u8)?;
            let payload = encode_dlq_record(&rec)?;
            write_record(&engine, &key, encode_tagged_dlq(&rec)?)?;
            let raw = store.snapshot()?.get(&key)?.expect("persisted DLQ record");
            let ptrs = assert_legacy_envelope(slab.as_ref(), &raw, &payload, tag, chunks)?;
            assert_eq!(read_tagged_dlq_snap(slab.as_ref(), &raw)?, rec);

            assert_released(slab.as_ref(), &old_ptrs);
            assert_eq!(
                slab_live_extent_count(&slab),
                ptrs.iter().filter(|ptr| ptr.codec != Codec::Zero).count() as u64
            );
            old_ptrs = ptrs;
        }
        let raw = store.snapshot()?.get(&key)?.expect("final DLQ record");
        drop((engine, slab, store));
        let store = open_store(&dir.path().join(name));
        let (slab, engine) = open_engine(&store)?;
        assert_eq!(store.snapshot()?.get(&key)?.as_deref(), Some(&*raw));
        assert_eq!(
            read_tagged_dlq_snap(slab.as_ref(), &raw)?,
            dlq_record_at_size(256 * 1024 + 1, 5)?
        );
        delete_record(&engine, &key)?;
        assert!(store.snapshot()?.get(&key)?.is_none());
        assert_released(slab.as_ref(), &old_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 0);
        assert_eq!(slab.cas_index().live_bytes(), 0);
        Ok(())
    }

    #[test]
    fn tagged_index_roundtrips_all_envelopes_and_releases_on_delete() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("tagged-idx.img")?;
        for (hashes, tag, chunks) in [(1, 0x00, 0), (128, 0x03, 1), (5000, 0x04, 2)] {
            let rec = DocChunkIndexRecord {
                policy_id: "policy".into(),
                bucket: "bucket".into(),
                object_key: "file".into(),
                source_etag: None,
                source_chunk_hashes: (0..hashes).map(|i| format!("{i:064x}")).collect(),
                chunk_item_keys: Vec::new(),
                updated_at_ms: 1,
            };
            let key = idx_key(&rec.policy_id, &rec.bucket, &rec.object_key);
            let payload = encode_chunk_index(&rec)?;
            write_record(&engine, &key, encode_tagged_index(&rec)?)?;
            let snap = store.snapshot()?;
            let raw = snap.get(&key)?.expect("persisted chunk index");
            let ptrs = assert_legacy_envelope(slab.as_ref(), &raw, &payload, tag, chunks)?;
            assert_eq!(
                load_idx_snap(
                    &snap,
                    slab.as_ref(),
                    &rec.policy_id,
                    &rec.bucket,
                    &rec.object_key
                )?,
                Some(rec)
            );
            drop(snap);
            delete_record(&engine, &key)?;
            assert!(store.snapshot()?.get(&key)?.is_none());
            assert_released(slab.as_ref(), &ptrs);
            assert_eq!(slab_live_extent_count(&slab), 0);
            assert_eq!(slab.cas_index().live_bytes(), 0);
        }
        Ok(())
    }

    #[test]
    fn tagged_records_fail_closed_and_aborted_replacement_keeps_only_old_extents() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("tagged-abort.img")?;
        let key = dlq_key("policy", "failure");
        let old = dlq_record_at_size(4096, 42)?;
        let payload = encode_dlq_record(&old)?;
        for raw in [
            &[][..],
            &[0x01],
            &[0x00],
            &[0x03],
            &[0x04, 0, 0],
            &[0x04, 0, 1],
            payload.as_slice(), // A valid but untagged metadata frame is not accepted.
        ] {
            assert!(matches!(
                read_tagged_dlq_snap(slab.as_ref(), raw),
                Err(Error::Corruption(_))
            ));
        }

        write_record(&engine, &key, encode_tagged_dlq(&old)?)?;
        let raw = store.snapshot()?.get(&key)?.expect("old record");
        let old_ptrs = decode_slab_row_ptrs(&raw)?;
        let replacement = encode_tagged_dlq(&dlq_record_at_size(256 * 1024 + 1, 43)?)?;
        let mut aborted_ptrs = Vec::new();
        let err = engine.commit_auto_rag_tx(|tx| {
            let prior = tx.get(&key)?;
            let stored = replacement.store_tx(tx, prior.as_deref())?;
            aborted_ptrs = decode_slab_row_ptrs(&stored)?;
            assert_eq!(aborted_ptrs.len(), 2);
            tx.put_auto_rag_kv(&key, stored)?;
            Err(Error::Conflict("abort tagged replacement".into()))
        });
        assert!(matches!(err, Err(Error::Conflict(_))));
        assert_eq!(store.snapshot()?.get(&key)?.as_deref(), Some(&*raw));
        assert_eq!(read_tagged_dlq_snap(slab.as_ref(), &raw)?, old);
        assert_released(slab.as_ref(), &aborted_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 1);

        delete_record(&engine, &key)?;
        assert!(store.snapshot()?.get(&key)?.is_none());
        assert_released(slab.as_ref(), &old_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 0);
        assert_eq!(slab.cas_index().live_bytes(), 0);
        Ok(())
    }

    #[test]
    fn tagged_inline_reuses_owned_capacity_and_borrows_body() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("tagged-inline.img")?;
        assert!(matches!(
            TaggedPayload::encode(|_| Ok(Vec::new())),
            Err(Error::InvalidArgument(_))
        ));
        let key = idx_key("inline-policy", "bucket", "object");
        engine.commit_auto_rag_tx(|tx| {
            let mut original_ptr = None;
            // Even a body beginning with a slab marker is ordinary tagged inline metadata.
            let payload = TaggedPayload::encode(|prefix| {
                let mut bytes = Vec::with_capacity(prefix.len() + 3);
                bytes.extend_from_slice(prefix);
                bytes.extend_from_slice(&[0x03, 0x12, 0x34]);
                original_ptr = Some(bytes.as_ptr());
                Ok(bytes)
            })?;
            let raw = payload.store_tx(tx, None)?;
            assert_eq!(Some(raw.as_ptr()), original_ptr);
            assert_eq!(raw, [0x00, 0x03, 0x12, 0x34]);
            match decode_tagged_or_slab(slab.as_ref(), &raw)? {
                crate::engine::codec::RawOrSlab::Inline(body) => {
                    assert_eq!(body.as_ptr(), raw[1..].as_ptr());
                    assert_eq!(body, &raw[1..]);
                }
                other => panic!("expected inline body, got {other:?}"),
            }
            tx.put_auto_rag_kv(&key, raw)?;
            assert_eq!(
                tx.with_value(&key, |bytes| Ok(bytes.as_ptr()))?,
                original_ptr
            );
            Ok(())
        })?;
        assert_eq!(
            store.snapshot()?.get(&key)?.as_deref(),
            Some(&[0x00, 0x03, 0x12, 0x34][..])
        );
        assert_eq!(slab_live_extent_count(&slab), 0);
        Ok(())
    }
}
