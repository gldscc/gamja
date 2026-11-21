//! Explicit diagnostic only: identical v2 direct seeds, no production mode switch.
use super::*;
use crate::Pool;
use metadata::NativeCommit;
use model::{ObjectCondition, ObjectInfo, ObjectReference};
use std::time::Instant;
const SCOPE: &str = "clone-cost/";
fn copy_reference(
    blob: &NativeBlob,
    tx: &mut Transaction<'_>,
    source: &PreparedReceipt,
) -> Result<PreparedReceipt> {
    if tx.id() != blob.store().id() || source.logical_bytes > MAX_SMALL_BYTES as u64 {
        return Err(Error::InvalidArgument(
            "native clone domain or size differs",
        ));
    }
    let stage =
        transaction_stage(tx, source.dataset_id, source.operation_id)?.ok_or(Error::NotFound)?;
    if stage.receipt(source.dataset_id, source.operation_id)? != *source
        || tx
            .get(&gc::retired_key(source.dataset_id, source.operation_id))?
            .is_some()
    {
        return Err(Error::Conflict(
            "native clone source is not readable".into(),
        ));
    }
    if stage.chunks > 128 {
        return Err(format::corrupt(
            "native clone manifest exceeds atomic chunk bound",
        ));
    }
    let memory = blob
        .store()
        .reserve_memory(stage.chunks as usize * std::mem::size_of::<Chunk>() + 4096)?;
    let mut chunks = Vec::with_capacity(stage.chunks as usize);
    let canonical = stage.manifest_id(source.operation_id);
    if stage.shared.is_some() {
        let h = tx
            .get(&keys::shared_manifest(source.dataset_id, canonical))?
            .ok_or_else(|| format::corrupt("shared header missing"))?;
        SharedManifest::decode(&h)?.check_stage(&stage)?;
    }
    let prefix = keys::manifest_prefix(source.dataset_id, canonical);
    let mut after = prefix.clone();
    let mut position = 0u64;
    loop {
        let page = tx.scan(Some(&after), 1)?;
        let Some((key, value)) = page.entries.first().filter(|r| r.0.starts_with(&prefix)) else {
            break;
        };
        if keys::offset(key, &prefix)? != position {
            return Err(format::corrupt("native clone manifest gap"));
        }
        let block = Block::decode(value)?;
        for item in &block.entries[..block.count] {
            if chunks.len() >= stage.chunks as usize {
                return Err(format::corrupt("extra chunks"));
            }
            let raw = tx
                .get(&keys::locator(source.dataset_id, item.handle))?
                .ok_or_else(|| format::corrupt("locator missing"))?;
            let location = Locator::decode(source.dataset_id, item.handle, &raw)?;
            if location.logical_bytes != item.length {
                return Err(format::corrupt("locator length differs"));
            }
            position = position
                .checked_add(u64::from(item.length))
                .filter(|p| *p <= source.logical_bytes)
                .ok_or_else(|| format::corrupt("manifest exceeds receipt"))?;
            chunks.push(Chunk {
                hash: location.hash,
                logical: item.length,
                payload: None,
                journal: None,
                verified: Some(location),
            });
        }
        after.clone_from(key);
    }
    if position != source.logical_bytes || chunks.len() != stage.chunks as usize {
        return Err(format::corrupt("manifest truncated"));
    }
    blob.prepare_encoded_in(
        tx,
        &EncodedBlob {
            store_id: blob.store().id(),
            dataset: source.dataset_id,
            hash: source.content_hash,
            logical: source.logical_bytes,
            chunks,
            backing_bytes: 0,
            body_backing: None,
            deferred: None,
            _verified_view: None,
            _memory: memory,
        },
    )
}
fn receipt(object: &ObjectInfo) -> &PreparedReceipt {
    let ObjectReference::Blob(r) = &object.reference else {
        panic!("Blob expected")
    };
    r
}
#[test]
#[ignore = "explicit deterministic clone cost diagnostic"]
fn direct_seed_copy_vs_shared() {
    let directory = tempfile::tempdir().unwrap();
    let seed = directory.path().join("seed.img");
    let count = std::env::var("GAMJA_CLONE_COST_SOURCES")
        .ok()
        .map(|v| v.parse::<usize>().expect("numeric source count"))
        .unwrap_or(16);
    assert!(
        [16, 32, 64].contains(&count),
        "source count must be16,32 or64"
    );
    let pattern = std::env::var("GAMJA_CLONE_COST_PATTERN").unwrap_or_else(|_| "unique".into());
    assert!(
        ["unique", "repeat64k"].contains(&pattern.as_str()),
        "invalid diagnostic pattern"
    );
    println!(
        "CLONE_COST_CONFIG_JSON {{\"pattern\":\"{pattern}\",\"sources\":{count},\"locator_bytes\":{},\"cache16_option_locator_bytes\":{}}}",
        std::mem::size_of::<Locator>(),
        std::mem::size_of::<[Option<Locator>; 16]>()
    );
    let mut sources = Vec::new();
    {
        let pool = Pool::create_image(&seed, 512 << 20, volume::Limits::default()).unwrap();
        let service = pool.protocol_objects("clone-cost").unwrap();
        for index in 0..count as u64 {
            let mut bytes = vec![0; 1 << 20];
            blake3::Hasher::new()
                .update(b"clone-cost-v1")
                .update(&index.to_be_bytes())
                .finalize_xof()
                .fill(&mut bytes);
            if pattern == "repeat64k" {
                for at in (65536..bytes.len()).step_by(65536) {
                    let (first, tail) = bytes.split_at_mut(at);
                    tail[..65536].copy_from_slice(&first[..65536]);
                }
            }
            sources.push(
                service
                    .put_object(
                        crate::SYSTEM_DATASET,
                        &format!("source-{index:02}"),
                        &mut &bytes[..],
                        ObjectCondition::Missing,
                        b"source",
                    )
                    .unwrap(),
            );
        }
    }
    for mode in ["copy", "share"] {
        let image = directory.path().join(format!("{mode}.img"));
        std::fs::copy(&seed, &image).unwrap();
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let blob = pool.blob();
        let store = pool.raw_store();
        let service = pool.protocol_objects("clone-cost").unwrap();
        for (index, source) in sources.iter().enumerate() {
            let mut cursor = blob.manifest(receipt(source)).unwrap();
            let mut handles = std::collections::BTreeSet::new();
            let mut chunks = 0;
            while let Some(item) = cursor.next_chunk().unwrap() {
                chunks += 1;
                handles.insert(item.handle);
            }
            drop(cursor);
            println!(
                "CLONE_COST_SOURCE_JSON {{\"mode\":\"{mode}\",\"source\":{index},\"chunks\":{chunks},\"distinct_handles\":{}}}",
                handles.len()
            );
            let mut input = source.clone();
            for round in 1..=2 {
                let target = format!("alias-{round}-{index:02}");
                let mut actual = input.clone();
                actual.key = format!("{SCOPE}{}", actual.key);
                let full_target = format!("{SCOPE}{target}");
                let metadata = b"alias";
                let before = store.telemetry();
                let generation = store.generation().unwrap();
                let started = Instant::now();
                let mut checkpoint = 0;
                let result = pool
                    .system_metadata
                    .commit_native_clone(
                        store.id(),
                        &actual,
                        &full_target,
                        ObjectCondition::Missing,
                        metadata,
                        |tx| {
                            tx.with_native(|raw| {
                                let out = if mode == "copy" {
                                    copy_reference(&blob, raw, receipt(&input))
                                } else {
                                    blob.clone_receipt_in(raw, receipt(&input))
                                };
                                checkpoint = raw.operations();
                                out
                            })
                        },
                    )
                    .unwrap();
                let elapsed = started.elapsed();
                let after = store.telemetry();
                let NativeCommit::Published(committed) = result else {
                    panic!("collision")
                };
                let mut output = ObjectInfo::from_blob(committed, metadata.to_vec()).unwrap();
                output.key = target;
                assert_eq!(store.generation().unwrap() - generation, 1);
                assert_eq!(
                    after.commit.io.flush_calls - before.commit.io.flush_calls,
                    4
                );
                assert_eq!(output.content_hash, input.content_hash);
                let mut got = Vec::new();
                service
                    .get_range(&output, 0, output.size, &mut got)
                    .unwrap();
                assert_eq!(
                    model::ChunkId::from_bytes(&got),
                    receipt(&input).content_hash
                );
                let io = &after.commit.io;
                let old = &before.commit.io;
                println!(
                    "CLONE_COST_JSON {{\"mode\":\"{mode}\",\"source\":{index},\"round\":{round},\"callback_checkpoint_tx_operations\":{checkpoint},\"store_reads\":{},\"store_writes\":{},\"write_calls\":{},\"write_requested_bytes\":{},\"flush_calls\":{},\"wall_ns\":{}}}",
                    after.reads - before.reads,
                    after.writes - before.writes,
                    io.write_calls - old.write_calls,
                    io.write_requested_bytes - old.write_requested_bytes,
                    io.flush_calls - old.flush_calls,
                    elapsed.as_nanos()
                );
                println!(
                    "CLONE_COST_STAGE_JSON {{\"mode\":\"{mode}\",\"source\":{index},\"round\":{round},\"overlay_apply_ns\":{},\"writer_admission_ns\":{},\"group_mutex_wait_ns\":{},\"device_commit_ns\":{},\"transaction_commit_ns\":{}}}",
                    after.commit.overlay_apply.total_ns - before.commit.overlay_apply.total_ns,
                    after.commit.writer_admission.total_ns
                        - before.commit.writer_admission.total_ns,
                    after.commit.group_mutex_wait.total_ns
                        - before.commit.group_mutex_wait.total_ns,
                    after.commit.device_commit.total_ns - before.commit.device_commit.total_ns,
                    after.commit.transaction_commit.total_ns
                        - before.commit.transaction_commit.total_ns
                );
                input = output;
            }
        }
        drop((service, blob, store, pool));
        let reopened = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let service = reopened.protocol_objects("clone-cost").unwrap();
        for index in 0..count {
            assert_eq!(
                service
                    .head_object(crate::SYSTEM_DATASET, &format!("alias-2-{index:02}"))
                    .unwrap()
                    .size,
                1 << 20
            );
        }
    }
}
