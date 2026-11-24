use crate::native_blob_support::*;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use pool::blob::{NativeBlob, StageKind};
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

struct Generated {
    position: usize,
    length: usize,
    step: usize,
    fail: bool,
}
impl Read for Generated {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        assert!(b.len() <= blob::chunking::MAX_BYTES);
        if self.position == self.length {
            if self.fail {
                return Err(io::Error::other("injected stream interruption"));
            }
            return Ok(0);
        }
        let count = b.len().min(self.step).min(self.length - self.position);
        for (index, byte) in b[..count].iter_mut().enumerate() {
            *byte = ((self.position + index) % 251) as u8;
        }
        self.position += count;
        Ok(count)
    }
}

#[test]
fn native_blob_atomic_dedup_decisions_budget_and_interrupted_prefix_resume() -> Result<()> {
    // 1. Atomic encoded receipt hashes, single-root publish & rollback, payload-before-metadata
    //    append ordering, internal ID collision skip, cross-pool rejection, and memory reservation.
    {
        let f = Fixture::new()?;
        for (length, expected_chunks) in [(0, 0), (65536, 1), (blob::chunking::MAX_BYTES + 1, 2)] {
            let bytes = vec![0; length];
            let mut chunks = 0;
            blob::chunking::slice(&bytes, |_| {
                chunks += 1;
                Ok(())
            })?;
            assert_eq!(chunks, expected_chunks);
            let encoded = f.blob.encode_small(DatasetId(7), &bytes)?;
            let expected = ChunkId::from_bytes(&bytes);
            assert_eq!(encoded.content_hash(), expected);
            let mut tx = f.store.begin_write()?;
            let receipt = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
            tx.commit()?;
            assert_eq!(receipt.content_hash, expected);
            assert_eq!(read(&f.blob, &receipt)?, bytes);
        }

        let baseline = f.store.budget_stats().used_bytes;
        let encoded = f.blob.encode_small(DatasetId(7), b"atomic data")?;
        assert!(f.store.budget_stats().used_bytes > baseline);
        let rejected = {
            let mut tx = f.store.begin_write()?;
            let r = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
            tx.put(b"\x01namespace/file", b"visible")?;
            r
        };
        assert!(f.store.get(b"\x01namespace/file")?.is_none());
        assert!(matches!(read(&f.blob, &rejected), Err(Error::NotFound)));
        let mut tx = f.store.begin_write()?;
        let committed = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
        tx.put(b"\x01namespace/file", b"visible")?;
        tx.commit()?;
        assert_eq!(committed.operation_id, rejected.operation_id);
        assert_ne!(committed.operation_id.0 >> 127, 0);
        f.blob.apply_decision(&commit(&committed))?;
        assert!(matches!(
            f.blob.apply_decision(&abort(committed.operation_id.0)),
            Err(Error::Conflict(_))
        ));

        let other = Fixture::new()?;
        let mut other_tx = other.store.begin_write()?;
        assert!(matches!(
            f.blob.prepare_encoded_in(&mut other_tx, &encoded),
            Err(Error::InvalidArgument(_))
        ));
        other_tx.abort()?;
        let retained = f.store.budget_stats().used_bytes;
        drop(encoded);
        assert!(f.store.budget_stats().used_bytes < retained);

        // Multiple encoded blocks append payloads contiguously before metadata pages.
        let first = f.blob.encode_small(DatasetId(7), &[1; 512])?;
        let second = f.blob.encode_small(DatasetId(7), &[2; 512])?;
        let mut tx = f.store.begin_write()?;
        let receipts = f
            .blob
            .prepare_many_encoded_in(&mut tx, &[&first, &second])?;
        tx.commit()?;
        let mut a = f.blob.manifest(&receipts[0])?;
        let mut b = f.blob.manifest(&receipts[1])?;
        let ca = a.next_chunk()?.unwrap();
        let cb = b.next_chunk()?.unwrap();
        let la = a.locator(ca.handle)?;
        let lb = b.locator(cb.handle)?;
        assert_eq!(
            (
                la.address.device,
                la.address.segment,
                la.address.offset + la.stored_bytes
            ),
            (lb.address.device, lb.address.segment, lb.address.offset)
        );
        drop((a, b));

        // Explicit internal-bit operation IDs are skipped by subsequent internal allocations.
        let fresh = Fixture::new()?;
        let explicit = receipt(&fresh.blob, (1u128 << 127) | 1, b"explicit")?;
        let enc = fresh.blob.encode_small(DatasetId(7), b"internal")?;
        let mut tx = fresh.store.begin_write()?;
        let internal = fresh.blob.prepare_encoded_in(&mut tx, &enc)?;
        tx.commit()?;
        assert_ne!(explicit.operation_id, internal.operation_id);
        assert_eq!(internal.operation_id, OperationId((1u128 << 127) | 2));
    }

    // 2. Dataset-scoped compressed dedup, stable handles, indexed range reads, raw reads under
    //    decoder budget pressure, and irreversible terminal decisions.
    {
        let f = Fixture::new()?;
        let bytes = vec![42; 2 * 1024 * 1024 + 17];
        let first = receipt(&f.blob, 1, &bytes)?;
        let a = f.blob.stats()?;
        assert!(a.stored_chunk_bytes < a.logical_chunk_bytes / 10);
        assert!(a.manifest_blocks < a.manifest_references);
        let second = receipt(&f.blob, 2, &bytes)?;
        let b = f.blob.stats()?;
        assert_eq!(
            (a.unique_chunks, a.stored_chunk_bytes),
            (b.unique_chunks, b.stored_chunk_bytes)
        );
        let mut left = f.blob.manifest(&first)?;
        let mut right = f.blob.manifest(&second)?;
        loop {
            let l = left.next_chunk()?;
            let r = right.next_chunk()?;
            assert_eq!(l, r);
            if l.is_none() {
                break;
            }
        }
        drop((left, right));

        let mut raw = vec![0; filesystem::BLOCK_BYTES];
        blake3::Hasher::new()
            .update(b"raw filesystem read budget")
            .finalize_xof()
            .fill(&mut raw);
        let raw_receipt = receipt(&f.blob, 10, &raw)?;
        let available = f.store.limits().memory_bytes - f.store.budget_stats().used_bytes;
        let pressure = f.store.reserve_memory(available - 1024 * 1024)?;
        assert_eq!(read(&f.blob, &raw_receipt)?, raw);
        let mut out = Vec::new();
        assert!(matches!(
            f.blob.read_range(&first, 0, first.logical_bytes, &mut out),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(out.is_empty());
        assert_eq!(f.store.activity().read_views, 0);
        drop(pressure);

        f.blob.read_range(&second, 262140, 37, &mut out)?;
        assert_eq!(out, vec![42; 37]);
        f.blob
            .prepare(DatasetId(8), OperationId(1), &mut &bytes[..])?;
        assert!(f.blob.stats()?.unique_chunks > a.unique_chunks);

        // Irreversible terminal commit/abort decisions & retry comparison.
        f.blob.apply_decision(&commit(&first))?;
        f.blob.apply_decision(&commit(&first))?;
        assert!(matches!(
            f.blob.apply_decision(&abort(1)),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            receipt(&f.blob, 1, b"other"),
            Err(Error::Conflict(_))
        ));
        f.blob.apply_decision(&abort(2))?;
        f.blob.apply_decision(&abort(2))?;
        assert!(matches!(read(&f.blob, &second), Err(Error::NotFound)));
        assert!(matches!(
            f.blob.apply_decision(&commit(&second)),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            f.blob.read_range(&first, u64::MAX, 1, &mut io::sink()),
            Err(Error::InvalidArgument(_))
        ));
    }

    // 3. Interrupted pending prefix survives reopen, rejects changed retry, and resumes cleanly.
    let f = Fixture::new()?;
    assert!(
        f.blob
            .prepare(
                DatasetId(7),
                OperationId(9),
                &mut Generated {
                    position: 0,
                    length: 2 * 1024 * 1024,
                    step: 1337,
                    fail: true
                }
            )
            .is_err()
    );
    let page = f.blob.scan_stages(None, 128)?;
    let pending = page
        .stages
        .iter()
        .find(|s| s.operation_id == OperationId(9))
        .unwrap();
    assert_eq!(pending.kind, StageKind::Pending);
    assert!(pending.logical_bytes > 0);
    drop(page);
    let mut cursor = f.blob.stage_manifest(DatasetId(7), OperationId(9))?;
    let mut count = 0;
    while cursor.next_chunk()?.is_some() {
        count += 1;
    }
    assert!(count > 0);
    drop(cursor);
    let Fixture {
        _directory,
        path,
        store,
        blob,
    } = f;
    drop((blob, store));
    let store = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&path))?,
        Limits::default(),
    )?);
    let blob = NativeBlob::open(store)?;
    assert!(matches!(
        blob.prepare(DatasetId(7), OperationId(9), &mut &b"changed prefix"[..]),
        Err(Error::Conflict(_))
    ));
    let resumed = blob.prepare(
        DatasetId(7),
        OperationId(9),
        &mut Generated {
            position: 0,
            length: 2 * 1024 * 1024 + 17,
            step: 17,
            fail: false,
        },
    )?;
    let mut output = Vec::new();
    blob.read_range(&resumed, 2 * 1024 * 1024 + 7, 10, &mut output)?;
    assert_eq!(
        output,
        (2 * 1024 * 1024 + 7..2 * 1024 * 1024 + 17)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
    );
    Ok(())
}
