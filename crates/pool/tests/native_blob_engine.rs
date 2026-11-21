mod native_blob_support;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use native_blob_support::*;
use pool::blob::{NativeBlob, StageKind};
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

#[test]
fn raw_filesystem_block_reads_under_decoder_budget_pressure() -> Result<()> {
    let f = Fixture::new()?;
    let mut raw = vec![0; filesystem::BLOCK_BYTES];
    blake3::Hasher::new()
        .update(b"raw filesystem read budget")
        .finalize_xof()
        .fill(&mut raw);
    let raw_receipt = receipt(&f.blob, 1, &raw)?;
    let compressed = vec![42; raw.len()];
    let compressed_receipt = receipt(&f.blob, 2, &compressed)?;
    let available = f.store.limits().memory_bytes - f.store.budget_stats().used_bytes;
    let pressure = f.store.reserve_memory(available - 1024 * 1024)?;
    assert_eq!(read(&f.blob, &raw_receipt)?, raw);
    let mut output = Vec::new();
    assert!(matches!(
        f.blob.read_range(
            &compressed_receipt,
            0,
            compressed_receipt.logical_bytes,
            &mut output
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(output.is_empty());
    assert_eq!(f.store.activity().read_views, 0);
    drop(pressure);
    assert_eq!(read(&f.blob, &compressed_receipt)?, compressed);
    Ok(())
}

#[test]
fn compressed_dataset_deduplication_stable_handles_and_indexed_range_reads() -> Result<()> {
    let f = Fixture::new()?;
    let bytes = vec![42; 2 * 1024 * 1024 + 17];
    let first = receipt(&f.blob, 1, &bytes)?;
    let a = f.blob.stats()?;
    assert!(a.unique_chunks > 0);
    assert!(a.stored_chunk_bytes < a.logical_chunk_bytes / 10);
    assert!(a.manifest_blocks < a.manifest_references);
    let second = receipt(&f.blob, 2, &bytes)?;
    let b = f.blob.stats()?;
    assert_eq!(a.unique_chunks, b.unique_chunks);
    assert_eq!(a.stored_chunk_bytes, b.stored_chunk_bytes);
    let mut left = f.blob.manifest(&first)?;
    let mut right = f.blob.manifest(&second)?;
    loop {
        let a = left.next_chunk()?;
        let b = right.next_chunk()?;
        assert_eq!(a, b);
        if a.is_none() {
            break;
        }
    }
    drop(left);
    drop(right);
    let mut output = Vec::new();
    f.blob.read_range(&second, 262140, 37, &mut output)?;
    assert_eq!(output, vec![42; 37]);
    assert_eq!(read(&f.blob, &first)?, bytes);
    f.blob
        .prepare(DatasetId(8), OperationId(1), &mut &bytes[..])?;
    assert_eq!(f.blob.stats()?.unique_chunks, a.unique_chunks * 2);
    assert_eq!(std::fs::read_dir(f.path.parent().unwrap())?.count(), 1);
    Ok(())
}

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
fn interrupted_pending_prefix_survives_reopen_and_rejects_changed_retry() -> Result<()> {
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
        count += 1
    }
    assert!(count > 0);
    drop(cursor);
    let Fixture {
        _directory,
        path,
        store,
        blob,
    } = f;
    drop(blob);
    drop(store);
    let store = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&path))?,
        Limits::default(),
    )?);
    let blob = NativeBlob::open(store.clone())?;
    assert!(matches!(
        blob.prepare(DatasetId(7), OperationId(9), &mut &b"changed prefix"[..]),
        Err(Error::Conflict(_))
    ));
    let receipt = blob.prepare(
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
    blob.read_range(&receipt, 2 * 1024 * 1024 + 7, 10, &mut output)?;
    assert_eq!(
        output,
        (2 * 1024 * 1024 + 7..2 * 1024 * 1024 + 17)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
    );
    drop(_directory);
    Ok(())
}

#[test]
fn durable_terminal_decisions_are_irreversible_and_retries_compare_bytes() -> Result<()> {
    let f = Fixture::new()?;
    let first = receipt(&f.blob, 1, b"shared")?;
    let second = receipt(&f.blob, 2, b"shared")?;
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
    assert_eq!(read(&f.blob, &first)?, b"shared");
    let empty = receipt(&f.blob, 3, b"")?;
    assert_eq!(empty.content_hash, ChunkId::from_bytes(&[]));
    assert!(read(&f.blob, &empty)?.is_empty());
    assert!(matches!(
        f.blob.read_range(&first, u64::MAX, 1, &mut io::sink()),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
