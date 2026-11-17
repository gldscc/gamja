mod native_blob_support;
use contracts::BlobPort;
use model::{DatasetId, Error, OperationId, Result};
use native_blob_support::*;
use pool::blob::NativeBlob;
use std::{
    fs::OpenOptions,
    io::{self, Read, Seek, SeekFrom, Write},
    sync::Arc,
};
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

#[test]
fn payload_corruption_and_malformed_locator_bounds_fail_without_large_allocations() -> Result<()> {
    let f = Fixture::new()?;
    let prepared = receipt(&f.blob, 1, &[9; 65536])?;
    let mut cursor = f.blob.manifest(&prepared)?;
    let entry = cursor.next_chunk()?.unwrap();
    let location = cursor.locator(entry.handle)?;
    drop(cursor);
    let mut file = OpenOptions::new().read(true).write(true).open(&f.path)?;
    let offset = volume::format::physical(location.address)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut first = [0];
    file.read_exact(&mut first)?;
    first[0] ^= 0x40;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&first)?;
    file.sync_all()?;
    assert!(matches!(
        read(&f.blob, &prepared),
        Err(Error::Corruption(_))
    ));
    let locator_key = key(b'l', DatasetId(7), &entry.handle.to_be_bytes());
    let mut value = f.store.get(&locator_key)?.unwrap().as_ref().to_vec();
    value[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    f.store.transaction(|tx| tx.put(&locator_key, &value))?;
    assert!(matches!(
        read(&f.blob, &prepared),
        Err(Error::Corruption(_))
    ));
    assert!(f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes);
    Ok(())
}

#[test]
fn corrupt_hash_index_cannot_silently_reuse_another_handle() -> Result<()> {
    let f = Fixture::new()?;
    let prepared = receipt(&f.blob, 1, b"original")?;
    let index_key = key(b'i', DatasetId(7), &prepared.content_hash.0);
    f.store
        .transaction(|tx| tx.put(&index_key, &u64::MAX.to_be_bytes()))?;
    assert!(matches!(
        f.blob.encode_small(DatasetId(7), b"original"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(read(&f.blob, &prepared)?, b"original");
    Ok(())
}

#[test]
fn atomic_data_and_metadata_flush_failure_reopens_only_the_old_root() -> Result<()> {
    let f = Fixture::new()?;
    let old = receipt(&f.blob, 1, b"old")?;
    f.blob.apply_decision(&commit(&old))?;
    let encoded = f.blob.encode_small(DatasetId(7), b"new")?;
    let mut tx = f.store.begin_write()?;
    let attempted = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
    tx.put(b"\x01namespace/new", b"new")?;
    tx.inject_fault(Some(FaultInjection {
        event: 1,
        action: FaultAction::FailBefore,
    }))?;
    assert!(tx.commit().is_err());
    assert!(f.store.is_fenced());
    drop(encoded);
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
    assert_eq!(read(&blob, &old)?, b"old");
    assert!(store.get(b"\x01namespace/new")?.is_none());
    assert!(matches!(read(&blob, &attempted), Err(Error::NotFound)));
    drop(_directory);
    Ok(())
}

struct Zeros {
    remaining: usize,
}
impl Read for Zeros {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let count = b.len().min(self.remaining);
        b[..count].fill(0);
        self.remaining -= count;
        Ok(count)
    }
}
#[test]
fn aborted_manifest_cleanup_is_bounded_and_shared_chunks_remain_readable() -> Result<()> {
    let f = Fixture::new()?;
    let first = f.blob.prepare(
        DatasetId(7),
        OperationId(1),
        &mut Zeros {
            remaining: 20 * 1024 * 1024,
        },
    )?;
    let second = f.blob.prepare(
        DatasetId(7),
        OperationId(2),
        &mut Zeros {
            remaining: 20 * 1024 * 1024,
        },
    )?;
    let indexed = f.blob.stats()?.unique_chunks;
    f.blob.apply_decision(&abort(1))?;
    assert!(matches!(read(&f.blob, &first), Err(Error::NotFound)));
    let cleanup = f.blob.cleanup_aborted(DatasetId(7), OperationId(1), 16)?;
    assert!(cleanup.removed_blocks <= 16);
    assert!(!cleanup.more);
    let mut output = Vec::new();
    f.blob.read_range(&second, 0, 65536, &mut output)?;
    assert_eq!(output, vec![0; 65536]);
    assert_eq!(f.blob.stats()?.unique_chunks, indexed);
    assert!(matches!(
        f.blob.cleanup_aborted(DatasetId(7), OperationId(2), 16),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn payload_reachability_and_locator_relocation_hook_are_typed_and_bounded() -> Result<()> {
    let f = Fixture::new()?;
    let prepared = receipt(&f.blob, 1, b"relocation")?;
    let mut addresses = Vec::new();
    f.blob.visit_receipt(&prepared, |location| {
        addresses.push((location.address, location.stored_bytes));
        Ok(())
    })?;
    assert_eq!(addresses.len(), 1);
    let mut export = f.store.export(Some(pool::blob::PREFIX))?;
    let mut locators = 0;
    while let Some(row) = export.next_row()? {
        if !row.key().starts_with(pool::blob::PREFIX) {
            break;
        }
        if let Some((address, length)) = NativeBlob::payload_reference(row.key(), row.value())? {
            assert_eq!((address, length as u32), addresses[0]);
            let unchanged = NativeBlob::relocate_locator_record(row.key(), row.value(), address)?;
            assert_eq!(unchanged, row.value());
            locators += 1;
        }
    }
    assert_eq!(locators, 1);
    Ok(())
}

#[test]
fn small_range_does_not_read_or_decode_corrupted_unrelated_chunks() -> Result<()> {
    let f = Fixture::new()?;
    let data: Vec<u8> = (0..3 * blob::chunking::MAX_BYTES + 17)
        .map(|n| (n % 251) as u8)
        .collect();
    let prepared = receipt(&f.blob, 1, &data)?;
    let mut cursor = f.blob.manifest(&prepared)?;
    let first = cursor.next_chunk()?.unwrap();
    let location = cursor.locator(first.handle)?;
    drop(cursor);
    let mut file = OpenOptions::new().read(true).write(true).open(&f.path)?;
    let at = volume::format::physical(location.address)?;
    file.seek(SeekFrom::Start(at))?;
    let mut byte = [0];
    file.read_exact(&mut byte)?;
    byte[0] ^= 0x20;
    file.seek(SeekFrom::Start(at))?;
    file.write_all(&byte)?;
    file.sync_all()?;
    let mut output = Vec::new();
    f.blob
        .read_range(&prepared, data.len() as u64 - 1, 1, &mut output)?;
    assert_eq!(output, [data[data.len() - 1]]);
    assert!(matches!(
        read(&f.blob, &prepared),
        Err(Error::Corruption(_))
    ));
    Ok(())
}
