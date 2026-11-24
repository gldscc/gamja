use crate::native_blob_support::*;
use contracts::BlobPort;
use model::{DatasetId, Error, OperationId, Result};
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
fn payload_corruption_bounds_hash_index_range_isolation_and_cleanup_hooks() -> Result<()> {
    // 1. Payload corruption, malformed locator bounds, unrelated range isolation, and hash index
    //    corruption all fail closed without large allocations.
    {
        let f = Fixture::new()?;
        let data: Vec<u8> = (0..3 * blob::chunking::MAX_BYTES + 17)
            .map(|n| (n % 251) as u8)
            .collect();
        let prepared = receipt(&f.blob, 1, &data)?;
        let mut cursor = f.blob.manifest(&prepared)?;
        let entry = cursor.next_chunk()?.unwrap();
        let location = cursor.locator(entry.handle)?;
        drop(cursor);

        // Corrupt the first chunk on disk: reading the last byte still succeeds, full read fails.
        let mut file = OpenOptions::new().read(true).write(true).open(&f.path)?;
        let offset = volume::format::physical(location.address)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut first = [0];
        file.read_exact(&mut first)?;
        first[0] ^= 0x40;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&first)?;
        file.sync_all()?;
        let mut tail = Vec::new();
        f.blob
            .read_range(&prepared, data.len() as u64 - 1, 1, &mut tail)?;
        assert_eq!(tail, [data[data.len() - 1]]);
        assert!(matches!(
            read(&f.blob, &prepared),
            Err(Error::Corruption(_))
        ));

        // Malformed locator stored_bytes fails closed without huge allocation.
        let locator_key = key(b'l', DatasetId(7), &entry.handle.to_be_bytes());
        let mut value = f.store.get(&locator_key)?.unwrap().as_ref().to_vec();
        value[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        f.store.transaction(|tx| tx.put(&locator_key, &value))?;
        assert!(matches!(
            read(&f.blob, &prepared),
            Err(Error::Corruption(_))
        ));
        assert!(f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes);

        // Corrupt hash index cannot silently reuse another handle while intact receipt remains readable.
        let intact = receipt(&f.blob, 2, b"original")?;
        let index_key = key(b'i', DatasetId(7), &intact.content_hash.0);
        f.store
            .transaction(|tx| tx.put(&index_key, &u64::MAX.to_be_bytes()))?;
        assert!(matches!(
            f.blob.encode_small(DatasetId(7), b"original"),
            Err(Error::Corruption(_))
        ));
        assert_eq!(read(&f.blob, &intact)?, b"original");
    }

    // 2. Aborted manifest cleanup is bounded while preserving shared chunks, and reachability +
    //    locator relocation hooks are typed and bounded.
    {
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
        assert!(cleanup.removed_blocks <= 16 && !cleanup.more);
        let mut output = Vec::new();
        f.blob.read_range(&second, 0, 65536, &mut output)?;
        assert_eq!(output, vec![0; 65536]);
        assert_eq!(f.blob.stats()?.unique_chunks, indexed);
        assert!(matches!(
            f.blob.cleanup_aborted(DatasetId(7), OperationId(2), 16),
            Err(Error::Conflict(_))
        ));

        let single = receipt(&f.blob, 3, b"relocation")?;
        let mut addresses = Vec::new();
        f.blob.visit_receipt(&single, |loc| {
            addresses.push((loc.address, loc.stored_bytes));
            Ok(())
        })?;
        assert_eq!(addresses.len(), 1);
        let mut export = f.store.export(Some(pool::blob::PREFIX))?;
        let mut matched = 0;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(pool::blob::PREFIX) {
                break;
            }
            if let Some((address, length)) = NativeBlob::payload_reference(row.key(), row.value())?
                && (address, length as u32) == addresses[0]
            {
                let unchanged =
                    NativeBlob::relocate_locator_record(row.key(), row.value(), address)?;
                assert_eq!(unchanged, row.value());
                matched += 1;
            }
        }
        assert_eq!(matched, 1);
    }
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
    drop((blob, store));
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
