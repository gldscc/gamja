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
    {
        let f = Fixture::new()?;
        let data: Vec<u8> = (0..3 * model::cdc::MAX_BYTES + 17)
            .map(|n| (n % 251) as u8)
            .collect();
        let prepared = receipt(&f.blob, 1, &data)?;
        let mut ptrs = Vec::new();
        f.blob.visit_receipt(&prepared, |ptr| {
            ptrs.push(ptr);
            Ok(())
        })?;
        let first_ptr = ptrs[0];
        let mut slab_root = f.path.as_os_str().to_os_string();
        slab_root.push(".slab");
        let replica_hex = model::hex::encode(&f.store.id());
        let shard_path = std::path::PathBuf::from(slab_root).join(format!(
            "{replica_hex}/slab-{:016x}-00.slab",
            first_ptr.slab_id.0
        ));

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&shard_path)?;
        let mut prefix_len_buf = [0u8; 4];
        file.read_exact(&mut prefix_len_buf)?;
        let seg_len = u64::from(u32::from_be_bytes(prefix_len_buf));
        file.seek(SeekFrom::Start(4 + seg_len))?;
        file.read_exact(&mut prefix_len_buf)?;
        let stripe_len = u64::from(u32::from_be_bytes(prefix_len_buf));
        let header_len = 8 + seg_len + stripe_len;
        let offset = header_len + u64::from(first_ptr.byte_offset);
        let mut first = [0];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut first)?;
        first[0] ^= 0x40;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&first)?;
        file.sync_all()?;

        let mut tail = Vec::new();
        f.blob
            .read_range(&prepared, data.len() as u64 - 1, 1, &mut tail)?;
        assert!(
            tail == [data[data.len() - 1]]
                && matches!(read(&f.blob, &prepared), Err(Error::Corruption(_)))
        );

        let mut suffix = Vec::with_capacity(24);
        suffix.extend_from_slice(&prepared.operation_id.0.to_be_bytes());
        suffix.extend_from_slice(&0u64.to_be_bytes());
        let manifest_key = key(b'm', DatasetId(7), &suffix);
        let mut value = f.store.get(&manifest_key)?.unwrap().as_ref().to_vec();
        let corrupt_idx = value.len() - 4;
        value[corrupt_idx] ^= 0xFF;
        f.store.transaction(|tx| tx.put(&manifest_key, &value))?;
        assert!(
            matches!(read(&f.blob, &prepared), Err(Error::Corruption(_)))
                && f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes
        );

        let intact = receipt(&f.blob, 2, b"original")?;
        assert_eq!(read(&f.blob, &intact)?, b"original");
    }

    {
        let f = Fixture::new()?;
        let (first, second) = (
            f.blob.prepare(
                DatasetId(7),
                OperationId(1),
                &mut Zeros {
                    remaining: 20 << 20,
                },
            )?,
            f.blob.prepare(
                DatasetId(7),
                OperationId(2),
                &mut Zeros {
                    remaining: 20 << 20,
                },
            )?,
        );
        let indexed = f.blob.stats()?.unique_chunks;
        f.blob.apply_decision(&abort(1))?;
        assert!(matches!(read(&f.blob, &first), Err(Error::NotFound)));
        let cleanup = f.blob.cleanup_aborted(DatasetId(7), OperationId(1), 16)?;
        assert!(cleanup.removed_blocks <= 16 && !cleanup.more);
        let mut output = Vec::new();
        f.blob.read_range(&second, 0, 65536, &mut output)?;
        assert!(output == vec![0; 65536] && f.blob.stats()?.unique_chunks == indexed);
        assert!(matches!(
            f.blob.cleanup_aborted(DatasetId(7), OperationId(2), 16),
            Err(Error::Conflict(_))
        ));

        let single = receipt(&f.blob, 3, b"relocation")?;
        let mut ptrs = Vec::new();
        f.blob.visit_receipt(&single, |ptr| {
            ptrs.push(ptr);
            Ok(())
        })?;
        assert_eq!(ptrs.len(), 1);
        assert_eq!(ptrs[0].raw_len as usize, b"relocation".len());
        let mut export = f.store.export(Some(pool::blob::PREFIX))?;
        let mut manifest_rows = 0;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(pool::blob::PREFIX) {
                break;
            }
            if row.key().starts_with(b"\x80pool/blob/v1/m") {
                assert!(NativeBlob::payload_reference(row.key(), row.value())?.is_none());
                manifest_rows += 1;
            }
        }
        assert!(manifest_rows >= 1);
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
    assert!(tx.commit().is_err() && f.store.is_fenced());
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
    let blob = super::native_blob_support::open_test_blob(store.clone(), &path)?;
    assert!(
        read(&blob, &old)? == b"old"
            && store.get(b"\x01namespace/new")?.is_none()
            && matches!(read(&blob, &attempted), Err(Error::NotFound))
    );
    drop(_directory);
    Ok(())
}
