mod native_blob_support;
use contracts::BlobPort;
use model::{DatasetId, Error, OperationId, Result};
use native_blob_support::*;

#[test]
fn encoded_receipt_hash_covers_empty_single_and_multiple_cdc_chunks() -> Result<()> {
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
        let expected = model::ChunkId::from_bytes(&bytes);
        assert_eq!(encoded.content_hash(), expected);
        let mut tx = f.store.begin_write()?;
        let receipt = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
        tx.commit()?;
        assert_eq!(receipt.content_hash, expected);
        assert_eq!(read(&f.blob, &receipt)?, bytes);
    }
    Ok(())
}

#[test]
fn encoded_data_and_namespace_publish_in_one_root_and_rollback_together() -> Result<()> {
    let f = Fixture::new()?;
    let encoded = f.blob.encode_small(DatasetId(7), b"atomic data")?;
    let rejected = {
        let mut tx = f.store.begin_write()?;
        let receipt = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
        tx.put(b"\x01namespace/file", b"visible")?;
        receipt
    };
    assert!(f.store.get(b"\x01namespace/file")?.is_none());
    assert!(matches!(read(&f.blob, &rejected), Err(Error::NotFound)));
    let mut tx = f.store.begin_write()?;
    let receipt = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
    tx.put(b"\x01namespace/file", b"visible")?;
    tx.commit()?;
    assert_eq!(receipt.operation_id, rejected.operation_id);
    assert_ne!(receipt.operation_id.0 >> 127, 0);
    assert_eq!(read(&f.blob, &receipt)?, b"atomic data");
    assert_eq!(
        f.store.get(b"\x01namespace/file")?.unwrap().as_ref(),
        b"visible"
    );
    f.blob.apply_decision(&commit(&receipt))?;
    assert!(matches!(
        f.blob.apply_decision(&abort(receipt.operation_id.0)),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn multiple_encoded_blocks_append_payloads_before_any_metadata_pages() -> Result<()> {
    let f = Fixture::new()?;
    let first = f.blob.encode_small(DatasetId(7), &[1; 512])?;
    let second = f.blob.encode_small(DatasetId(7), &[2; 512])?;
    let mut tx = f.store.begin_write()?;
    let receipts = f
        .blob
        .prepare_many_encoded_in(&mut tx, &[&first, &second])?;
    tx.put(b"\x01inode/extents", b"both")?;
    tx.commit()?;
    let mut a = f.blob.manifest(&receipts[0])?;
    let mut b = f.blob.manifest(&receipts[1])?;
    let ca = a.next_chunk()?.unwrap();
    let cb = b.next_chunk()?.unwrap();
    let la = a.locator(ca.handle)?;
    let lb = b.locator(cb.handle)?;
    assert_eq!(la.address.device, lb.address.device);
    assert_eq!(la.address.segment, lb.address.segment);
    assert_eq!(la.address.offset + la.stored_bytes, lb.address.offset);
    assert_eq!(read(&f.blob, &receipts[0])?, vec![1; 512]);
    assert_eq!(read(&f.blob, &receipts[1])?, vec![2; 512]);
    Ok(())
}

#[test]
fn internal_ids_skip_explicit_operation_collisions_and_cross_pool_transactions_fail() -> Result<()>
{
    let f = Fixture::new()?;
    let explicit = receipt(&f.blob, (1u128 << 127) | 1, b"explicit")?;
    let encoded = f.blob.encode_small(DatasetId(7), b"internal")?;
    let mut tx = f.store.begin_write()?;
    let internal = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
    tx.commit()?;
    assert_ne!(explicit.operation_id, internal.operation_id);
    assert_eq!(internal.operation_id, OperationId((1u128 << 127) | 2));
    assert_eq!(read(&f.blob, &explicit)?, b"explicit");
    let other = Fixture::new()?;
    let mut tx = other.store.begin_write()?;
    assert!(matches!(
        f.blob.prepare_encoded_in(&mut tx, &encoded),
        Err(Error::InvalidArgument(_))
    ));
    tx.abort()?;
    Ok(())
}

#[test]
fn small_encoded_buffers_hold_global_reservations_until_drop() -> Result<()> {
    let f = Fixture::new()?;
    let baseline = f.store.budget_stats().used_bytes;
    let encoded = f.blob.encode_small(DatasetId(7), &vec![3; 65536])?;
    assert_eq!(encoded.logical_bytes(), 65536);
    assert!(f.store.budget_stats().used_bytes > baseline);
    let retained = f.store.budget_stats().used_bytes;
    drop(encoded);
    assert!(f.store.budget_stats().used_bytes < retained);
    assert!(f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes);
    Ok(())
}
