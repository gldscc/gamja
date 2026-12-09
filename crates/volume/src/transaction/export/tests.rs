use super::*;
use crate::{
    DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Limits, PAGE_BYTES, test_support::create_store,
    transaction::delta_overlay::take_forward_visits,
};

#[test]
fn tombstone_only_export_visits_each_overlay_key_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "export.img", 32 << 20, Limits::default());
    let visible = 0..16u8;
    let deleted = 64..160u8;
    store.transaction(|tx| {
        for key in visible.clone().chain(deleted.clone()) {
            tx.put(&[key], b"base")?;
        }
        Ok(())
    })?;
    let deleted_keys: Vec<_> = deleted.clone().map(|key| [key]).collect();
    let ops: Vec<_> = deleted_keys.iter().map(|key| KvOp::Delete(key)).collect();
    store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    assert_eq!(store.overlay_pending_ops(), deleted.len());

    take_forward_visits();
    let mut export = store.export(None)?;
    for key in visible {
        let row = export.next_row()?.unwrap();
        assert_eq!((row.key(), row.value()), (&[key][..], b"base".as_slice()));
    }
    assert!(export.next_row()?.is_none());
    assert!(export.next_row()?.is_none());
    assert_eq!(take_forward_visits(), deleted.len());
    Ok(())
}

#[test]
fn mixed_export_resumes_exclusively_and_keeps_newest_overlay_entries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "export.img", 32 << 20, Limits::default());
    store.transaction(|tx| {
        tx.put(&[0], b"excluded base")?;
        tx.put(&[33], b"deleted base")?;
        tx.put(&[64], b"interleaved base")?;
        tx.put(&[255], b"last base")
    })?;
    // Freeze a full run, then shadow two of its entries in the newer hot tier.
    let keys: Vec<_> = (0..128u8).step_by(2).map(|key| [key + 1]).collect();
    let ops: Vec<_> = keys
        .iter()
        .map(|key| KvOp::Put(key, b"old overlay"))
        .collect();
    store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    store.commit_kv_ops(
        &[KvOp::Delete(&[33]), KvOp::Put(&[65], b"new overlay")],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    let snapshot = store.snapshot()?;
    take_forward_visits();
    let mut export = Export::from_snapshot(&snapshot, Some(&[1]))?;
    for key in 2..=255u8 {
        let expected = match key {
            33 => continue,
            64 => b"interleaved base".as_slice(),
            65 => b"new overlay",
            255 => b"last base",
            3..128 if key % 2 == 1 => b"old overlay",
            _ => continue,
        };
        let row = export.next_row()?.unwrap();
        assert_eq!((row.key(), row.value()), (&[key][..], expected));
    }
    assert!(export.next_row()?.is_none());
    assert_eq!(take_forward_visits(), keys.len() - 1);
    Ok(())
}

#[test]
fn overlay_export_retries_the_same_row_after_reservation_failure() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_result_bytes: 1024,
        ..Limits::default()
    };
    let store = create_store(dir.path(), "export.img", 32 << 20, limits);
    store.commit_kv_ops(
        &[KvOp::Put(b"a", &[0; PAGE_BYTES]), KvOp::Put(b"b", b"next")],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let mut export = store.export(None)?;
    for _ in 0..2 {
        assert!(matches!(
            export.next_row(),
            Err(Error::ResourceExhausted(_))
        ));
    }
    let mut resumed = store.export(Some(b"a"))?;
    assert_eq!(resumed.next_row()?.unwrap().key(), b"b");
    assert!(resumed.next_row()?.is_none());
    Ok(())
}
