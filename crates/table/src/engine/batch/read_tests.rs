use super::visit_sorted_batch_values;
use crate::test_support::temp_store;
use model::{Error, Result};
use std::time::Duration;
use volume::{
    KvOp,
    tree::{WISK_KEY_INLINE_MAX_BYTES, is_inline_point_overflow},
};

#[test]
fn sorted_reads_resume_after_overflow_and_skip_missing_keys() -> Result<()> {
    let (_dir, store) = temp_store("mixed.img", 32 << 20)?;
    let inline = [1; WISK_KEY_INLINE_MAX_BYTES];
    let overflow = [2; WISK_KEY_INLINE_MAX_BYTES + 1];
    store.commit_kv_ops(
        &[
            KvOp::Put(b"a", &overflow),
            KvOp::Put(b"b", &inline),
            KvOp::Put(b"d", &overflow),
        ],
        Duration::from_secs(5),
    )?;
    store.flush_delta_overlay()?;
    let snap = store.snapshot()?;
    let mut seen = Vec::new();
    visit_sorted_batch_values(&snap, &[b"a", b"b", b"c", b"d"], |idx, raw| {
        seen.push((idx, raw.to_vec()));
        Ok(())
    })?;
    assert_eq!(
        seen,
        [
            (0, overflow.to_vec()),
            (1, inline.to_vec()),
            (3, overflow.to_vec())
        ]
    );
    assert!(!is_inline_point_overflow(&Error::corruption(
        "damaged leaf"
    )));
    Ok(())
}

#[test]
fn callback_returning_the_storage_error_is_never_retried() -> Result<()> {
    let (_dir, store) = temp_store("callback.img", 32 << 20)?;
    let overflow = [3; WISK_KEY_INLINE_MAX_BYTES + 1];
    store.commit_kv_ops(
        &[KvOp::Put(b"a", b"inline"), KvOp::Put(b"b", &overflow)],
        Duration::from_secs(5),
    )?;
    store.flush_delta_overlay()?;
    let snap = store.snapshot()?;
    let mut calls = 0;
    let error = visit_sorted_batch_values(&snap, &[b"a", b"b"], |idx, _| {
        calls += 1;
        assert_eq!(idx, 0);
        snap.visit_inline_sorted(&[b"b"], |_, _| panic!("expected storage overflow"))
    })
    .unwrap_err();
    assert!(is_inline_point_overflow(&error));
    assert_eq!(calls, 1);
    Ok(())
}
