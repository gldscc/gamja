//! Deterministic regression tests for table split durability invariants (Issue #612):
//! - B4: Tombstone-safe cutover (deletes during warm copy never resurrect on target).
//! - B5: Conditional owner-token fencing (stale unfence / wrong token rejected fail-closed).
//! - P2: Multi-batch purge write-budget continuation (zero skipped suffix keys).

use super::{del, full_schema, get, make_item, open_store, put, scan_req, tkey};
use crate::{engine::TableEngine, keys};
use contracts::table::{
    AttributeValue, KeyScalar, QuantizationKind, SplitPurgeReq, SplitSealReq, TableId, TablePort,
    TableScanPort,
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

fn put_tagged(engine: &TableEngine, tid: TableId, pk: &str, sk: i64, tag: &str) -> Result<()> {
    let mut item = make_item(
        pk,
        sk,
        sk,
        tag,
        "title",
        None,
        Some(vec![1.0, 0.0, 0.0, 0.0]),
    );
    item.insert("tag".into(), AttributeValue::S(tag.into()));
    put(engine, tid, item)
}

#[test]
fn split_delete_during_warm_copy_never_resurrects() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = TableEngine::new_for_test(open_store(&dir.path().join("src.img")));
    let dst = TableEngine::new_for_test(open_store(&dir.path().join("dst.img")));
    let tid = TableId(6121);
    let schema = full_schema(tid, "b4-no-resurrect", QuantizationKind::Float32, 4, 4);
    src.create_table(&schema)?;

    for i in 0..10 {
        put_tagged(&src, tid, &format!("pk-{i:02}"), i, &format!("v1-{i:02}"))?;
    }
    let split_med = src.find_median_split_key(tid, &[], None)?.unwrap();

    // 1. Warm copy upper half [split_med, None) while source is live.
    let (warm_page, warm_next) =
        src.export_range_snapshot_page(tid, &split_med, None, None, 4 * 1024 * 1024)?;
    assert!(warm_next.is_none());
    dst.import_range_snapshot(&warm_page)?;
    assert_eq!(dst.scan(&scan_req(tid, 32))?.items.len(), 5);

    // 2. Concurrent mutations on source BEFORE fencing:
    //    - delete pk-06 and pk-09 (including the tail key!)
    //    - update pk-07
    //    - insert pk-10
    del(&src, tid, tkey("pk-06", Some(6)))?;
    del(&src, tid, tkey("pk-09", Some(9)))?;
    put_tagged(&src, tid, "pk-07", 7, "v2-updated")?;
    put_tagged(&src, tid, "pk-10", 10, "v1-new")?;

    // 3. Fence source to lower half [ "", split_med ) with conditional owner token.
    src.seal_split_range(&SplitSealReq::conditional(
        tid,
        vec![],
        Some(split_med.clone()),
        0,
        101,
    ))?;

    // 4. Post-fence authoritative catch-up stream to target.
    let mut cursor = None;
    loop {
        let (page, next) = src.export_range_snapshot_page(
            tid,
            &split_med,
            None,
            cursor.as_deref(),
            4 * 1024 * 1024,
        )?;
        dst.import_range_snapshot(&page)?;
        match next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }

    // Deleted rows MUST NOT resurrect on target.
    assert!(get(&dst, tid, tkey("pk-06", Some(6)), false)?.is_none());
    assert!(get(&dst, tid, tkey("pk-09", Some(9)), false)?.is_none());
    // Updated and newly inserted rows MUST be present.
    assert_eq!(
        get(&dst, tid, tkey("pk-07", Some(7)), false)?
            .unwrap()
            .get("tag"),
        Some(&AttributeValue::S("v2-updated".into()))
    );
    assert!(get(&dst, tid, tkey("pk-10", Some(10)), false)?.is_some());
    let dst_pks: BTreeSet<String> = dst
        .scan(&scan_req(tid, 32))?
        .items
        .into_iter()
        .filter_map(|it| match it.get("pk") {
            Some(AttributeValue::S(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        dst_pks,
        ["pk-05", "pk-07", "pk-08", "pk-10"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    // Edge case: deleting ALL upper-half rows before cutover must wipe target completely.
    let src2 = TableEngine::new_for_test(open_store(&dir.path().join("src2.img")));
    let dst2 = TableEngine::new_for_test(open_store(&dir.path().join("dst2.img")));
    src2.create_table(&schema)?;
    for i in 0..6 {
        put_tagged(&src2, tid, &format!("pk-{i:02}"), i, "v1")?;
    }
    let med2 = src2.find_median_split_key(tid, &[], None)?.unwrap();
    let (p, _) = src2.export_range_snapshot_page(tid, &med2, None, None, 4 * 1024 * 1024)?;
    dst2.import_range_snapshot(&p)?;
    assert_eq!(dst2.scan(&scan_req(tid, 16))?.items.len(), 3);
    for i in 3..6 {
        del(&src2, tid, tkey(&format!("pk-{i:02}"), Some(i)))?;
    }
    let (empty_final, next) =
        src2.export_range_snapshot_page(tid, &med2, None, None, 4 * 1024 * 1024)?;
    assert!(next.is_none());
    dst2.import_range_snapshot(&empty_final)?;
    assert_eq!(dst2.scan(&scan_req(tid, 16))?.items.len(), 0);
    assert_eq!(dst2.table_metrics(tid)?.item_count, 0);
    Ok(())
}

#[test]
fn split_conditional_owner_token_fence_prevents_stale_unfence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let eng = TableEngine::new_for_test(open_store(&dir.path().join("fence.img")));
    let tid = TableId(6122);
    eng.create_table(&full_schema(
        tid,
        "b5-fence",
        QuantizationKind::Float32,
        4,
        4,
    ))?;
    let split = KeyScalar::String("m".into()).encode_order_key()?;

    // Conditional fence from unowned (0) -> op token 42.
    let ep = eng.seal_split_range(&SplitSealReq::conditional(
        tid,
        vec![],
        Some(split.clone()),
        0,
        42,
    ))?;
    assert_eq!(ep, 2);
    assert_eq!(eng.split_state(tid)?.owner_token, 42);

    // Idempotent retry with same token & range succeeds without advancing epoch.
    assert_eq!(
        eng.seal_split_range(&SplitSealReq::conditional(
            tid,
            vec![],
            Some(split.clone()),
            0,
            42,
        ))?,
        2
    );

    // Wrong owner token (99) cannot unfence or overwrite.
    assert!(matches!(
        eng.seal_split_range(&SplitSealReq::conditional(tid, vec![], None, 99, 0)),
        Err(Error::Conflict(_))
    ));

    // Post-flip finalization clears owner_token -> 0 while keeping [ "", split ).
    eng.seal_split_range(&SplitSealReq::conditional(
        tid,
        vec![],
        Some(split.clone()),
        42,
        0,
    ))?;
    assert_eq!(eng.split_state(tid)?.owner_token, 0);

    // Stale delayed unfence for token 42 MUST FAIL CLOSED (never reopen [split, None)!).
    assert!(matches!(
        eng.seal_split_range(&SplitSealReq::conditional(tid, vec![], None, 42, 0)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(eng.split_state(tid)?.end_pk, Some(split));
    Ok(())
}

#[test]
fn split_purge_write_budget_continuation_drains_full_suffix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    // Small operation limit forces `max_ops = 16` and `max_batch_rows = 3` so a single purge
    // transaction hits the write budget mid-batch and MUST return a continuation cursor.
    let limits = Limits {
        max_write_operations: 36,
        ..Default::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("budget.img"), 16 << 20)?,
        limits,
    )?);
    let eng = TableEngine::new_for_test(Arc::clone(&store));
    let tid = TableId(6123);
    eng.create_table(&full_schema(
        tid,
        "p2-purge-budget",
        QuantizationKind::Float32,
        4,
        4,
    ))?;

    for i in 0..24 {
        put_tagged(&eng, tid, &format!("pk-{i:02}"), i, "payload")?;
    }
    let split_med = KeyScalar::String("pk-12".into()).encode_order_key()?;
    eng.seal_split_range(&SplitSealReq::unconditional(
        tid,
        vec![],
        Some(split_med.clone()),
    ))?;

    let mut pages = 0usize;
    let mut total_purged = 0u64;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = eng.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: tid,
            keep_start_pk: vec![],
            keep_end_pk: Some(split_med.clone()),
            after_row_key: cursor,
            op_id: 0,
        })?;
        pages += 1;
        total_purged += page.purged;
        if page.complete {
            assert!(page.next_cursor.is_none());
            break;
        }
        assert!(
            page.next_cursor.is_some(),
            "incomplete purge page must return continuation cursor"
        );
        cursor = page.next_cursor;
    }

    assert!(
        pages >= 4,
        "expected multi-batch purge pagination under tight write budget, got {pages}"
    );
    assert_eq!(total_purged, 12);
    assert_eq!(eng.scan(&scan_req(tid, 64))?.items.len(), 12);
    assert_eq!(eng.table_metrics(tid)?.item_count, 12);

    // Exact zero-residual proof: zero out-of-range row keys remain in raw volume::Store.
    let snap = store.snapshot()?;
    let row_pfx = keys::row_prefix(tid)?;
    let raw_rows = snap.scan_prefix(&row_pfx, None, 100)?;
    assert_eq!(raw_rows.entries.len(), 12);
    for (k, _) in &raw_rows.entries {
        let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(tid, k)?;
        assert!(pk_ord < split_med.as_slice());
    }
    let _ = BTreeMap::<String, AttributeValue>::new();
    Ok(())
}

#[test]
fn split_retired_op_watermark_blocks_delayed_first_seal_and_stale_target_import_purge() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let src_path = dir.path().join("src-watermark.img");
    let dst_path = dir.path().join("dst-watermark.img");
    let src = TableEngine::new_for_test(open_store(&src_path));
    let dst = TableEngine::new_for_test(open_store(&dst_path));
    let tid = TableId(6124);
    let schema = full_schema(tid, "watermark-guard", QuantizationKind::Float32, 4, 4);
    src.create_table(&schema)?;
    dst.create_table(&schema)?;

    for k in ["a", "b", "n", "z"] {
        put_tagged(&src, tid, k, 1, "v1")?;
    }
    let m = KeyScalar::String("m".into()).encode_order_key()?;
    let s = KeyScalar::String("s".into()).encode_order_key()?;

    // Finding 1: Abort/retire op 10 on unfenced source MUST persist retired_op_watermark = 10.
    src.seal_split_range(&SplitSealReq::conditional(tid, vec![], None, 10, 0).with_op_id(10))?;
    let state = src.split_state(tid)?;
    assert_eq!(state.owner_token, 0);
    assert_eq!(state.retired_op_watermark, 10);

    // Delayed first source seal from former leader for op 10 MUST be rejected fail-closed.
    assert!(matches!(
        src.seal_split_range(
            &SplitSealReq::conditional(tid, vec![], Some(m.clone()), 0, 10).with_op_id(10)
        ),
        Err(Error::Conflict(_))
    ));
    assert_eq!(src.split_state(tid)?.end_pk, None);

    // Survives restart: reopen source and verify delayed op 10 seal is STILL rejected.
    drop(src);
    let src = TableEngine::new_for_test(open_store(&src_path));
    assert_eq!(src.split_state(tid)?.retired_op_watermark, 10);
    assert!(matches!(
        src.seal_split_range(
            &SplitSealReq::conditional(tid, vec![], Some(m.clone()), 0, 10).with_op_id(10)
        ),
        Err(Error::Conflict(_))
    ));

    // Newer op 20 (> 10) CAN acquire source fence and stream snapshot to target.
    src.seal_split_range(
        &SplitSealReq::conditional(tid, vec![], Some(m.clone()), 0, 20).with_op_id(20),
    )?;
    let (page, next) = src.export_range_snapshot_page(tid, &m, None, None, 4 * 1024 * 1024)?;
    assert!(next.is_none());
    assert_eq!(dst.import_range_snapshot_for_op(&page, 20)?, 2);
    dst.seal_split_range(&SplitSealReq::target_seal(tid, m.clone(), None, 20))?;
    assert_eq!(dst.split_state(tid)?.retired_op_watermark, 20);

    // Subsequent split op 30 starts on old target `dst` -> acquires owner_token = 30 on [m, s).
    dst.seal_split_range(
        &SplitSealReq::conditional(tid, m.clone(), Some(s.clone()), 0, 30).with_op_id(30),
    )?;
    assert_eq!(dst.split_state(tid)?.owner_token, 30);

    // Finding 2: Delayed op 20 target seal, snapshot import, and purge MUST ALL fail closed!
    assert!(matches!(
        dst.seal_split_range(&SplitSealReq::target_seal(tid, m.clone(), None, 20)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(dst.split_state(tid)?.owner_token, 30);
    assert_eq!(dst.split_state(tid)?.end_pk, Some(s.clone()));

    assert!(matches!(
        dst.import_range_snapshot_for_op(&page, 20),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        dst.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: tid,
            keep_start_pk: m.clone(),
            keep_end_pk: None,
            after_row_key: None,
            op_id: 20,
        }),
        Err(Error::Conflict(_))
    ));
    // Active op 20 purge on `src` succeeds, then post-purge release retires op 20 on `src`.
    let p = src.purge_fenced_out_split_range(&SplitPurgeReq {
        table_id: tid,
        keep_start_pk: vec![],
        keep_end_pk: Some(m.clone()),
        after_row_key: None,
        op_id: 20,
    })?;
    assert!(p.complete && p.purged == 2);
    src.seal_split_range(
        &SplitSealReq::conditional(tid, vec![], Some(m.clone()), 20, 0).with_op_id(20),
    )?;
    // Once op 20 is retired on `src` and op 40 starts, delayed op 20 purge MUST fail closed.
    src.seal_split_range(
        &SplitSealReq::conditional(
            tid,
            vec![],
            Some(KeyScalar::String("b".into()).encode_order_key()?),
            0,
            40,
        )
        .with_op_id(40),
    )?;
    assert!(matches!(
        src.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: tid,
            keep_start_pk: vec![],
            keep_end_pk: Some(m),
            after_row_key: None,
            op_id: 20,
        }),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn split_target_binding_blocks_delayed_aborted_page_before_replacement_seal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src_path = dir.path().join("src-target-bind.img");
    let dst_path = dir.path().join("dst-target-bind.img");
    let src = TableEngine::new_for_test(open_store(&src_path));
    let dst = TableEngine::new_for_test(open_store(&dst_path));
    let tid = TableId(6125);
    let schema = full_schema(tid, "target-bind-guard", QuantizationKind::Float32, 4, 4);
    src.create_table(&schema)?;
    dst.create_table(&schema)?;

    for k in ["a", "n", "z"] {
        put_tagged(&src, tid, k, 1, "v1")?;
    }
    let m = KeyScalar::String("m".into()).encode_order_key()?;

    // Op 10 exports a warm-copy page (contains n="v1", z="v1"; absent w) and binds target `dst`.
    let (op10_page, next) = src.export_range_snapshot_page(tid, &m, None, None, 4 * 1024 * 1024)?;
    assert!(next.is_none());
    assert_eq!(dst.import_range_snapshot_for_op(&op10_page, 10)?, 2);
    assert_eq!(dst.split_state(tid)?.owner_token, 10);

    // Op 10 aborts in Preparing on `src` only; `dst` is never contacted during abort.
    src.seal_split_range(&SplitSealReq::conditional(tid, vec![], None, 10, 0).with_op_id(10))?;
    assert_eq!(dst.split_state(tid)?.owner_token, 10);
    assert_eq!(dst.split_state(tid)?.retired_op_watermark, 0);

    // Source mutates before replacement op 20: update `n` -> "v2", insert `w` = "v2", delete `z`.
    put_tagged(&src, tid, "n", 1, "v2")?;
    put_tagged(&src, tid, "w", 1, "v2")?;
    del(&src, tid, tkey("z", Some(1)))?;

    // Replacement op 20 fences `src` and runs catch-up import on the same target `dst`,
    // superseding aborted op 10 and binding `dst` to op 20.
    src.seal_split_range(
        &SplitSealReq::conditional(tid, vec![], Some(m.clone()), 0, 20).with_op_id(20),
    )?;
    let (op20_page, next2) =
        src.export_range_snapshot_page(tid, &m, None, None, 4 * 1024 * 1024)?;
    assert!(next2.is_none());
    assert_eq!(dst.import_range_snapshot_for_op(&op20_page, 20)?, 2);
    let dst_state = dst.split_state(tid)?;
    assert_eq!(dst_state.owner_token, 20);
    assert_eq!(dst_state.retired_op_watermark, 10);

    // Delayed page from aborted op 10 arriving AFTER op 20 catch-up and BEFORE op 20 target seal
    // MUST fail closed and MUST NOT overwrite `n`, delete `w` via absence reconciliation, or
    // resurrect `z`.
    assert!(matches!(
        dst.import_range_snapshot_for_op(&op10_page, 10),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        dst.seal_split_range(&SplitSealReq::target_seal(tid, m.clone(), None, 10)),
        Err(Error::Conflict(_))
    ));
    // Guarded engine entry point rejects op_id == 0 fail-closed.
    assert!(matches!(
        dst.import_range_snapshot_for_op(&op10_page, 0),
        Err(Error::InvalidArgument(_))
    ));

    // Binding survives target restart before op 20 target seal.
    drop(dst);
    let dst = TableEngine::new_for_test(open_store(&dst_path));
    assert_eq!(dst.split_state(tid)?.owner_token, 20);
    assert!(matches!(
        dst.import_range_snapshot_for_op(&op10_page, 10),
        Err(Error::Conflict(_))
    ));

    // Replacement op 20 seals `dst` and publishes exact post-catch-up rows (`n="v2"`, `w="v2"`).
    dst.seal_split_range(&SplitSealReq::target_seal(tid, m, None, 20))?;
    let sealed = dst.split_state(tid)?;
    assert_eq!(sealed.owner_token, 0);
    assert_eq!(sealed.retired_op_watermark, 20);
    let rows = dst.scan(&scan_req(tid, 16))?.items;
    let by_pk: BTreeMap<String, String> = rows
        .into_iter()
        .map(|it| {
            let pk = match it.get("pk") {
                Some(AttributeValue::S(s)) => s.clone(),
                other => panic!("unexpected pk: {other:?}"),
            };
            let tag = match it.get("tag") {
                Some(AttributeValue::S(s)) => s.clone(),
                other => panic!("unexpected tag: {other:?}"),
            };
            (pk, tag)
        })
        .collect();
    assert_eq!(
        by_pk,
        BTreeMap::from([
            ("n".to_string(), "v2".to_string()),
            ("w".to_string(), "v2".to_string()),
        ])
    );
    Ok(())
}
