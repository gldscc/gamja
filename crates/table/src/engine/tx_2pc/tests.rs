use super::*;
use crate::{
    test_support::{get, put, simple_schema, temp_engine, tkey},
    workers::TtlReaper,
};
use contracts::table::{
    AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr, DeleteItemReq,
    Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort, TtlSpec, UpdateExpr,
    UpdateItemReq,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn sample_req(token: Option<&str>, count_val: &str, reverse_insert: bool) -> TransactWriteReq {
    let mut item = Item::new();
    if reverse_insert {
        item.insert("count".into(), AttributeValue::N(count_val.into()));
        item.insert("pk".into(), AttributeValue::S("user-1".into()));
    } else {
        item.insert("pk".into(), AttributeValue::S("user-1".into()));
        item.insert("count".into(), AttributeValue::N(count_val.into()));
    }
    let mut cond_vals = BTreeMap::new();
    cond_vals.insert(":min".into(), AttributeValue::N("0".into()));
    TransactWriteReq {
        client_request_token: token.map(str::to_owned),
        items: vec![
            TransactWriteAction::Put {
                table_id: TableId(7),
                item,
                condition: Some(ConditionExpr {
                    expression: "count >= :min".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: cond_vals,
                }),
            },
            TransactWriteAction::Delete {
                table_id: TableId(7),
                key: TableKey {
                    pk: KeyScalar::String("user-2".into()),
                    sk: None,
                },
                condition: None,
            },
        ],
    }
}

fn clocked_engine(
    filename: &str,
    initial_ms: u64,
    ttl_ms: u64,
) -> Result<(tempfile::TempDir, Arc<AtomicU64>, TableEngine)> {
    let (dir, _store, base) = temp_engine(filename)?;
    let clock = Arc::new(AtomicU64::new(initial_ms));
    let clock_ref = Arc::clone(&clock);
    let engine = base
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)))
        .with_2pc_lock_ttl_ms(ttl_ms);
    Ok((dir, clock, engine))
}

fn row(pk: &str, val: &str) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("val".into(), AttributeValue::S(val.into())),
    ])
}

fn set_val_update(val: &str) -> UpdateExpr {
    UpdateExpr {
        expression: "SET val = :v".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S(val.into()))]),
    }
}

fn assert_conflict(res: Result<impl std::fmt::Debug>, expected: TableConflict) {
    match res {
        Err(err) => assert_eq!(
            TableConflict::of(&err),
            Some(expected),
            "expected {expected:?}, got {err:?}"
        ),
        Ok(ok) => panic!("expected Err({expected:?}), got Ok({ok:?})"),
    }
}

#[test]
fn canonical_binary_2pc_request_hash_is_deterministic_and_sensitive() -> Result<()> {
    let req_a = sample_req(Some("tok-1"), "42", false);
    let req_b = sample_req(Some("tok-1"), "42", true);
    let h_a = hash_transact_write_req(&req_a)?;
    let h_b = hash_transact_write_req(&req_b)?;
    assert_eq!(h_a, h_b);

    // Distinct payload, token, or action order must yield a distinct canonical digest.
    let diff_payload = sample_req(Some("tok-1"), "43", false);
    let diff_token = sample_req(Some("tok-2"), "42", false);
    let no_token = sample_req(None, "42", false);
    let mut reordered = sample_req(Some("tok-1"), "42", false);
    reordered.items.reverse();
    assert_ne!(h_a, hash_transact_write_req(&diff_payload)?);
    assert_ne!(h_a, hash_transact_write_req(&diff_token)?);
    assert_ne!(h_a, hash_transact_write_req(&no_token)?);
    assert_ne!(h_a, hash_transact_write_req(&reordered)?);
    Ok(())
}

#[test]
fn prepared_tx_record_and_lock_holder_codec_contracts() -> Result<()> {
    let rec_with_hash = PreparedTxRecord {
        tx_id: TransactId([0x42; 16]),
        partition_id: PartitionId(7),
        table_id: TableId(99),
        row_key: b"\x82tbl/row-key".to_vec(),
        lock_key: b"\x82tbl/lock-key".to_vec(),
        action: TransactWriteAction::Delete {
            table_id: TableId(99),
            key: tkey("user-1", None),
            condition: None,
        },
        expected_old_hash: Some([0xCD; 32]),
        expires_at_ms: 1_700_000_030_000,
    };
    model::binary::assert_sealed_codec_contract(
        &rec_with_hash,
        model::binary::Magic::TableLockRecord,
        PreparedTxRecord::encode,
        PreparedTxRecord::decode,
    );

    let rec_without_hash = PreparedTxRecord {
        expected_old_hash: None,
        expires_at_ms: 42_000,
        ..rec_with_hash
    };
    model::binary::assert_sealed_codec_contract(
        &rec_without_hash,
        model::binary::Magic::TableLockRecord,
        PreparedTxRecord::encode,
        PreparedTxRecord::decode,
    );

    let holder_bytes = encode_lock_holder(TransactId([0x11; 16]), PartitionId(5));
    assert_eq!(
        decode_lock_holder(&holder_bytes)?,
        (TransactId([0x11; 16]), PartitionId(5))
    );
    assert!(matches!(
        decode_lock_holder(&holder_bytes[..16]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_lock_holder(&[0u8; 24]),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn active_2pc_lock_blocks_all_row_write_paths_and_preserves_atomicity() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-isolation.img", 10_000, 5_000)?;
    let tid = TableId(11);
    let mut schema = simple_schema(tid, "accounts", "pk", false);
    schema.ttl = Some(TtlSpec {
        attr_name: "ttl_secs".into(),
        enabled: true,
    });
    engine.create_table(&schema)?;

    // Seed k1 (with already-expired TTL to also test TtlReaper fencing) and k3 (unlocked sibling).
    let mut k1_item = row("k1", "v0");
    k1_item.insert("ttl_secs".into(), AttributeValue::N("1".into()));
    put(&engine, tid, k1_item)?;
    put(&engine, tid, row("k3", "unlocked"))?;

    let tx1 = TransactId([1; 16]);
    let tx2 = TransactId([2; 16]);
    let tx_new = TransactId([3; 16]);
    let pid = PartitionId(1);

    // Prepare Update on k1 and Put on not-yet-existing k2.
    assert!(
        engine
            .prepare_transact_item(&PrepareTransactReq {
                tx_id: tx1,
                partition_id: pid,
                action: TransactWriteAction::Update {
                    table_id: tid,
                    key: tkey("k1", None),
                    update: set_val_update("committed-v1"),
                    condition: None,
                },
            })?
            .prepared
    );
    assert!(
        engine
            .prepare_transact_item(&PrepareTransactReq {
                tx_id: tx_new,
                partition_id: pid,
                action: TransactWriteAction::Put {
                    table_id: tid,
                    item: row("k2", "prepared-new"),
                    condition: None,
                },
            })?
            .prepared
    );

    // Advance to the last millisecond before lease expiration: all writes must still fail closed.
    clock.store(14_999, Ordering::SeqCst);

    // 1. Single-item PutItem, UpdateItem, DeleteItem on locked k1.
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("k1", "rogue-put"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    assert_conflict(
        engine.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("k1", None),
            update: set_val_update("rogue-update"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    assert_conflict(
        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("k1", None),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );

    // 2. PutItem / DeleteItem on not-yet-existing locked k2.
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("k2", "rogue-k2"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    assert_conflict(
        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("k2", None),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );

    // 3. Single-node TransactWriteItems targeting k3 (unlocked) + k1 (locked) must fail atomically.
    assert_conflict(
        engine.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: tid,
                    item: row("k3", "should-rollback"),
                    condition: None,
                },
                TransactWriteAction::Update {
                    table_id: tid,
                    key: tkey("k1", None),
                    update: set_val_update("rogue-tx"),
                    condition: None,
                },
            ],
        }),
        TableConflict::ItemLocked,
    );
    assert_eq!(
        get(&engine, tid, tkey("k3", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("unlocked".into()))
    );

    // 4. BatchWriteItem targeting k3 + k1 must fail atomically without mutating k3.
    assert_conflict(
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(row("k3", "batch-rollback")),
                    BatchWriteOp::Delete(tkey("k1", None)),
                ],
            }],
        }),
        TableConflict::ItemLocked,
    );
    assert_eq!(
        get(&engine, tid, tkey("k3", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("unlocked".into()))
    );

    // 5. Competing 2PC Prepare on k1 must fail with ItemLocked.
    assert_conflict(
        engine.prepare_transact_item(&PrepareTransactReq {
            tx_id: tx2,
            partition_id: pid,
            action: TransactWriteAction::Delete {
                table_id: tid,
                key: tkey("k1", None),
                condition: None,
            },
        }),
        TableConflict::ItemLocked,
    );

    // 6. Background TTL reaper must not delete an actively 2PC-locked item.
    assert_eq!(TtlReaper::new(&engine).reap_expired_once(tid, 100, 10)?, 0);
    assert!(get(&engine, tid, tkey("k1", None), true)?.is_some());

    // 7. Committing tx1 and tx_new before lease expiry succeeds cleanly and releases locks.
    engine.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: tx1,
        partition_id: pid,
    })?;
    engine.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: tx_new,
        partition_id: pid,
    })?;
    assert_eq!(
        get(&engine, tid, tkey("k1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("committed-v1".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("k2", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("prepared-new".into()))
    );

    // Regular write succeeds immediately once committed.
    put(&engine, tid, row("k1", "post-commit"))?;
    assert_eq!(
        get(&engine, tid, tkey("k1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("post-commit".into()))
    );
    Ok(())
}

#[test]
fn coordinator_crash_after_prepare_reclaims_expired_lock_and_fences_late_commit() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-crash-reclaim.img", 20_000, 5_000)?;
    let tid = TableId(21);
    engine.create_table(&simple_schema(tid, "orders", "pk", false))?;
    put(&engine, tid, row("r-put", "init"))?;
    put(&engine, tid, row("r-prep", "init"))?;
    put(&engine, tid, row("r-tx", "init"))?;

    let tx_put = TransactId([0x10; 16]);
    let tx_prep_old = TransactId([0x20; 16]);
    let tx_prep_new = TransactId([0x21; 16]);
    let tx_single = TransactId([0x30; 16]);
    let pid = PartitionId(4);

    // Simulate coordinator preparing 3 rows at t=20_000 (expires_at_ms=25_000) and then crashing.
    for (tx_id, pk) in [
        (tx_put, "r-put"),
        (tx_prep_old, "r-prep"),
        (tx_single, "r-tx"),
    ] {
        engine.prepare_transact_item(&PrepareTransactReq {
            tx_id,
            partition_id: pid,
            action: TransactWriteAction::Update {
                table_id: tid,
                key: tkey(pk, None),
                update: set_val_update("crashed-tx"),
                condition: None,
            },
        })?;
    }

    // Still locked before expiry.
    clock.store(24_999, Ordering::SeqCst);
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("r-put", "recovered-put"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );

    // Advance clock to exact expiration boundary (now_ms >= expires_at_ms).
    clock.store(25_000, Ordering::SeqCst);

    // 1. Regular PutItem automatically reclaims r-put's expired lock.
    put(&engine, tid, row("r-put", "recovered-put"))?;
    assert_eq!(
        get(&engine, tid, tkey("r-put", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("recovered-put".into()))
    );

    // 2. New 2PC Prepare automatically reclaims r-prep's expired lock and commits cleanly.
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_prep_new,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("r-prep", None),
            update: set_val_update("winner-tx2"),
            condition: None,
        },
    })?;
    engine.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: tx_prep_new,
        partition_id: pid,
    })?;
    assert_eq!(
        get(&engine, tid, tkey("r-prep", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("winner-tx2".into()))
    );

    // 3. Single-node TransactWriteItems automatically reclaims r-tx's expired lock.
    engine.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![TransactWriteAction::Delete {
            table_id: tid,
            key: tkey("r-tx", None),
            condition: None,
        }],
    })?;
    assert!(get(&engine, tid, tkey("r-tx", None), true)?.is_none());

    // 4. Late Commits and retried Prepares from the crashed coordinator fail closed with TransactionAborted.
    for (tx_id, pk) in [
        (tx_put, "r-put"),
        (tx_prep_old, "r-prep"),
        (tx_single, "r-tx"),
    ] {
        assert_conflict(
            engine.commit_transact(&CommitTransactReq {
                table_id: tid,
                tx_id,
                partition_id: pid,
            }),
            TableConflict::TransactionAborted,
        );
        assert_conflict(
            engine.prepare_transact_item(&PrepareTransactReq {
                tx_id,
                partition_id: pid,
                action: TransactWriteAction::Update {
                    table_id: tid,
                    key: tkey(pk, None),
                    update: set_val_update("crashed-tx"),
                    condition: None,
                },
            }),
            TableConflict::TransactionAborted,
        );
        // Late Abort remains idempotent Ok(()).
        engine.abort_transact(&AbortTransactReq {
            table_id: tid,
            tx_id,
            partition_id: pid,
        })?;
    }

    // Reclaimed values remain intact after late commit attempts.
    assert_eq!(
        get(&engine, tid, tkey("r-put", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("recovered-put".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("r-prep", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("winner-tx2".into()))
    );
    Ok(())
}

#[test]
fn expired_commit_and_retried_prepare_fail_closed_and_durably_clean_up() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-expired-commit.img", 50_000, 1_000)?;
    let tid = TableId(31);
    engine.create_table(&simple_schema(tid, "ledger", "pk", false))?;
    put(&engine, tid, row("acct-1", "before"))?;
    put(&engine, tid, row("acct-2", "before"))?;

    let tx_commit = TransactId([0xA1; 16]);
    let tx_reprep = TransactId([0xA2; 16]);
    let pid = PartitionId(2);

    let act1 = TransactWriteAction::Update {
        table_id: tid,
        key: tkey("acct-1", None),
        update: set_val_update("late-commit"),
        condition: None,
    };
    let act2 = TransactWriteAction::Update {
        table_id: tid,
        key: tkey("acct-2", None),
        update: set_val_update("late-reprep"),
        condition: None,
    };
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_commit,
        partition_id: pid,
        action: act1,
    })?;
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_reprep,
        partition_id: pid,
        action: act2.clone(),
    })?;

    // Advance past TTL with NO intervening writes on either row.
    clock.store(51_000, Ordering::SeqCst);

    // Direct late Commit must fail closed with TransactionAborted and durably persist 2pc_done=[0, ts].
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            table_id: tid,
            tx_id: tx_commit,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    // Retried Prepare after TTL expiry must also fail closed and durably persist 2pc_done=[0, ts].
    assert_conflict(
        engine.prepare_transact_item(&PrepareTransactReq {
            tx_id: tx_reprep,
            partition_id: pid,
            action: act2,
        }),
        TableConflict::TransactionAborted,
    );

    // Even if clock skews backward afterwards, both transactions remain aborted and locks are gone.
    clock.store(50_500, Ordering::SeqCst);
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            table_id: tid,
            tx_id: tx_commit,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            table_id: tid,
            tx_id: tx_reprep,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    put(&engine, tid, row("acct-1", "after-cleanup"))?;
    put(&engine, tid, row("acct-2", "after-cleanup"))?;
    assert_eq!(
        get(&engine, tid, tkey("acct-1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("after-cleanup".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("acct-2", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("after-cleanup".into()))
    );
    Ok(())
}

#[test]
fn sweep_expired_2pc_locks_reclaims_stale_locks_and_preserves_active_and_committed() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-sweep.img", 10_000, 2_000)?;
    let tid = TableId(41);
    engine.create_table(&simple_schema(tid, "sweep_tbl", "pk", false))?;
    put(&engine, tid, row("k-expired", "v0"))?;
    put(&engine, tid, row("k-active", "v0"))?;
    put(&engine, tid, row("k-committed", "v0"))?;

    let pid = PartitionId(1);
    let tx_exp = TransactId([0xB1; 16]);
    let tx_act = TransactId([0xB2; 16]);
    let tx_com = TransactId([0xB3; 16]);

    // Prepare k-expired and k-committed at t=10_000 (expires_at=12_000); commit k-committed.
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_exp,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-expired", None),
            update: set_val_update("stale"),
            condition: None,
        },
    })?;
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_com,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-committed", None),
            update: set_val_update("committed"),
            condition: None,
        },
    })?;
    engine.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: tx_com,
        partition_id: pid,
    })?;

    // Advance to t=11_500 and prepare k-active (expires_at=13_500).
    clock.store(11_500, Ordering::SeqCst);
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_act,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-active", None),
            update: set_val_update("active-commit"),
            condition: None,
        },
    })?;

    // At t=12_000, only tx_exp is expired; sweep reclaims tx_exp and leaves tx_act + tx_com intact.
    clock.store(12_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 1);

    // k-expired is now unlocked for writes, and late commit of tx_exp fails closed.
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            table_id: tid,
            tx_id: tx_exp,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    put(&engine, tid, row("k-expired", "unblocked"))?;
    assert_eq!(
        get(&engine, tid, tkey("k-expired", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("unblocked".into()))
    );

    // k-active is still locked and commits cleanly without PreparedItemChanged.
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("k-active", "blocked"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    engine.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: tx_act,
        partition_id: pid,
    })?;
    assert_eq!(
        get(&engine, tid, tkey("k-active", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("active-commit".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("k-committed", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("committed".into()))
    );
    Ok(())
}

fn count_global_prefix(engine: &TableEngine, suffix: &[u8]) -> Result<usize> {
    let prefix = keys::global_meta_key(suffix)?;
    let snap = engine.store().snapshot()?;
    let mut count = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_, _| {
        count += 1;
        Ok(true)
    })?;
    Ok(count)
}

#[test]
fn client_request_token_enforces_ten_minute_window_and_allows_reuse_after_expiry() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-token-window.img", 1_000_000, 5_000)?;
    let tid = TableId(51);
    engine.create_table(&simple_schema(tid, "token_tbl", "pk", false))?;

    let req1 = TransactWriteReq {
        client_request_token: Some("tok-10m".into()),
        items: vec![TransactWriteAction::Put {
            table_id: tid,
            item: row("k1", "v1"),
            condition: None,
        }],
    };
    let req2_diff = TransactWriteReq {
        client_request_token: Some("tok-10m".into()),
        items: vec![TransactWriteAction::Put {
            table_id: tid,
            item: row("k1", "v2"),
            condition: None,
        }],
    };

    let first = engine.transact_write(&req1)?;
    assert_eq!(first.committed_at_ms, 1_000_000);

    // At 9m59.999s (within 600_000 ms window): same payload is idempotent; different payload fails closed.
    clock.store(1_000_000 + TX_TOKEN_TTL_MS - 1, Ordering::SeqCst);
    let replay = engine.transact_write(&req1)?;
    assert_eq!(replay.committed_at_ms, 1_000_000);
    assert_conflict(
        engine.transact_write(&req2_diff),
        TableConflict::ClientRequestTokenReused,
    );

    // At exact 10m boundary (600_000 ms elapsed): token may be cleanly reused with a new payload,
    // retiring its old GC key so zero orphaned 2pc_gc/ entries remain.
    clock.store(1_000_000 + TX_TOKEN_TTL_MS, Ordering::SeqCst);
    let reused = engine.transact_write(&req2_diff)?;
    assert_eq!(reused.committed_at_ms, 1_000_000 + TX_TOKEN_TTL_MS);
    assert_eq!(
        get(&engine, tid, tkey("k1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("v2".into()))
    );
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 1);

    // Advance past the second token's 10m window and sweep: exact 0 residual.
    clock.store(1_000_000 + TX_TOKEN_TTL_MS * 2, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 1);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 0);
    Ok(())
}

#[test]
fn sweep_expired_2pc_state_achieves_exact_zero_residual_across_all_2pc_namespaces() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-zero-residual.img", 100_000, 5_000)?;
    let tid = TableId(61);
    engine.create_table(&simple_schema(tid, "residual_tbl", "pk", false))?;
    put(&engine, tid, row("k-crashed", "init"))?;
    put(&engine, tid, row("k-committed", "init"))?;
    put(&engine, tid, row("k-aborted", "init"))?;

    let pid = PartitionId(1);
    let tx_crashed = TransactId([0xD1; 16]);
    let tx_committed = TransactId([0xD2; 16]);
    let tx_aborted = TransactId([0xD3; 16]);

    // 1. Crashed prepare (expires at 105_000).
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_crashed,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-crashed", None),
            update: set_val_update("never-committed"),
            condition: None,
        },
    })?;
    // 2. Committed 2PC transaction (decided at 100_000, done expires at 700_000).
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx_committed,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-committed", None),
            update: set_val_update("done-committed"),
            condition: None,
        },
    })?;
    engine.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: tx_committed,
        partition_id: pid,
    })?;
    // 3. Explicitly aborted 2PC transaction (decided at 100_000, done expires at 700_000).
    engine.abort_transact(&AbortTransactReq {
        table_id: tid,
        tx_id: tx_aborted,
        partition_id: pid,
    })?;
    // 4. Single-node transactional write with token (expires at 700_000).
    engine.transact_write(&TransactWriteReq {
        client_request_token: Some("tok-zero-residual".into()),
        items: vec![TransactWriteAction::Put {
            table_id: tid,
            item: row("k-tok", "v1"),
            condition: None,
        }],
    })?;

    assert_eq!(count_global_prefix(&engine, b"2pc/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_lock/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 2);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 4);

    // Sweep at 105_000: only tx_crashed's prepare lock expires (writes aborted 2pc_done expiring at 705_000).
    clock.store(105_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_lock/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 3);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 4);

    // Sweep at 700_000: tx_committed done + tx_aborted done + tok-zero-residual expire; tx_crashed done (705_000) stays!
    clock.store(700_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 3);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 1);

    // Sweep at 705_000: tx_crashed done expires -> EXACT ZERO RESIDUAL across all 2PC namespaces!
    clock.store(705_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_lock/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 0);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 0);

    // Verify legacy 1-byte done markers are rejected fail-closed as corruption.
    assert!(matches!(
        gc::decode_done_marker(&[0]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        gc::decode_done_marker(&[1]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        gc::decode_done_marker(&[2, 0, 0, 0, 0, 0, 0, 0, 1]),
        Err(Error::Corruption(_))
    ));
    let encoded_done = gc::encode_done_marker(true, 123_456);
    assert_eq!(gc::decode_done_marker(&encoded_done)?, (true, 123_456));
    Ok(())
}
