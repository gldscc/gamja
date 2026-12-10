use super::*;
use crate::test_support::CountingMemTable;
use std::sync::{Arc, atomic::Ordering};

#[test]
fn indexed_prefix_listing_uses_primary_and_by_key_gsi_with_zero_scans() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let client = counting.into_client();
    let sessions = AuthTable::new(client, AuthTableKind::Sessions);

    for (k, v) in [
        ("auth/v1/master", b"m".as_slice()),
        ("auth/v1/session/s1", b"1".as_slice()),
        ("auth/v1/session/s2", b"2".as_slice()),
        ("auth/v1/credential/c1", b"3".as_slice()),
        ("auth/v1/static/ak1", b"4".as_slice()),
    ] {
        sessions.save(k, v)?;
    }

    // Single-partition prefix routes to primary `(pk, sk)` QueryReq.
    let sess_page = sessions.list("auth/v1/session/", None, 10)?;
    assert_eq!(
        sess_page.keys,
        vec![
            "auth/v1/session/s1".to_owned(),
            "auth/v1/session/s2".to_owned()
        ]
    );
    assert_eq!(sess_page.next_cursor, None);

    // Cross-partition `"auth/v1/"` prefix routes to GSI `by_key` with cursor pagination.
    let p1 = sessions.list("auth/v1/", None, 2)?;
    assert_eq!(
        p1.keys,
        vec![
            "auth/v1/credential/c1".to_owned(),
            "auth/v1/master".to_owned(),
        ]
    );
    assert_eq!(p1.next_cursor.as_deref(), Some("auth/v1/master"));

    let p2 = sessions.list("auth/v1/", p1.next_cursor.as_deref(), 10)?;
    assert_eq!(
        p2.keys,
        vec![
            "auth/v1/session/s1".to_owned(),
            "auth/v1/session/s2".to_owned(),
            "auth/v1/static/ak1".to_owned(),
        ]
    );
    assert_eq!(p2.next_cursor, None);

    // Empty prefix also queries GSI `by_key` without any ScanReq.
    let all = sessions.list("", None, 10)?;
    assert_eq!(all.keys.len(), 5);
    assert!(counting.query_calls.load(Ordering::Acquire) >= 4);
    assert_eq!(counting.scan_calls.load(Ordering::Acquire), 0);
    Ok(())
}

#[test]
fn load_projects_val_and_handles_missing_valid_and_malformed_items() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let table = AuthTable::new(counting.into_client(), AuthTableKind::Policies);
    assert_eq!(table.load("authz/v1/ns/a")?, None);

    table.save("authz/v1/ns/a", b"payload")?;
    assert_eq!(table.load("authz/v1/ns/a")?, Some(b"payload".to_vec()));
    assert_eq!(counting.last_get_projection().as_deref(), Some("val"));
    assert_eq!(table.load("authz/v1/ns/missing")?, None);

    let table_id = table.ensure_rw()?;
    for (key, bad_val) in [
        ("authz/v1/ns/no_val", None),
        (
            "authz/v1/ns/wrong_type",
            Some(AttributeValue::S("not-bytes".to_owned())),
        ),
    ] {
        let (pk, sk) = AuthTableKind::Policies.split_key(key);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(sk)),
        ]);
        if let Some(v) = bad_val {
            item.insert("val".to_owned(), v);
        }
        table.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(matches!(table.load(key), Err(Error::Corruption(_))));
    }
    Ok(())
}

#[test]
fn list_since_epoch_projects_metadata_only_and_skips_malformed_rows() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let table = AuthTable::new(counting.into_client(), AuthTableKind::Policies);
    assert!(table.list_since_epoch(0, 10)?.is_empty());

    table.apply(&[
        AuthRecordMutation::put("authz/v1/ns/a", RecordCondition::Missing, b"pa".to_vec())
            .with_epoch(1),
        AuthRecordMutation::put("authz/v1/ns/b", RecordCondition::Missing, b"pb".to_vec())
            .with_epoch(2),
        AuthRecordMutation::put("authz/v1/ns/c", RecordCondition::Missing, b"pc".to_vec())
            .with_epoch(6),
        AuthRecordMutation::put("authz/v1/ns/empty", RecordCondition::Missing, Vec::new())
            .with_epoch(7),
    ])?;
    let table_id = table.ensure_rw()?;
    for (name, epoch, full_key, val) in [
        (
            "no_key",
            3,
            None,
            Some(AttributeValue::B(b"payload".to_vec())),
        ),
        ("no_val", 4, Some("authz/v1/ns/no_val"), None),
        (
            "wrong_type",
            5,
            Some("authz/v1/ns/wrong_type"),
            Some(AttributeValue::S("not-bytes".to_owned())),
        ),
    ] {
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S("namespaces".to_owned())),
            ("sk".to_owned(), AttributeValue::S(name.to_owned())),
            (
                "epoch_bucket".to_owned(),
                AttributeValue::S("all".to_owned()),
            ),
            ("epoch".to_owned(), AttributeValue::N(epoch.to_string())),
        ]);
        if let Some(key) = full_key {
            item.insert("full_key".to_owned(), AttributeValue::S(key.to_owned()));
        }
        if let Some(val) = val {
            item.insert("val".to_owned(), val);
        }
        table.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let rows = table.list_since_epoch(1, 10)?;
    assert_eq!(
        counting.last_query_projection().as_deref(),
        Some("full_key, epoch")
    );
    assert_eq!(
        rows,
        vec![
            EpochRecord {
                key: "authz/v1/ns/b".to_owned(),
                epoch: 2,
            },
            EpochRecord {
                key: "authz/v1/ns/c".to_owned(),
                epoch: 6,
            },
            EpochRecord {
                key: "authz/v1/ns/empty".to_owned(),
                epoch: 7,
            },
        ]
    );
    // Rejected rows still consume the evaluation budget; do not refill from epoch 6.
    assert_eq!(table.list_since_epoch(1, 4)?, rows[..1]);
    assert!(table.list_since_epoch(3, 1)?.is_empty());
    assert!(table.list_since_epoch(4, 1)?.is_empty());
    // A zero request limit still clamps to one evaluated row.
    assert_eq!(table.list_since_epoch(5, 0)?, rows[1..2]);
    assert_eq!(counting.read_calls(), 0);
    Ok(())
}
