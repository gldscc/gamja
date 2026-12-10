use super::*;
use crate::test_support::CountingMemTable;
use model::Error;
use std::sync::Arc;

#[test]
fn primary_namespace_pages_decode_without_point_reads() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let store = AuthzStore::new(counting.into_client(), Default::default())?;
    for ns in ["c", "a", "b"] {
        let raw = format!(r#"{{"namespace":"{ns}","created_at":1,"updated_at":2}}"#);
        store
            .authz
            .save(&super::super::ns_key(ns), raw.as_bytes())?;
    }
    let page = store.list_namespaces(None, 2)?;
    assert_eq!(
        page.items
            .iter()
            .map(|r| r.namespace.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(page.next_cursor.as_deref(), Some("b"));
    let last = store.list_namespaces(page.next_cursor.as_deref(), 1)?;
    assert_eq!(last.items.len(), 1);
    assert_eq!(last.items[0].namespace, "c");
    assert!(last.next_cursor.is_none());
    assert_eq!(counting.read_calls(), 0);
    assert_eq!(counting.list_calls(), 2);

    for invalid in [
        b"{}".to_vec(),
        vec![b' '; crate::authz::types::MAX_AUTHZ_RECORD_BYTES + 1],
    ] {
        store.authz.save(&super::super::ns_key("d"), &invalid)?;
        assert!(matches!(
            store.list_namespaces(Some("c"), 1),
            Err(Error::Corruption(_))
        ));
    }
    assert_eq!(counting.read_calls(), 0);
    Ok(())
}

#[test]
fn secondary_record_pages_reread_each_key() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let store = AuthzStore::new(counting.into_client(), Default::default())?;
    for ns in ["a", "b"] {
        store.authz.save(&super::super::ns_key(ns), b"1")?;
    }
    let (records, cursor) = store
        .authz
        .list_records("authz/", None, 10, decode_json::<u64>)?;
    assert_eq!(records, [1, 1]);
    assert!(cursor.is_none());
    assert_eq!(counting.read_calls(), 2);
    Ok(())
}

#[test]
fn list_policy_changes_since_epoch_projects_key_and_epoch_only() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let store = AuthzStore::new(counting.into_client(), Default::default())?;
    store.authz.apply(&[
        crate::table_store::AuthRecordMutation::put(
            super::super::ns_key("a"),
            crate::table_store::RecordCondition::Missing,
            vec![b'x'; 256],
        )
        .with_epoch(1),
        crate::table_store::AuthRecordMutation::put(
            super::super::ns_key("b"),
            crate::table_store::RecordCondition::Missing,
            vec![b'y'; 256],
        )
        .with_epoch(4),
    ])?;
    let changes = store.list_policy_changes_since_epoch(1, 10)?;
    assert_eq!(changes, vec![(super::super::ns_key("b"), 4)]);
    assert_eq!(
        counting.last_query_projection().as_deref(),
        Some("full_key, epoch")
    );
    Ok(())
}
