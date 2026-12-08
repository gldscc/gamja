#![forbid(unsafe_code)]

use contracts::table::MAX_TRANSACT_WRITE_ITEMS;

use super::*;

#[tokio::test]
async fn delete_function_over_child_limit_is_rejected_without_removing_rows() {
    let (_, store) = metadata();
    store.create_function(record(NS, "limit")).await.unwrap();
    let mut revision = "initial".to_owned();
    for version in 1..MAX_TRANSACT_WRITE_ITEMS as u64 {
        store
            .publish_version(NS, "limit", publish(version), &revision)
            .await
            .unwrap();
        revision = format!("latest-{version}");
    }
    store
        .create_alias(AliasRecord {
            namespace: NS.into(),
            function_name: "limit".into(),
            name: "blue".into(),
            target: VersionRef::Published(1),
            description: String::new(),
            revision_id: "alias".into(),
        })
        .await
        .unwrap();

    let error = store.delete_function(NS, "limit", None).await.unwrap_err();
    assert!(matches!(error, FunctionError::ResourceConflict(_)));
    assert!(
        error
            .detail()
            .contains("Delete published versions or aliases")
    );
    assert!(error.detail().contains("98 children"));
    assert!(store.get_function(NS, "limit").await.unwrap().is_some());
    assert!(
        store
            .get_alias(NS, "limit", "blue")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .list_versions(NS, "limit", None, 100)
            .await
            .unwrap()
            .items
            .len(),
        MAX_TRANSACT_WRITE_ITEMS - 1
    );

    store.delete_alias(NS, "limit", "blue").await.unwrap();
    store.delete_function(NS, "limit", Some(1)).await.unwrap();
    let result = store.delete_function(NS, "limit", None).await.unwrap();
    assert_eq!(result.deleted_blob_keys.len(), MAX_TRANSACT_WRITE_ITEMS - 1);
    assert!(store.get_function(NS, "limit").await.unwrap().is_none());
    assert!(store.get_version(NS, "limit", 1).await.unwrap().is_none());
}
