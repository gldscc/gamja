#![forbid(unsafe_code)]

#[path = "store_integration/delete_limit.rs"]
mod delete_limit;
#[path = "store_integration/legacy_guard.rs"]
mod legacy_guard;
#[path = "store_integration/sharded.rs"]
mod sharded;

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    ObjectService,
    table::{PlatformTableClient, TablePort, platform_specs::function_platform_table_specs},
    test_support::{MemObjects, MemTable},
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{
        LambdaHttpRequest, dispatch,
        types::{Architecture, SupportedRuntime},
    },
    ports::{
        CodeBundleStore, FunctionMetadataStore, FunctionRuntime, InvocationOutcome,
        InvocationRequest, RuntimePolicyConfig,
    },
    record::{
        AliasRecord, CodeArtifact, CodeUpdate, ConfigurationUpdate, FunctionRecord,
        FunctionSettings, VersionPublish, VersionRef,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use http::Method;
use model::{DatasetId, ObjectCondition};
use serde_json::{Value, json};

const NS: &str = "acme";
const DATASET: DatasetId = DatasetId(1);
const FUNCTIONS: &str = "/2015-03-31/functions";
const ROLE: &str = "arn:aws:iam::acme:role/lambda-exec";

fn metadata() -> (Arc<MemTable>, PlatformFunctionMetadataStore) {
    let table = Arc::new(MemTable::new());
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table.clone()))
            .unwrap_or_else(|error| panic!("could not initialize Lambda tables: {error}"));
    (table, store)
}

fn code(key: &str) -> CodeArtifact {
    CodeArtifact {
        blob_key: key.into(),
        sha256_base64: String::new(),
        code_size: 0,
    }
}

fn record(namespace: &str, name: &str) -> FunctionRecord {
    FunctionRecord {
        namespace: namespace.into(),
        name: name.into(),
        settings: FunctionSettings {
            runtime: SupportedRuntime::NodeJs22,
            role_arn: ROLE.into(),
            handler: "index.handler".into(),
            description: String::new(),
            memory_mb: 128,
            timeout_secs: 3,
            environment: BTreeMap::new(),
            architecture: Architecture::default(),
        },
        code: code("latest"),
        tags: BTreeMap::new(),
        revision_id: "initial".into(),
        last_modified_ms: 0,
        last_version: 0,
        published_revision_id: None,
        instance_id: format!("inst-{namespace}-{name}"),
    }
}

fn publish(version: u64) -> VersionPublish {
    VersionPublish {
        description: Some(format!("published {version}")),
        code: code(&format!("bundle-{version}")),
        version_revision_id: format!("version-{version}"),
        function_revision_id: format!("latest-{version}"),
        last_modified_ms: version,
    }
}

#[tokio::test]
async fn function_crud_cas_namespace_and_marker() {
    let (_, store) = metadata();
    assert!(store.get_function(NS, "alpha").await.unwrap().is_none());
    let alpha = record(NS, "alpha");
    store.create_function(alpha.clone()).await.unwrap();
    assert!(matches!(
        store.create_function(alpha.clone()).await,
        Err(FunctionError::ResourceConflict(_))
    ));
    store
        .create_function(record("other", "alpha"))
        .await
        .unwrap();
    store.create_function(record(NS, "beta")).await.unwrap();
    let page = store.list_functions(NS, None, 1).await.unwrap();
    assert_eq!(page.items, vec![alpha.clone()]);
    assert!(page.has_more);
    assert_eq!(
        store.list_functions("other", None, 10).await.unwrap().items,
        vec![record("other", "alpha")]
    );

    let updated = CodeUpdate {
        code: code("replacement"),
        revision_id: "code".into(),
        last_modified_ms: 1,
    };
    assert!(matches!(
        store
            .update_function_code(NS, "alpha", updated.clone(), "stale")
            .await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    assert_eq!(
        store.get_function(NS, "alpha").await.unwrap(),
        Some(alpha.clone())
    );
    let with_new_code = store
        .update_function_code(NS, "alpha", updated, "initial")
        .await
        .unwrap();
    assert_eq!(with_new_code.code.blob_key, "replacement");

    let update = ConfigurationUpdate {
        settings: FunctionSettings {
            memory_mb: 512,
            ..alpha.settings
        },
        revision_id: "config".into(),
        last_modified_ms: 2,
    };
    assert!(matches!(
        store
            .update_function_configuration(NS, "alpha", update.clone(), "initial")
            .await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    assert_eq!(
        store.get_function(NS, "alpha").await.unwrap(),
        Some(with_new_code)
    );
    let configured = store
        .update_function_configuration(NS, "alpha", update, "code")
        .await
        .unwrap();
    assert_eq!(
        (
            configured.settings.memory_mb,
            configured.code.blob_key.as_str()
        ),
        (512, "replacement")
    );
    assert_eq!(
        store
            .delete_function(NS, "alpha", None)
            .await
            .unwrap()
            .deleted_blob_keys,
        ["replacement"]
    );

    let page = store.list_functions(NS, Some("alpha"), 1).await.unwrap();
    assert_eq!(page.items[0].name, "beta");
    assert!(!page.has_more);
    assert!(store.get_function(NS, "alpha").await.unwrap().is_none());
    assert!(
        store
            .get_function("other", "alpha")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn publish_cas_and_numeric_pagination() {
    let (_, store) = metadata();
    let initial = record(NS, "numbers");
    store.create_function(initial.clone()).await.unwrap();
    assert!(matches!(
        store
            .publish_version(NS, "numbers", publish(1), "stale")
            .await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    assert_eq!(
        store.get_function(NS, "numbers").await.unwrap(),
        Some(initial)
    );
    assert!(store.get_version(NS, "numbers", 1).await.unwrap().is_none());
    let (a, b) = tokio::join!(
        store.publish_version(NS, "numbers", publish(1), "initial"),
        store.publish_version(NS, "numbers", publish(1), "initial"),
    );
    assert!(matches!(
        (&a, &b),
        (Ok(_), Err(FunctionError::PreconditionFailed(_)))
            | (Err(FunctionError::PreconditionFailed(_)), Ok(_))
    ));
    for version in 2..=12 {
        let previous = format!("latest-{}", version - 1);
        assert_eq!(
            store
                .publish_version(NS, "numbers", publish(version), &previous)
                .await
                .unwrap()
                .version,
            version
        );
    }
    let mut marker = None;
    let mut versions = Vec::new();
    loop {
        let page = store.list_versions(NS, "numbers", marker, 3).await.unwrap();
        versions.extend(page.items.into_iter().map(|row| row.version));
        if !page.has_more {
            break;
        }
        marker = versions.last().copied();
    }
    assert_eq!(versions, (1..=12).collect::<Vec<_>>());
    assert_eq!(
        store
            .get_function(NS, "numbers")
            .await
            .unwrap()
            .unwrap()
            .last_version,
        12
    );
}

#[tokio::test]
async fn aliases_validate_parent_target_revision_and_version_deletion() {
    let (_, store) = metadata();
    let mut alias = AliasRecord {
        namespace: NS.into(),
        function_name: "app".into(),
        name: "blue".into(),
        target: VersionRef::Published(1),
        description: String::new(),
        revision_id: "alias-1".into(),
    };
    assert!(matches!(
        store.delete_alias(NS, "app", "blue").await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    assert!(matches!(
        store.create_alias(alias.clone()).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    store.create_function(record(NS, "app")).await.unwrap();
    store.delete_alias(NS, "app", "blue").await.unwrap();
    assert!(matches!(
        store.create_alias(alias.clone()).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    store
        .publish_version(NS, "app", publish(1), "initial")
        .await
        .unwrap();
    store
        .publish_version(NS, "app", publish(2), "latest-1")
        .await
        .unwrap();
    store.create_alias(alias.clone()).await.unwrap();
    assert_eq!(
        store.get_alias(NS, "app", "blue").await.unwrap(),
        Some(alias.clone())
    );
    assert!(matches!(
        store.create_alias(alias.clone()).await,
        Err(FunctionError::ResourceConflict(_))
    ));
    assert!(matches!(
        store.delete_function(NS, "app", Some(1)).await,
        Err(FunctionError::ResourceConflict(_))
    ));

    store
        .create_alias(AliasRecord {
            name: "green".into(),
            target: VersionRef::Latest,
            ..alias.clone()
        })
        .await
        .unwrap();
    store
        .create_alias(AliasRecord {
            name: "yellow".into(),
            ..alias.clone()
        })
        .await
        .unwrap();
    let first = store
        .list_aliases(NS, "app", Some(alias.target), None, 1)
        .await
        .unwrap();
    assert_eq!(first.items, vec![alias.clone()]);
    assert!(first.has_more);
    let second = store
        .list_aliases(NS, "app", Some(alias.target), Some("blue"), 1)
        .await
        .unwrap();
    assert_eq!(second.items[0].name, "yellow");
    assert!(!second.has_more);

    alias.target = VersionRef::Published(2);
    alias.revision_id = "alias-2".into();
    assert!(matches!(
        store.update_alias(alias.clone(), "stale").await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    let missing_target = AliasRecord {
        target: VersionRef::Published(99),
        ..alias.clone()
    };
    assert!(matches!(
        store.update_alias(missing_target, "alias-1").await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    store.update_alias(alias.clone(), "alias-1").await.unwrap();
    store.delete_alias(NS, "app", "yellow").await.unwrap();
    let deleted = store.delete_function(NS, "app", Some(1)).await.unwrap();
    assert_eq!(deleted.deleted_blob_keys, ["bundle-1"]);
    assert!(store.get_version(NS, "app", 1).await.unwrap().is_none());
    assert!(store.get_version(NS, "app", 2).await.unwrap().is_some());
    assert_eq!(
        store.get_alias(NS, "app", "blue").await.unwrap(),
        Some(alias)
    );
}

#[tokio::test]
async fn tags_and_configuration_cas_preserve_both_updates() {
    let (table, store) = metadata();
    let other =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table)).unwrap();
    let mut item = record(NS, "app");
    item.tags.insert("remove".into(), "old".into());
    store.create_function(item.clone()).await.unwrap();
    store
        .tag_resource(NS, "app", [("untouched".into(), "before".into())].into())
        .await
        .unwrap();
    assert_eq!(
        store
            .get_function(NS, "app")
            .await
            .unwrap()
            .unwrap()
            .revision_id,
        "initial"
    );
    let removed_keys = ["remove".into()];
    for revision in 1..=12 {
        let expected = item.revision_id.clone();
        item.revision_id = format!("config-{revision}");
        item.settings.timeout_secs += 1;
        let (tagged, untagged, configured) = tokio::join!(
            store.tag_resource(NS, "app", [("keep".into(), revision.to_string())].into()),
            other.untag_resource(NS, "app", &removed_keys),
            other.update_function_configuration(
                NS,
                "app",
                ConfigurationUpdate {
                    settings: item.settings.clone(),
                    revision_id: item.revision_id.clone(),
                    last_modified_ms: revision,
                },
                &expected
            ),
        );
        tagged.unwrap();
        untagged.unwrap();
        configured.unwrap();
    }
    let latest = store.get_function(NS, "app").await.unwrap().unwrap();
    assert_eq!(latest.settings, item.settings);
    assert_eq!(latest.revision_id, item.revision_id);
    assert_eq!(
        store.list_tags(NS, "app").await.unwrap(),
        [
            ("keep".into(), "12".into()),
            ("untouched".into(), "before".into())
        ]
        .into()
    );
}

#[tokio::test]
async fn bundle_digest_cache_hits_misses_and_idempotent_delete() {
    let objects = Arc::new(MemObjects::new().with_strict_delete(true));
    let store = ObjectCodeBundleStore::new(objects.clone(), DATASET, 5);
    let bytes = Bytes::from_static(b"abc");
    let meta = store.put_bundle("one", bytes.clone()).await.unwrap();
    assert_eq!(
        meta.sha256_base64,
        "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
    );
    assert_eq!(meta.code_size, 3);
    assert_eq!(objects.get_bytes(DATASET, "one").unwrap(), b"abc");
    objects
        .delete_object(DATASET, "one", ObjectCondition::Any)
        .unwrap();
    assert_eq!(store.get_bundle("one").await.unwrap(), bytes);
    store.put_bundle("two", bytes.clone()).await.unwrap();
    assert!(matches!(
        store.get_bundle("one").await,
        Err(FunctionError::ResourceNotFound(_))
    ));

    let cold = ObjectCodeBundleStore::new(objects.clone(), DATASET, 5);
    assert_eq!(cold.get_bundle("two").await.unwrap(), bytes);
    cold.delete_bundles(&["two".into(), "two".into(), "missing".into()])
        .await
        .unwrap();
    assert!(matches!(
        cold.get_bundle("two").await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    assert!(objects.is_empty());
}

struct StubRuntime;

#[async_trait]
impl FunctionRuntime for StubRuntime {
    type Slot = ();

    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        Ok(())
    }

    async fn invoke_with_slot(
        &self,
        _: Self::Slot,
        request: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        Ok(InvocationOutcome {
            payload: request.payload,
            function_error: None,
            log_tail: None,
            executed_version: request.executed_version,
        })
    }
}

type TestService =
    FunctionService<PlatformFunctionMetadataStore, ObjectCodeBundleStore, StubRuntime>;

async fn request<C: CodeBundleStore>(
    service: &Arc<FunctionService<PlatformFunctionMetadataStore, C, StubRuntime>>,
    method: Method,
    uri: &str,
    body: Value,
    status: u16,
) -> Value {
    let response = dispatch_request(service, method, uri, body).await;
    assert_eq!(
        response.status.as_u16(),
        status,
        "{uri}: {}",
        String::from_utf8_lossy(&response.body)
    );
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body)
            .unwrap_or_else(|error| panic!("{uri} returned invalid JSON: {error}"))
    }
}

async fn dispatch_request<C: CodeBundleStore>(
    service: &Arc<FunctionService<PlatformFunctionMetadataStore, C, StubRuntime>>,
    method: Method,
    uri: &str,
    body: Value,
) -> function::aws::LambdaHttpResponse {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let request = LambdaHttpRequest {
        request_id: "request".into(),
        method,
        path: path.into(),
        query: query.into(),
        headers: Default::default(),
        body: if body.is_null() {
            Bytes::new()
        } else {
            Bytes::from(body.to_string())
        },
    };
    dispatch(service, &request, NS, None, |_| async { Ok(()) }).await
}

#[derive(Default)]
struct NoopAsyncQueue;

#[async_trait::async_trait]
impl function::dlq::DeadLetterQueue for NoopAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        _: &str,
        _: function::record::AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        Ok(function::dlq::ListDeadLettersResponse {
            dead_letters: Vec::new(),
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<usize>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        Ok(function::dlq::RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(0),
        })
    }
}

#[async_trait::async_trait]
impl function::ports::AsyncInvocationQueue for NoopAsyncQueue {
    async fn enqueue(&self, _: function::record::AsyncInvocationEnvelope) -> FunctionResult<()> {
        Ok(())
    }

    async fn poll(
        &self,
        _: usize,
        _: u32,
        _: u32,
    ) -> FunctionResult<Vec<function::ports::AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn service_delete_cleans_all_rows_and_owned_blobs() {
    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let create = json!({
        "FunctionName": "app", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
    });
    request(&service, Method::POST, FUNCTIONS, create.clone(), 201).await;
    request(&service, Method::POST, FUNCTIONS, create, 409).await;
    let versions = format!("{FUNCTIONS}/app/versions");
    let configuration = format!("{FUNCTIONS}/app/configuration");
    request(&service, Method::POST, &versions, json!({}), 201).await;
    request(
        &service,
        Method::PUT,
        &configuration,
        json!({"MemorySize": 256}),
        200,
    )
    .await;
    request(&service, Method::POST, &versions, json!({}), 201).await;
    request(
        &service,
        Method::POST,
        &format!("{FUNCTIONS}/app/aliases"),
        json!({
            "Name": "blue", "FunctionVersion": "2",
        }),
        201,
    )
    .await;
    assert_eq!(
        request(
            &service,
            Method::POST,
            "/2015-03-31/functions/app/invocations?Qualifier=blue",
            json!({"echo": "through the persisted alias"}),
            200,
        )
        .await,
        json!({"echo": "through the persisted alias"}),
    );

    let one = store
        .get_version(NS, "app", 1)
        .await
        .unwrap()
        .unwrap()
        .code
        .blob_key;
    let two = store
        .get_version(NS, "app", 2)
        .await
        .unwrap()
        .unwrap()
        .code
        .blob_key;
    let latest = store
        .get_function(NS, "app")
        .await
        .unwrap()
        .unwrap()
        .code
        .blob_key;
    assert_eq!(objects.len(), 3);
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/app?Qualifier=2"),
        Value::Null,
        409,
    )
    .await;
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/app?Qualifier=1"),
        Value::Null,
        204,
    )
    .await;
    assert!(objects.get_bytes(DATASET, &one).is_none());
    assert!(objects.get_bytes(DATASET, &two).is_some());
    assert!(objects.get_bytes(DATASET, &latest).is_some());
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/app"),
        Value::Null,
        204,
    )
    .await;

    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let table_id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(table_id).unwrap().item_count,
            0,
            "{}",
            spec.name
        );
    }
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn event_invoke_config_cas_and_zero_residual_on_delete() {
    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "cfgfn", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") }, "Publish": true,
        }),
        201,
    )
    .await;
    request(
        &service,
        Method::POST,
        &format!("{FUNCTIONS}/cfgfn/aliases"),
        json!({"Name": "live", "FunctionVersion": "1"}),
        201,
    )
    .await;

    let saved = store
        .put_event_invoke_config(function::record::EventInvokeConfigRecord {
            namespace: NS.into(),
            function_name: "cfgfn".into(),
            qualifier: "$LATEST".into(),
            maximum_retry_attempts: 2,
            maximum_event_age_in_seconds: 3600,
            destination_config: Default::default(),
            revision_id: "rev-1".into(),
            last_modified_ms: 1000,
        })
        .await
        .unwrap();
    let stale = store
        .update_event_invoke_config(
            function::record::EventInvokeConfigRecord {
                revision_id: "rev-2".into(),
                ..saved.clone()
            },
            "wrong-rev",
        )
        .await;
    assert!(matches!(stale, Err(FunctionError::PreconditionFailed(_))));

    for qualifier in ["1", "live"] {
        store
            .put_event_invoke_config(function::record::EventInvokeConfigRecord {
                qualifier: qualifier.into(),
                revision_id: format!("rev-{qualifier}"),
                ..saved.clone()
            })
            .await
            .unwrap();
    }

    store.delete_alias(NS, "cfgfn", "live").await.unwrap();
    assert!(
        store
            .get_event_invoke_config(NS, "cfgfn", "live")
            .await
            .unwrap()
            .is_none()
    );

    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/cfgfn"),
        Value::Null,
        204,
    )
    .await;
    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual in {}",
            spec.name
        );
    }
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn concurrent_first_add_permission_preserves_all_statements_in_metadata_store() {
    use function::ports::FunctionPolicyStore;
    use function::record::FunctionPolicyRecord;

    let (_table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    // Create the target function.
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "race-fn",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") }
        }),
        201,
    )
    .await;

    // 1. Store-level insert-only expectation: putting with expected_revision_id=None fails with
    //    PreconditionFailed once a policy row exists.
    let first = FunctionPolicyRecord {
        namespace: NS.into(),
        function_name: "race-fn".into(),
        qualifier: String::new(),
        policy_json: r#"{"Version":"2012-10-17","Id":"default","Statement":[{"Sid":"seed","Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"lambda:InvokeFunction","Resource":"arn:aws:lambda:us-east-1:acme:function:race-fn"}]}"#.into(),
        revision_id: "rev-1".into(),
        last_modified_ms: 1,
    };
    store
        .put_function_policy(first.clone(), None)
        .await
        .unwrap();
    let duplicate = FunctionPolicyRecord {
        revision_id: "rev-2".into(),
        ..first
    };
    let conflict = store.put_function_policy(duplicate, None).await;
    assert!(
        matches!(conflict, Err(FunctionError::PreconditionFailed(_))),
        "expected PreconditionFailed on insert-only put over existing policy, got {conflict:?}"
    );
    store
        .delete_function_policy(NS, "race-fn", "", "rev-1")
        .await
        .unwrap();

    // 2. Service-level concurrent first AddPermission race: 4 concurrent callers with no prior
    //    policy and no RevisionId must all succeed and all 4 statements must be preserved.
    let add = |sid: &'static str, bucket: &'static str| {
        let svc = Arc::clone(&service);
        async move {
            request(
                &svc,
                Method::POST,
                &format!("{FUNCTIONS}/race-fn/policy"),
                json!({
                    "StatementId": sid,
                    "Action": "lambda:InvokeFunction",
                    "Principal": "s3.amazonaws.com",
                    "SourceArn": format!("arn:aws:s3:::{bucket}"),
                    "SourceAccount": NS
                }),
                201,
            )
            .await
        }
    };
    let (_r1, _r2, _r3, _r4) = tokio::join!(
        add("stmt-1", "bucket-1"),
        add("stmt-2", "bucket-2"),
        add("stmt-3", "bucket-3"),
        add("stmt-4", "bucket-4"),
    );

    let got = request(
        &service,
        Method::GET,
        &format!("{FUNCTIONS}/race-fn/policy"),
        Value::Null,
        200,
    )
    .await;
    let doc: Value = serde_json::from_str(got["Policy"].as_str().unwrap()).unwrap();
    let sids: std::collections::BTreeSet<&str> = doc["Statement"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["Sid"].as_str().unwrap())
        .collect();
    assert_eq!(
        sids,
        ["stmt-1", "stmt-2", "stmt-3", "stmt-4"]
            .into_iter()
            .collect()
    );
}

#[tokio::test]
async fn invocation_records_persist_and_expire_by_ttl() {
    use contracts::table::platform_specs::function_invocations_spec;
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use table::workers::TtlReaper;

    let dir = tempfile::tempdir().unwrap();
    let sharded = sharded::ShardedTables::open(dir.path());
    let tables = PlatformTableClient::new(sharded.clone(), sharded.clone());
    let table_id = tables.ensure_table(&function_invocations_spec()).unwrap();
    let store = PlatformFunctionMetadataStore::new(tables).unwrap();
    let ttl_fn = record(NS, "ttl-fn");
    let ttl_instance_id = ttl_fn.instance_id.clone();
    store.create_function(ttl_fn).await.unwrap();

    let digest = payload_digest(br#"{"secret":"do-not-store"}"#);
    assert_eq!(digest.len(), 64);
    assert!(!digest.contains("secret"));

    let expired = InvocationRecord {
        namespace: NS.into(),
        function_name: "ttl-fn".into(),
        function_instance_id: ttl_instance_id.clone(),
        request_id: "req-expired".into(),
        started_ms: 1_700_000_000_001,
        status: InvocationStatus::DeadLettered,
        attempts: 3,
        duration_ms: 42,
        source: InvocationSource::Async,
        error_type: Some("Error".into()),
        payload_digest: digest.clone(),
        ttl: 1_000,
    };
    let live = InvocationRecord {
        namespace: NS.into(),
        function_name: "ttl-fn".into(),
        function_instance_id: ttl_instance_id,
        request_id: "req-live".into(),
        started_ms: 1_700_000_000_002,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        duration_ms: 15,
        source: InvocationSource::Sync,
        error_type: None,
        payload_digest: digest.clone(),
        ttl: 10_000,
    };
    store.put_invocation_record(expired.clone()).await.unwrap();
    store.put_invocation_record(live.clone()).await.unwrap();

    let all = store
        .list_invocation_records(NS, "ttl-fn", 10)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0], expired);
    assert_eq!(all[1], live);

    // Reaping at now_secs=5_000 removes only the expired record (ttl=1_000).
    let reaper = TtlReaper::new(sharded.engine(table_id));
    let reaped_first = reaper.reap_expired_once(table_id, 5_000, 100).unwrap();
    assert_eq!(reaped_first, 1);
    let remaining = store
        .list_invocation_records(NS, "ttl-fn", 10)
        .await
        .unwrap();
    assert_eq!(remaining, vec![live]);

    // Reaping at now_secs=20_000 removes the remaining record (ttl=10_000).
    let reaped_second = reaper.reap_expired_once(table_id, 20_000, 100).unwrap();
    assert_eq!(reaped_second, 1);
    let after = store
        .list_invocation_records(NS, "ttl-fn", 10)
        .await
        .unwrap();
    assert!(after.is_empty());
}

#[tokio::test]
async fn delete_removes_invocations_and_blocks_resurrection() {
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
        service::RecordInvocationInput,
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "no-resurrect",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
        }),
        201,
    )
    .await;

    let created_instance_id = store
        .get_function(NS, "no-resurrect")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    // Seed both a directly persisted invocation row and a live service invocation.
    store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "no-resurrect".into(),
            function_instance_id: created_instance_id.clone(),
            request_id: "req-seeded".into(),
            started_ms: 1_700_000_000_001,
            status: InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 5,
            source: InvocationSource::Sync,
            error_type: None,
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap();
    request(
        &service,
        Method::POST,
        "/2015-03-31/functions/no-resurrect/invocations",
        json!({"ok": true}),
        200,
    )
    .await;
    // Queue another record immediately before delete to exercise the writer fence.
    service.record_invocation(RecordInvocationInput {
        namespace: NS,
        function_name: "no-resurrect",
        function_instance_id: &created_instance_id,
        request_id: "req-queued-before-delete",
        started_ms: 1_700_000_000_002,
        duration_ms: 1,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        source: InvocationSource::Sync,
        error_type: None,
        payload: b"{}",
    });

    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/no-resurrect"),
        Value::Null,
        204,
    )
    .await;

    // Late writer enqueue after delete must not resurrect any invocation row.
    service.record_invocation(RecordInvocationInput {
        namespace: NS,
        function_name: "no-resurrect",
        function_instance_id: &created_instance_id,
        request_id: "req-late-after-delete",
        started_ms: 1_700_000_000_003,
        duration_ms: 1,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        source: InvocationSource::Sync,
        error_type: None,
        payload: b"{}",
    });
    service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;

    // Direct store write for a deleted function fails closed with ResourceNotFound.
    let late_store_err = store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "no-resurrect".into(),
            function_instance_id: created_instance_id,
            request_id: "req-direct-after-delete".into(),
            started_ms: 1_700_000_000_004,
            status: InvocationStatus::Failed,
            attempts: 1,
            duration_ms: 2,
            source: InvocationSource::Async,
            error_type: Some("Error".into()),
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap_err();
    assert!(matches!(late_store_err, FunctionError::ResourceNotFound(_)));

    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual in {}",
            spec.name
        );
    }
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn delete_function_with_over_100_invocations_succeeds_and_purges_all_residual() {
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "busy-fn",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
        }),
        201,
    )
    .await;

    let instance_id = store
        .get_function(NS, "busy-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    // Seed 1,050 invocations (> MAX_TRANSACT_WRITE_ITEMS = 100 AND > 1,000 single-pass purge cap)
    // to verify DeleteFunction succeeds and multi-pass CleanupIntent reconciliation drains to 0.
    let digest = payload_digest(b"{}");
    for i in 0..1_050u64 {
        store
            .put_invocation_record(InvocationRecord {
                namespace: NS.into(),
                function_name: "busy-fn".into(),
                function_instance_id: instance_id.clone(),
                request_id: format!("req-{i:04}"),
                started_ms: 1_700_000_000_000 + i,
                status: InvocationStatus::Succeeded,
                attempts: 1,
                duration_ms: 1,
                source: InvocationSource::Sync,
                error_type: None,
                payload_digest: digest.clone(),
                ttl: 2_000_000_000,
            })
            .await
            .unwrap();
    }

    // DeleteFunction must succeed with 204 (not fail with ResourceConflict on >98 invocations).
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/busy-fn"),
        Value::Null,
        204,
    )
    .await;
    service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;

    // Reconcile the remaining 50 rows from the durable CleanupIntent.
    service.reconcile_pending_cleanups().await.unwrap();

    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual in {}",
            spec.name
        );
    }
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn cross_replica_delete_recreate_fences_stale_invocation_records() {
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let replica_a = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let replica_b = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    let create_body = json!({
        "FunctionName": "recreated-fn",
        "Runtime": "nodejs22.x",
        "Role": ROLE,
        "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
    });

    // Replica A creates generation 1.
    request(
        &replica_a,
        Method::POST,
        FUNCTIONS,
        create_body.clone(),
        201,
    )
    .await;
    let gen1_id = store
        .get_function(NS, "recreated-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "recreated-fn".into(),
            function_instance_id: gen1_id.clone(),
            request_id: "req-gen1-live".into(),
            started_ms: 1_700_000_000_001,
            status: InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 5,
            source: InvocationSource::Sync,
            error_type: None,
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap();

    // Replica B deletes generation 1 and immediately recreates the same name (generation 2).
    request(
        &replica_b,
        Method::DELETE,
        &format!("{FUNCTIONS}/recreated-fn"),
        Value::Null,
        204,
    )
    .await;
    request(&replica_b, Method::POST, FUNCTIONS, create_body, 201).await;
    let gen2_id = store
        .get_function(NS, "recreated-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;
    assert_ne!(
        gen1_id, gen2_id,
        "recreated function must get a fresh instance_id"
    );

    // Stale write from Replica A carrying gen1_id MUST fail closed with ResourceNotFound!
    let stale_err = store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "recreated-fn".into(),
            function_instance_id: gen1_id.clone(),
            request_id: "req-gen1-stale".into(),
            started_ms: 1_700_000_000_002,
            status: InvocationStatus::Failed,
            attempts: 1,
            duration_ms: 5,
            source: InvocationSource::Async,
            error_type: Some("Error".into()),
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap_err();
    assert!(matches!(stale_err, FunctionError::ResourceNotFound(_)));

    // Recreated generation 2 sees zero stale invocation records from generation 1.
    let gen2_before = store
        .list_invocation_records(NS, "recreated-fn", 50)
        .await
        .unwrap();
    assert!(gen2_before.is_empty());

    // Generation 2 writes succeed and are visible.
    store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "recreated-fn".into(),
            function_instance_id: gen2_id.clone(),
            request_id: "req-gen2-live".into(),
            started_ms: 1_700_000_000_003,
            status: InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 3,
            source: InvocationSource::Sync,
            error_type: None,
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap();
    let gen2_after = store
        .list_invocation_records(NS, "recreated-fn", 50)
        .await
        .unwrap();
    assert_eq!(gen2_after.len(), 1);
    assert_eq!(gen2_after[0].request_id, "req-gen2-live");

    // Deleting generation 2 leaves zero residual across all tables.
    request(
        &replica_b,
        Method::DELETE,
        &format!("{FUNCTIONS}/recreated-fn"),
        Value::Null,
        204,
    )
    .await;
    replica_a
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    replica_b
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual in {}",
            spec.name
        );
    }
}

#[tokio::test]
async fn bounded_invocation_writer_releases_blocking_handles_on_current_thread_drop_and_shutdown_timeout()
 {
    use async_trait::async_trait;
    use function::{
        invocations::{BoundedInvocationWriter, InvocationRecordStore, payload_digest},
        metrics::FunctionMetrics,
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use parking_lot::{Condvar, Mutex};
    use std::{
        future::Future,
        pin::Pin,
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::sync::Notify;

    struct BlockingGateStore {
        sentinel: Arc<()>,
        entered: Arc<Notify>,
        delay: Duration,
        active: Arc<(Mutex<usize>, Condvar, Notify)>,
    }

    impl BlockingGateStore {
        fn new(sentinel: Arc<()>, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                sentinel,
                entered: Arc::new(Notify::new()),
                delay,
                active: Arc::new((Mutex::new(0), Condvar::new(), Notify::new())),
            })
        }

        fn spawn_blocking_put(&self) -> impl Future<Output = FunctionResult<()>> + Send + 'static {
            let sentinel = Arc::clone(&self.sentinel);
            let entered = Arc::clone(&self.entered);
            let delay = self.delay;
            let active = Arc::clone(&self.active);
            {
                let mut count = active.0.lock();
                *count += 1;
            }
            struct GateGuard(Arc<(Mutex<usize>, Condvar, Notify)>);
            impl Drop for GateGuard {
                fn drop(&mut self) {
                    let mut count = self.0.0.lock();
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.0.1.notify_all();
                        self.0.2.notify_waiters();
                    }
                }
            }
            let guard = GateGuard(active);
            let (_tx, rx) = std::sync::mpsc::channel::<()>();
            let handle = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                let _held = sentinel;
                entered.notify_waiters();
                let _ = rx.recv_timeout(delay);
                Ok(())
            });
            async move { handle.await.unwrap() }
        }
    }

    #[async_trait]
    impl InvocationRecordStore for BlockingGateStore {
        async fn put_invocation_record(&self, _record: InvocationRecord) -> FunctionResult<()> {
            self.spawn_blocking_put().await
        }

        fn begin_put_invocation_record(
            self: Arc<Self>,
            _record: InvocationRecord,
        ) -> Pin<Box<dyn Future<Output = FunctionResult<()>> + Send + 'static>> {
            let fut = self.spawn_blocking_put();
            drop(self);
            Box::pin(fut)
        }

        async fn list_invocation_records(
            &self,
            _: &str,
            _: &str,
            _: usize,
        ) -> FunctionResult<Vec<InvocationRecord>> {
            Ok(Vec::new())
        }

        async fn wait_in_flight(&self) {
            loop {
                let notified = self.active.2.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if *self.active.0.lock() == 0 {
                    return;
                }
                notified.await;
            }
        }

        fn wait_in_flight_blocking(&self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            let mut count = self.active.0.lock();
            while *count > 0 {
                if self.active.1.wait_until(&mut count, deadline).timed_out() {
                    break;
                }
            }
        }
    }

    let make_record = |id: &str| InvocationRecord {
        namespace: NS.into(),
        function_name: "fn".into(),
        function_instance_id: "inst-1".into(),
        request_id: id.into(),
        started_ms: 1_700_000_000_000,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        duration_ms: 1,
        source: InvocationSource::Sync,
        error_type: None,
        payload_digest: payload_digest(b"{}"),
        ttl: 2_000_000_000,
    };

    // 1. current_thread Drop without calling shutdown and with ZERO .await after drop(writer):
    let sentinel = Arc::new(());
    let store = BlockingGateStore::new(Arc::clone(&sentinel), Duration::from_millis(120));
    let entered = Arc::clone(&store.entered);
    let writer = BoundedInvocationWriter::new(store, 16, 3600, Arc::new(FunctionMetrics::new()));
    assert!(writer.try_record(make_record("req-drop")));
    entered.notified().await;
    assert!(Arc::strong_count(&sentinel) >= 2);
    drop(writer);
    // Immediately (without yielding to current_thread reactor!) zero writer/worker handles remain.
    assert_eq!(
        Arc::strong_count(&sentinel),
        1,
        "current_thread Drop must release all spawn_blocking and consumer store handles before returning"
    );

    // 2. Timed-out shutdown (aborts outer consumer task while spawn_blocking is still running):
    let sentinel2 = Arc::new(());
    let store2 = BlockingGateStore::new(Arc::clone(&sentinel2), Duration::from_millis(120));
    let entered2 = Arc::clone(&store2.entered);
    let writer2 = BoundedInvocationWriter::new(store2, 16, 3600, Arc::new(FunctionMetrics::new()));
    assert!(writer2.try_record(make_record("req-shutdown-timeout")));
    entered2.notified().await;
    writer2.shutdown(Duration::from_millis(10)).await;
    assert_eq!(
        Arc::strong_count(&sentinel2),
        1,
        "timed-out shutdown must wait for aborted spawn_blocking write to release store handles"
    );
}
