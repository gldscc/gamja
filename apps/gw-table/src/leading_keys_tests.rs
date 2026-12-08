use crate::{
    auth_sigv4::{SigV4Credentials, SigV4Request, TableAuthContext, sha256_hex, sign_v4},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    leading_keys::extract_for_table,
    mapper::TargetOp,
    test_support::{make_auth_verifier, make_schema},
};
use contracts::table::{
    AttributeType, GlobalSecondaryIndex, KeyAttribute, KeySchema, PartitionDirectorySnapshot,
    PartitionId, PartitionRange, Projection, TableId, TablePort, TableSchema,
};
use http::HeaderMap;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

struct StaticSchemaExecutor {
    schemas: BTreeMap<String, Arc<TableSchema>>,
}

impl StaticSchemaExecutor {
    fn with_schema(schema: TableSchema) -> Arc<dyn PartitionExecutor> {
        let mut schemas = BTreeMap::new();
        schemas.insert(schema.name.clone(), Arc::new(schema));
        Arc::new(Self { schemas })
    }
}

fn unused<T>() -> std::result::Result<T, DynamoError> {
    Err(DynamoError::new(
        DynamoErrorCode::InternalServerError,
        "unused in leading_keys test",
    ))
}

impl PartitionExecutor for StaticSchemaExecutor {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas.get(table_name).cloned().ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::ResourceNotFoundException,
                format!("table '{table_name}' not found"),
            )
        })
    }

    fn resolve_schema_by_id(
        &self,
        _: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        unused()
    }

    fn directory(
        &self,
        _: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unused()
    }

    fn refresh_directory(
        &self,
        _: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unused()
    }

    fn route_key(&self, _: TableId, _: &[u8]) -> std::result::Result<PartitionRange, DynamoError> {
        unused()
    }

    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        unused()
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        unused()
    }
}

fn tenant_table_schema() -> TableSchema {
    let mut schema = make_schema(42, "tenants", true, 0, 0);
    schema.key_schema = KeySchema {
        partition_key: KeyAttribute {
            name: "tenant".into(),
            kind: AttributeType::String,
        },
        sort_key: Some(KeyAttribute {
            name: "id".into(),
            kind: AttributeType::String,
        }),
    };
    schema.gsis = vec![GlobalSecondaryIndex {
        name: "by_org".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "org".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "created_at".into(),
                kind: AttributeType::String,
            }),
        },
        projection: Projection::All,
    }];
    schema
}

fn signed_query(
    access_key: &str,
    secret_key: &str,
    amz_date: &str,
    body: &Value,
) -> (Vec<u8>, HeaderMap) {
    let target = "DynamoDB_20120810.Query";
    let raw_body = serde_json::to_vec(body).unwrap();
    let authz = sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "localhost",
        amz_date,
        Some(target),
        &raw_body,
    );
    let payload_hash = sha256_hex(&raw_body);
    let mut headers = HeaderMap::new();
    headers.insert("host", "localhost".parse().unwrap());
    headers.insert(
        contracts::headers::amz::CONTENT_SHA256,
        payload_hash.parse().unwrap(),
    );
    headers.insert(contracts::headers::amz::DATE, amz_date.parse().unwrap());
    headers.insert(contracts::headers::amz::TARGET, target.parse().unwrap());
    headers.insert(http::header::AUTHORIZATION, authz.parse().unwrap());
    (raw_body, headers)
}

#[test]
fn query_aliased_sort_key_named_like_pk_does_not_leak_into_leading_keys() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let cases = [
        "#pk = :blocked AND #tenant = :allowed",
        ":allowed = #tenant AND :blocked = #pk",
        "((#pk = :blocked) AND (#tenant = :allowed))",
    ];
    for expr in cases {
        let body = json!({
            "TableName": "tenants",
            "KeyConditionExpression": expr,
            "ExpressionAttributeNames": {
                "#pk": "tenant",
                "#tenant": "id"
            },
            "ExpressionAttributeValues": {
                ":blocked": { "S": "tenant-evil" },
                ":allowed": { "S": "tenant-good" }
            }
        });
        let keys = extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref());
        assert_eq!(keys, vec!["tenant-evil"], "expression: {expr}");
    }
}

#[test]
fn query_gsi_aliased_sort_key_named_like_gsi_pk_does_not_leak() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let gsi_body = json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "KeyConditionExpression": "#gpk = :blocked AND #org = :allowed",
        "ExpressionAttributeNames": {
            "#gpk": "org",
            "#org": "created_at"
        },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "org-evil" },
            ":allowed": { "S": "org-good" }
        }
    });
    assert_eq!(
        extract_for_table(TargetOp::Query, "tenants", &gsi_body, executor.as_ref()),
        vec!["org-evil"]
    );

    let unknown_gsi_body = json!({
        "TableName": "tenants",
        "IndexName": "nonexistent_gsi",
        "KeyConditionExpression": "tenant = :pk",
        "ExpressionAttributeValues": { ":pk": { "S": "tenant-good" } }
    });
    assert!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &unknown_gsi_body,
            executor.as_ref()
        )
        .is_empty(),
        "unknown IndexName must fail closed"
    );
}

#[test]
fn query_valid_sort_key_predicates_and_exclusive_start_key() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let between_body = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#tenant BETWEEN :low AND :high AND #pk = :pk",
        "ExpressionAttributeNames": {
            "#pk": "tenant",
            "#tenant": "id"
        },
        "ExpressionAttributeValues": {
            ":pk": { "S": "tenant-1" },
            ":low": { "S": "a" },
            ":high": { "S": "z" }
        }
    });
    assert_eq!(
        extract_for_table(TargetOp::Query, "tenants", &between_body, executor.as_ref()),
        vec!["tenant-1"]
    );

    let begins_with_body = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :pk AND begins_with(#tenant, :prefix)",
        "ExpressionAttributeNames": {
            "#pk": "tenant",
            "#tenant": "id"
        },
        "ExpressionAttributeValues": {
            ":pk": { "S": "tenant-2" },
            ":prefix": { "S": "ord-" }
        }
    });
    assert_eq!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &begins_with_body,
            executor.as_ref()
        ),
        vec!["tenant-2"]
    );

    let paginated_body = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
        "ExpressionAttributeNames": {
            "#pk": "tenant",
            "#tenant": "id"
        },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "tenant-evil" },
            ":allowed": { "S": "tenant-good" }
        },
        "ExclusiveStartKey": {
            "tenant": { "S": "tenant-page" },
            "id": { "S": "id-1" }
        }
    });
    assert_eq!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &paginated_body,
            executor.as_ref()
        ),
        vec!["tenant-evil", "tenant-page"]
    );

    let start_key_only = json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "ExclusiveStartKey": {
            "tenant": { "S": "tenant-ignored" },
            "org": { "S": "org-page" }
        }
    });
    assert_eq!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &start_key_only,
            executor.as_ref()
        ),
        vec!["org-page"]
    );
}

#[test]
fn query_ambiguous_or_malformed_expressions_fail_closed() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let cases = [
        ("unresolved alias", "#pk = :v AND #missing = :s"),
        ("duplicate pk", "tenant = :v AND #pk = :s"),
        ("or predicate", "#pk = :v OR #pk = :s"),
        ("not predicate", "NOT #pk = :v"),
        ("non-eq pk comparison", "#pk > :v"),
        ("pk not-equal", "#pk <> :v"),
        ("pk between", "#pk BETWEEN :v AND :s"),
        ("pk begins_with", "begins_with(#pk, :v)"),
        ("missing pk clause", "#tenant = :v"),
        ("nested path", "nested.tenant = :v"),
        ("double equals", "tenant == :v"),
        ("three clauses", "tenant = :v AND id > :s AND id < :v"),
    ];

    for (label, expr) in cases {
        let body = json!({
            "TableName": "tenants",
            "KeyConditionExpression": expr,
            "ExpressionAttributeNames": {
                "#pk": "tenant",
                "#tenant": "id"
            },
            "ExpressionAttributeValues": {
                ":v": { "S": "tenant-good" },
                ":s": { "S": "tenant-other" }
            }
        });
        let keys = extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref());
        assert!(
            keys.is_empty(),
            "ambiguous/malformed case '{label}' ({expr}) must fail closed, got {keys:?}"
        );
    }
}

#[tokio::test]
async fn for_any_value_leading_keys_denies_disallowed_table_partition_with_aliased_sort_key() {
    let policy = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "dynamodb:Query",
                "Resource": "arn:aws:dynamodb:*:*:table/tenants",
                "Condition": {
                    "ForAnyValue:StringEquals": {
                        "dynamodb:LeadingKeys": ["tenant-good"]
                    }
                }
            }
        ]
    }"#;
    let (verifier, access_key, secret_key) = make_auth_verifier(Some(policy)).await;
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());
    let amz_date = "20260410T120000Z";
    let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();

    // Attack: #pk -> tenant (tenant-evil), #tenant -> id (tenant-good).
    // Must NOT include tenant-good in LeadingKeys, so ForAnyValue:StringEquals denies.
    let attack_body = Arc::new(json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
        "ExpressionAttributeNames": {
            "#pk": "tenant",
            "#tenant": "id"
        },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "tenant-evil" },
            ":allowed": { "S": "tenant-good" }
        }
    }));
    let (attack_raw, attack_headers) =
        signed_query(&access_key, &secret_key, amz_date, attack_body.as_ref());
    let attack_req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &attack_headers,
        body: &attack_raw,
    };
    let attack_ctx = TableAuthContext {
        op: Some(TargetOp::Query),
        body: Some(&attack_body),
        executor: Some(&executor),
        source_ip: None,
        secure_transport: None,
    };
    let err = verifier
        .verify_and_authorize_ctx_at(
            attack_req,
            "dynamodb:Query",
            Some("tenants"),
            false,
            &attack_ctx,
            now_secs,
        )
        .await
        .expect_err("disallowed partition must be denied even when aliased sort key matches");
    assert_eq!(err.code, DynamoErrorCode::AccessDeniedException);

    // Legitimate query targeting tenant-good must still be allowed.
    let allowed_body = Arc::new(json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :allowed AND #tenant = :sk",
        "ExpressionAttributeNames": {
            "#pk": "tenant",
            "#tenant": "id"
        },
        "ExpressionAttributeValues": {
            ":allowed": { "S": "tenant-good" },
            ":sk": { "S": "item-1" }
        }
    }));
    let (allowed_raw, allowed_headers) =
        signed_query(&access_key, &secret_key, amz_date, allowed_body.as_ref());
    let allowed_req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &allowed_headers,
        body: &allowed_raw,
    };
    let allowed_ctx = TableAuthContext {
        op: Some(TargetOp::Query),
        body: Some(&allowed_body),
        executor: Some(&executor),
        source_ip: None,
        secure_transport: None,
    };
    verifier
        .verify_and_authorize_ctx_at(
            allowed_req,
            "dynamodb:Query",
            Some("tenants"),
            false,
            &allowed_ctx,
            now_secs,
        )
        .await
        .expect("authorized partition with aliased sort key must allow");
}

#[tokio::test]
async fn for_any_value_leading_keys_denies_disallowed_gsi_partition_with_aliased_sort_key() {
    let policy = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "dynamodb:Query",
                "Resource": "arn:aws:dynamodb:*:*:table/tenants",
                "Condition": {
                    "ForAnyValue:StringEquals": {
                        "dynamodb:LeadingKeys": ["org-good"]
                    }
                }
            }
        ]
    }"#;
    let (verifier, access_key, secret_key) = make_auth_verifier(Some(policy)).await;
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());
    let amz_date = "20260410T120000Z";
    let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();

    // Attack on GSI by_org: #gpk -> org (org-evil), #org -> created_at (org-good).
    let attack_body = Arc::new(json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "KeyConditionExpression": "#gpk = :blocked AND #org = :allowed",
        "ExpressionAttributeNames": {
            "#gpk": "org",
            "#org": "created_at"
        },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "org-evil" },
            ":allowed": { "S": "org-good" }
        }
    }));
    let (attack_raw, attack_headers) =
        signed_query(&access_key, &secret_key, amz_date, attack_body.as_ref());
    let attack_req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &attack_headers,
        body: &attack_raw,
    };
    let attack_ctx = TableAuthContext {
        op: Some(TargetOp::Query),
        body: Some(&attack_body),
        executor: Some(&executor),
        source_ip: None,
        secure_transport: None,
    };
    let err = verifier
        .verify_and_authorize_ctx_at(
            attack_req,
            "dynamodb:Query",
            Some("tenants"),
            false,
            &attack_ctx,
            now_secs,
        )
        .await
        .expect_err("disallowed GSI partition must be denied even when aliased sort key matches");
    assert_eq!(err.code, DynamoErrorCode::AccessDeniedException);

    // Legitimate GSI query targeting org-good must allow.
    let allowed_body = Arc::new(json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "KeyConditionExpression": "#gpk = :allowed AND begins_with(#org, :prefix)",
        "ExpressionAttributeNames": {
            "#gpk": "org",
            "#org": "created_at"
        },
        "ExpressionAttributeValues": {
            ":allowed": { "S": "org-good" },
            ":prefix": { "S": "2026-" }
        }
    }));
    let (allowed_raw, allowed_headers) =
        signed_query(&access_key, &secret_key, amz_date, allowed_body.as_ref());
    let allowed_req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &allowed_headers,
        body: &allowed_raw,
    };
    let allowed_ctx = TableAuthContext {
        op: Some(TargetOp::Query),
        body: Some(&allowed_body),
        executor: Some(&executor),
        source_ip: None,
        secure_transport: None,
    };
    verifier
        .verify_and_authorize_ctx_at(
            allowed_req,
            "dynamodb:Query",
            Some("tenants"),
            false,
            &allowed_ctx,
            now_secs,
        )
        .await
        .expect("authorized GSI partition with aliased sort key must allow");
}
