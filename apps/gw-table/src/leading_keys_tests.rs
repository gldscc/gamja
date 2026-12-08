use crate::{
    auth_sigv4::{
        SigV4Credentials, SigV4Request, SigV4Verifier, TableAuthContext, sha256_hex, sign_v4,
    },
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

    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        unused()
    }
    fn directory(&self, _: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unused()
    }
    fn refresh_directory(
        &self,
        _: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unused()
    }
    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        unused()
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        unused()
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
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
        let keys = extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref()).unwrap();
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
        extract_for_table(TargetOp::Query, "tenants", &gsi_body, executor.as_ref()).unwrap(),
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
        .is_err(),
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
        extract_for_table(TargetOp::Query, "tenants", &between_body, executor.as_ref()).unwrap(),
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
        )
        .unwrap(),
        vec!["tenant-2"]
    );

    // Matching ExclusiveStartKey is accepted and yields only the effective partition key.
    let consistent_cursor_body = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :pk AND #tenant = :sk",
        "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
        "ExpressionAttributeValues": {
            ":pk": { "S": "tenant-1" },
            ":sk": { "S": "item-1" }
        },
        "ExclusiveStartKey": {
            "tenant": { "S": "tenant-1" },
            "id": { "S": "id-1" }
        }
    });
    assert_eq!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &consistent_cursor_body,
            executor.as_ref()
        )
        .unwrap(),
        vec!["tenant-1"]
    );

    // Mismatched ExclusiveStartKey must be rejected rather than merged into LeadingKeys.
    let mismatched_cursor_body = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
        "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "tenant-evil" },
            ":allowed": { "S": "tenant-good" }
        },
        "ExclusiveStartKey": {
            "tenant": { "S": "tenant-good" },
            "id": { "S": "id-1" }
        }
    });
    assert!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &mismatched_cursor_body,
            executor.as_ref()
        )
        .is_err(),
        "mismatched ExclusiveStartKey partition must be rejected"
    );

    // ExclusiveStartKey without KeyConditionExpression must fail closed.
    let start_key_only = json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "ExclusiveStartKey": {
            "tenant": { "S": "tenant-ignored" },
            "org": { "S": "org-page" }
        }
    });
    assert!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &start_key_only,
            executor.as_ref()
        )
        .is_err(),
        "ExclusiveStartKey alone without partition predicate must fail closed"
    );

    // Type-tag mismatch (N vs S) in ExclusiveStartKey must also be rejected.
    let type_mismatch_cursor = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "tenant = :pk",
        "ExpressionAttributeValues": { ":pk": { "S": "123" } },
        "ExclusiveStartKey": { "tenant": { "N": "123" } }
    });
    assert!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &type_mismatch_cursor,
            executor.as_ref()
        )
        .is_err(),
        "ExclusiveStartKey attribute type mismatch must be rejected"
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
        let res = extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref());
        assert!(
            res.is_err(),
            "ambiguous/malformed case '{label}' ({expr}) must fail closed, got {res:?}"
        );
    }
}

fn leading_keys_policy(qualifier: &str, allowed_key: &str) -> String {
    format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [{{
                "Effect": "Allow",
                "Action": "dynamodb:Query",
                "Resource": "arn:aws:dynamodb:*:*:table/tenants",
                "Condition": {{
                    "{qualifier}:StringEquals": {{
                        "dynamodb:LeadingKeys": ["{allowed_key}"]
                    }}
                }}
            }}]
        }}"#
    )
}

async fn authorize_query(
    verifier: &SigV4Verifier,
    access_key: &str,
    secret_key: &str,
    executor: &Arc<dyn PartitionExecutor>,
    body: Value,
) -> std::result::Result<(), DynamoError> {
    let amz_date = "20260410T120000Z";
    let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
    let body = Arc::new(body);
    let (raw, headers) = signed_query(access_key, secret_key, amz_date, body.as_ref());
    let req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &headers,
        body: &raw,
    };
    let ctx = TableAuthContext {
        op: Some(TargetOp::Query),
        body: Some(&body),
        executor: Some(executor),
        source_ip: None,
        secure_transport: None,
    };
    verifier
        .verify_and_authorize_ctx_at(
            req,
            "dynamodb:Query",
            Some("tenants"),
            false,
            &ctx,
            now_secs,
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn for_any_value_leading_keys_denies_disallowed_table_partition_with_aliased_sort_key() {
    let policy = leading_keys_policy("ForAnyValue", "tenant-good");
    let (verifier, access_key, secret_key) = make_auth_verifier(Some(&policy)).await;
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let err = authorize_query(
        &verifier,
        &access_key,
        &secret_key,
        &executor,
        json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":blocked": { "S": "tenant-evil" }, ":allowed": { "S": "tenant-good" } }
        }),
    )
    .await
    .expect_err("disallowed partition must be denied even when aliased sort key matches");
    assert_eq!(err.code, DynamoErrorCode::AccessDeniedException);

    authorize_query(
        &verifier,
        &access_key,
        &secret_key,
        &executor,
        json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#pk = :allowed AND #tenant = :sk",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":allowed": { "S": "tenant-good" }, ":sk": { "S": "item-1" } }
        }),
    )
    .await
    .expect("authorized partition with aliased sort key must allow");
}

#[tokio::test]
async fn for_any_value_leading_keys_denies_disallowed_gsi_partition_with_aliased_sort_key() {
    let policy = leading_keys_policy("ForAnyValue", "org-good");
    let (verifier, access_key, secret_key) = make_auth_verifier(Some(&policy)).await;
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let err = authorize_query(
        &verifier,
        &access_key,
        &secret_key,
        &executor,
        json!({
            "TableName": "tenants",
            "IndexName": "by_org",
            "KeyConditionExpression": "#gpk = :blocked AND #org = :allowed",
            "ExpressionAttributeNames": { "#gpk": "org", "#org": "created_at" },
            "ExpressionAttributeValues": { ":blocked": { "S": "org-evil" }, ":allowed": { "S": "org-good" } }
        }),
    )
    .await
    .expect_err("disallowed GSI partition must be denied even when aliased sort key matches");
    assert_eq!(err.code, DynamoErrorCode::AccessDeniedException);

    authorize_query(
        &verifier,
        &access_key,
        &secret_key,
        &executor,
        json!({
            "TableName": "tenants",
            "IndexName": "by_org",
            "KeyConditionExpression": "#gpk = :allowed AND begins_with(#org, :prefix)",
            "ExpressionAttributeNames": { "#gpk": "org", "#org": "created_at" },
            "ExpressionAttributeValues": { ":allowed": { "S": "org-good" }, ":prefix": { "S": "2026-" } }
        }),
    )
    .await
    .expect("authorized GSI partition with aliased sort key must allow");
}

#[tokio::test]
async fn query_cursor_predicate_disagreement_and_unresolved_expr_are_denied() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());
    for qualifier in ["ForAnyValue", "ForAllValues"] {
        let policy = leading_keys_policy(qualifier, "tenant-good");
        let (verifier, access_key, secret_key) = make_auth_verifier(Some(&policy)).await;

        let denied_cases = [
            (
                "allowed cursor with disallowed predicate",
                json!({
                    "TableName": "tenants",
                    "KeyConditionExpression": "tenant = :blocked",
                    "ExpressionAttributeValues": { ":blocked": { "S": "tenant-evil" } },
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
            (
                "disallowed cursor with allowed predicate",
                json!({
                    "TableName": "tenants",
                    "KeyConditionExpression": "tenant = :allowed",
                    "ExpressionAttributeValues": { ":allowed": { "S": "tenant-good" } },
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-evil" }, "id": { "S": "1" } }
                }),
            ),
            (
                "allowed cursor with unresolved expression",
                json!({
                    "TableName": "tenants",
                    "KeyConditionExpression": "#missing = :v",
                    "ExpressionAttributeValues": { ":v": { "S": "tenant-evil" } },
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
            (
                "allowed cursor with malformed expression",
                json!({
                    "TableName": "tenants",
                    "KeyConditionExpression": "tenant = :a OR tenant = :b",
                    "ExpressionAttributeValues": {
                        ":a": { "S": "tenant-evil" },
                        ":b": { "S": "tenant-good" }
                    },
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
            (
                "allowed cursor without KeyConditionExpression",
                json!({
                    "TableName": "tenants",
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
        ];

        for (label, body) in denied_cases {
            let err = authorize_query(&verifier, &access_key, &secret_key, &executor, body)
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                DynamoErrorCode::AccessDeniedException,
                "{qualifier}: {label}"
            );
        }

        // Consistent allowed cursor and predicate must still allow.
        authorize_query(
            &verifier,
            &access_key,
            &secret_key,
            &executor,
            json!({
                "TableName": "tenants",
                "KeyConditionExpression": "tenant = :allowed",
                "ExpressionAttributeValues": { ":allowed": { "S": "tenant-good" } },
                "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("{qualifier}: consistent allowed cursor must allow: {e:?}"));
    }

    // GSI cursor-and-predicate disagreement under ForAnyValue:StringEquals must also deny.
    let gsi_policy = leading_keys_policy("ForAnyValue", "org-good");
    let (verifier, access_key, secret_key) = make_auth_verifier(Some(&gsi_policy)).await;
    let err = authorize_query(
        &verifier,
        &access_key,
        &secret_key,
        &executor,
        json!({
            "TableName": "tenants",
            "IndexName": "by_org",
            "KeyConditionExpression": "org = :blocked",
            "ExpressionAttributeValues": { ":blocked": { "S": "org-evil" } },
            "ExclusiveStartKey": { "org": { "S": "org-good" }, "created_at": { "S": "2026" } }
        }),
    )
    .await
    .expect_err("GSI cursor disagreement must be denied under ForAnyValue:StringEquals");
    assert_eq!(err.code, DynamoErrorCode::AccessDeniedException);
}
