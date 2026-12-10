//! Deterministic `K = 4` multi-shard regression tests proving `gamja-agent` startup
//! fails closed when any pre-#599 legacy `lambda` durable state is present and succeeds
//! cleanly on a fresh cluster.

use super::k4_harness::K4AgentNode;
use contracts::{
    sqs::SYSTEM_QUEUE_NAMESPACE,
    storage::{KvBatchOp, encode_tkv1_ops},
    table::{
        AttributeValue, EnsurePlatformTablesRequest, PlatformTableEnsurePort, PutItemReq,
        ReturnValues, TableId, TablePort,
        platform_specs::{SQS_QUEUES_TABLE, sqs_queues_spec},
    },
};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::collections::BTreeMap;

const LEGACY_LAMBDA_TABLES: &[&str] = &[
    "_gamja.lambda.functions",
    "_gamja.lambda.versions",
    "_gamja.lambda.aliases",
    "_gamja.lambda.event_invoke_configs",
];

/// Persist a realistic pre-#599 `table_names/<legacy_name>` pointer and `tables/<id>` record
/// directly into the primary shard's KV store so `get_table_schema_by_name` hits on-disk state.
fn seed_legacy_table_on_primary_shard(
    fixture: &K4AgentNode,
    id: u64,
    table_name: &str,
) -> Result<()> {
    let primary_shard = fixture.node().microstore_router().primary_shard();
    let table_id = TableId(id);

    let mut name_suffix = Vec::with_capacity(12 + table_name.len());
    name_suffix.extend_from_slice(b"table_names/");
    name_suffix.extend_from_slice(table_name.as_bytes());
    let name_key = table::keys::global_meta_key(&name_suffix)?;

    let mut id_suffix = Vec::with_capacity(15);
    id_suffix.extend_from_slice(b"tables/");
    id_suffix.extend_from_slice(&table_id.get().to_be_bytes());
    let id_key = table::keys::global_meta_key(&id_suffix)?;

    let local_schema_key = table::keys::meta_key(table_id, b"schema")?;
    let id_bytes = table_id.get().to_be_bytes();
    let payload = encode_tkv1_ops(
        [
            KvBatchOp::Put(&name_key, &id_bytes),
            KvBatchOp::Put(&id_key, b"legacy-pre-599-schema-frame"),
            KvBatchOp::Put(&local_schema_key, b"legacy-pre-599-schema-frame"),
        ],
        192,
    )?;
    primary_shard
        .kv_durability()
        .commit_kv_ops(DatasetId::SYSTEM.0, &payload)?;
    Ok(())
}

#[test]
fn clean_k4_agent_starts_and_restarts_without_legacy_lambda_state() -> Result<()> {
    let mut fixture = K4AgentNode::start("legacy-lambda-clean")?;
    fixture.restart()?;
    Ok(())
}

#[test]
fn k4_agent_refuses_startup_when_legacy_lambda_table_exists() -> Result<()> {
    for (idx, table_name) in LEGACY_LAMBDA_TABLES.iter().enumerate() {
        let mut fixture = K4AgentNode::start(&format!("legacy-lambda-tbl-{idx}"))?;
        seed_legacy_table_on_primary_shard(&fixture, 7000 + idx as u64, table_name)?;

        let err = fixture
            .restart()
            .expect_err("agent startup must fail closed when legacy lambda table exists");
        match err {
            Error::InvalidArgument(msg) => {
                assert!(
                    msg.contains(table_name) && msg.contains("fresh install required"),
                    "unexpected error message for {table_name}: {msg}"
                );
            }
            other => panic!("expected InvalidArgument for {table_name}, got {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn k4_agent_refuses_startup_when_legacy_lambda_async_queue_exists() -> Result<()> {
    let mut fixture = K4AgentNode::start("legacy-lambda-sqs")?;
    {
        let router = fixture.node().table_router().unwrap();
        let reply = router.ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![sqs_queues_spec()],
        })?;
        let queues_table_id = reply
            .tables
            .into_iter()
            .find(|t| t.name == SQS_QUEUES_TABLE)
            .expect("sqs queues table ensured")
            .table_id;

        let item = BTreeMap::from([
            (
                "namespace".into(),
                AttributeValue::S(SYSTEM_QUEUE_NAMESPACE.into()),
            ),
            (
                "queue_name".into(),
                AttributeValue::S("_gamja.lambda.async".into()),
            ),
        ]);
        router.put_item(&PutItemReq {
            table_id: queues_table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let err = fixture
        .restart()
        .expect_err("agent startup must fail closed when legacy _gamja.lambda.async queue exists");
    match err {
        Error::InvalidArgument(msg) => {
            assert!(
                msg.contains("_gamja.lambda.async") && msg.contains("fresh install required"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected InvalidArgument for legacy async queue, got {other:?}"),
    }
    Ok(())
}

#[test]
fn k4_agent_refuses_startup_when_legacy_lambda_code_object_exists() -> Result<()> {
    let mut fixture = K4AgentNode::start("legacy-lambda-obj")?;
    {
        let sys_shard = fixture
            .node()
            .microstore_router()
            .shard_for_dataset_healthy(DatasetId::SYSTEM)?;
        let legacy_scope = sys_shard.protocol_objects("lambda")?;
        legacy_scope.put_object_bytes(
            DatasetId::SYSTEM,
            "acme/hello/bundle.zip",
            b"legacy-lambda-bundle",
            ObjectCondition::Any,
            &[],
        )?;
    }

    let err = fixture
        .restart()
        .expect_err("agent startup must fail closed when legacy lambda code objects exist");
    match err {
        Error::InvalidArgument(msg) => {
            assert!(
                msg.contains("_gamja.lambda.") && msg.contains("fresh install required"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected InvalidArgument for legacy code object, got {other:?}"),
    }
    Ok(())
}
