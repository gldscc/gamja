//! Declarative `_gamja.{idp,vault}.*` platform-managed table schemas and `TablePort` helpers.
//!
//! Zero `StateStore` dependencies and zero `if standalone / else cluster` storage dual-branching:
//! both standalone `TableEngine` and cluster `PooledTableClient::for_platform` implement
//! `contracts::table::{TablePort, PlatformTableEnsurePort, PartitionDirectoryPort}`.

use contracts::table::{
    AttributeType, AttributeValue, ConditionExpr, DeleteItemReq, EnsurePlatformTableSpec,
    EnsurePlatformTablesRequest, GetItemReq, GlobalSecondaryIndex, Item, KeyAttribute,
    KeyCondition, KeyScalar, KeySchema, MAX_PLATFORM_ITEM_BYTES, PartitionDirectoryPort,
    PlatformService, PlatformTableEnsurePort, Projection, PutItemReq, QueryReq, ReturnValues,
    ScanReq, TableId, TableKey, TableName, TablePort, TtlSpec,
};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, sync::Arc};

pub const TABLE_IDP_DIRECTORY: &str = "_gamja.idp.directory";
pub const TABLE_IDP_TOKENS: &str = "_gamja.idp.tokens";
pub const TABLE_VAULT_SECRETS: &str = "_gamja.vault.secrets";
pub const TABLE_VAULT_KMS_AUDIT: &str = "_gamja.vault.kms_audit";
pub const TTL_ATTR: &str = "expires_at_sec";

/// Resolved `TableId` handles for all 4 `gamja-id` platform-managed tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultTables {
    pub idp_directory: TableId,
    pub idp_tokens: TableId,
    pub vault_secrets: TableId,
    pub vault_kms_audit: TableId,
}

fn str_attr(name: &str) -> KeyAttribute {
    KeyAttribute {
        name: name.to_owned(),
        kind: AttributeType::String,
    }
}

fn gsi(name: &str, pk_name: &str) -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: str_attr(pk_name),
            sort_key: Some(str_attr("sk")),
        },
        projection: Projection::All,
    }
}

fn ttl() -> Option<TtlSpec> {
    Some(TtlSpec {
        attr_name: TTL_ATTR.to_owned(),
        enabled: true,
    })
}

/// Canonical declarative [`EnsurePlatformTablesRequest`] for all 4 `gamja-id` tables.
pub fn platform_table_specs() -> EnsurePlatformTablesRequest {
    let base_ks = KeySchema {
        partition_key: str_attr("pk"),
        sort_key: Some(str_attr("sk")),
    };
    EnsurePlatformTablesRequest {
        tables: vec![
            EnsurePlatformTableSpec {
                name: TABLE_IDP_DIRECTORY.to_owned(),
                service: PlatformService::Idp,
                key_schema: base_ks.clone(),
                lsis: Vec::new(),
                gsis: vec![
                    gsi("gsi_email", "gsi_email_pk"),
                    gsi("gsi_client_id", "gsi_client_id_pk"),
                    gsi("gsi_tenant_group", "gsi_tenant_group_pk"),
                ],
                ttl: ttl(),
            },
            EnsurePlatformTableSpec {
                name: TABLE_IDP_TOKENS.to_owned(),
                service: PlatformService::Idp,
                key_schema: base_ks.clone(),
                lsis: Vec::new(),
                gsis: vec![gsi("gsi_family_id", "gsi_family_id_pk")],
                ttl: ttl(),
            },
            EnsurePlatformTableSpec {
                name: TABLE_VAULT_SECRETS.to_owned(),
                service: PlatformService::Vault,
                key_schema: base_ks.clone(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: ttl(),
            },
            EnsurePlatformTableSpec {
                name: TABLE_VAULT_KMS_AUDIT.to_owned(),
                service: PlatformService::Vault,
                key_schema: base_ks,
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
        ],
    }
}

/// Idempotently ensure the 4 `_gamja.{idp,vault}.*` tables and verify partition readiness.
pub fn ensure_vault_tables(
    ensure: &dyn PlatformTableEnsurePort,
    dir: &dyn PartitionDirectoryPort,
) -> Result<VaultTables> {
    let req = platform_table_specs();
    let reply = ensure.ensure_platform_tables(&req)?;
    let mut idp_directory = None;
    let mut idp_tokens = None;
    let mut vault_secrets = None;
    let mut vault_kms_audit = None;

    for ensured in reply.tables {
        let tn = TableName::parse(&ensured.name)?;
        let schema = dir.get_table_schema_by_name(&tn)?;
        let _ = dir.get_directory(schema.id)?;
        match ensured.name.as_str() {
            TABLE_IDP_DIRECTORY => idp_directory = Some(schema.id),
            TABLE_IDP_TOKENS => idp_tokens = Some(schema.id),
            TABLE_VAULT_SECRETS => vault_secrets = Some(schema.id),
            TABLE_VAULT_KMS_AUDIT => vault_kms_audit = Some(schema.id),
            _ => {}
        }
    }
    Ok(VaultTables {
        idp_directory: idp_directory
            .ok_or_else(|| Error::backend_message("missing _gamja.idp.directory"))?,
        idp_tokens: idp_tokens
            .ok_or_else(|| Error::backend_message("missing _gamja.idp.tokens"))?,
        vault_secrets: vault_secrets
            .ok_or_else(|| Error::backend_message("missing _gamja.vault.secrets"))?,
        vault_kms_audit: vault_kms_audit
            .ok_or_else(|| Error::backend_message("missing _gamja.vault.kms_audit"))?,
    })
}

/// Thin typed CRUD/query helper wrapping an `Arc<dyn TablePort>` and [`VaultTables`].
#[derive(Clone)]
pub struct VaultStore {
    pub table: Arc<dyn TablePort>,
    pub ids: VaultTables,
}

impl VaultStore {
    pub fn new(table: Arc<dyn TablePort>, ids: VaultTables) -> Self {
        Self { table, ids }
    }

    pub fn put_json<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        extra: impl FnOnce(&mut Item),
    ) -> Result<()> {
        let json = serde_json::to_string(value).map_err(Error::backend)?;
        let mut item = BTreeMap::new();
        item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
        item.insert("sk".to_owned(), AttributeValue::S(sk.to_owned()));
        item.insert("payload".to_owned(), AttributeValue::S(json));
        extra(&mut item);
        let req = PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.table.put_item(&req)?;
        Ok(())
    }

    pub fn put_json_if_absent<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        extra: impl FnOnce(&mut Item),
    ) -> Result<()> {
        let json = serde_json::to_string(value).map_err(Error::backend)?;
        let mut item = BTreeMap::new();
        item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
        item.insert("sk".to_owned(), AttributeValue::S(sk.to_owned()));
        item.insert("payload".to_owned(), AttributeValue::S(json));
        extra(&mut item);
        let req = PutItemReq {
            table_id,
            item,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.table.put_item(&req)?;
        Ok(())
    }

    pub fn get_item(&self, table_id: TableId, pk: &str, sk: &str) -> Result<Option<Item>> {
        let resp = self.table.get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        Ok(resp.item)
    }

    pub fn get_json<T: DeserializeOwned>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
    ) -> Result<Option<T>> {
        let Some(item) = self.get_item(table_id, pk, sk)? else {
            return Ok(None);
        };
        decode_payload(&item).map(Some)
    }

    pub fn delete_item(&self, table_id: TableId, pk: &str, sk: &str) -> Result<()> {
        self.table.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    pub fn query_pk(
        &self,
        table_id: TableId,
        pk: &str,
        sk_prefix: Option<&str>,
        forward: bool,
        limit: usize,
    ) -> Result<Vec<Item>> {
        let mut expr_attr_values = BTreeMap::new();
        expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
        let expression = if let Some(prefix) = sk_prefix {
            expr_attr_values.insert(":skp".to_owned(), AttributeValue::S(prefix.to_owned()));
            "pk = :pk AND begins_with(sk, :skp)".to_owned()
        } else {
            "pk = :pk".to_owned()
        };
        let resp = self.table.query(&QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: forward,
            limit: limit.clamp(1, 1024),
            exclusive_start_key: None,
        })?;
        Ok(resp.items)
    }

    pub fn query_gsi(
        &self,
        table_id: TableId,
        index_name: &str,
        pk_attr: &str,
        pk_val: &str,
        limit: usize,
    ) -> Result<Vec<Item>> {
        let resp = self.table.query(&QueryReq {
            table_id,
            index_name: Some(index_name.to_owned()),
            key_condition: KeyCondition {
                expression: "#gpk = :v".to_owned(),
                expr_attr_names: BTreeMap::from([("#gpk".to_owned(), pk_attr.to_owned())]),
                expr_attr_values: BTreeMap::from([(
                    ":v".to_owned(),
                    AttributeValue::S(pk_val.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: limit.clamp(1, 1024),
            exclusive_start_key: None,
        })?;
        Ok(resp.items)
    }

    pub fn scan_all(&self, table_id: TableId, limit: usize) -> Result<Vec<Item>> {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.table.scan(&ScanReq {
                table_id,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                segment: 0,
                total_segments: 1,
                limit: limit.clamp(1, 1024),
                exclusive_start_key: cursor,
            })?;
            all.extend(page.items);
            if all.len() >= limit || page.last_evaluated_key.is_none() {
                break;
            }
            cursor = page.last_evaluated_key;
        }
        Ok(all)
    }
}

/// Extract and deserialize the JSON `payload` string attribute from a table [`Item`].
pub fn decode_payload<T: DeserializeOwned>(item: &Item) -> Result<T> {
    let Some(AttributeValue::S(raw)) = item.get("payload") else {
        return Err(Error::corruption("missing string payload in vault item"));
    };
    serde_json::from_str(raw).map_err(|_| Error::corruption("corrupt JSON payload in vault item"))
}

/// Set `expires_at_sec` TTL attribute on an [`Item`] when `expires_at_sec` is `Some`.
pub fn set_ttl(item: &mut Item, expires_at_sec: Option<u64>) {
    if let Some(exp) = expires_at_sec {
        item.insert(TTL_ATTR.to_owned(), AttributeValue::N(exp.to_string()));
    }
}
