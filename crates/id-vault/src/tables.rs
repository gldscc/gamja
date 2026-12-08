//! Declarative `_gamja.{idp,vault}.*` platform-managed table schemas and `TablePort` helpers.
//!
//! Zero `StateStore` dependencies and zero `if standalone / else cluster` storage dual-branching:
//! both standalone `TableEngine` and cluster `PooledTableClient::for_platform` implement
//! `contracts::table::{TablePort, PlatformTableEnsurePort, PartitionDirectoryPort}`.

use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, EnsurePlatformTablesRequest, GetItemReq, Item,
    KeyCondition, KeyScalar, MAX_PLATFORM_ITEM_BYTES, PartitionDirectoryPort,
    PlatformTableEnsurePort, PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TableName,
    TablePort,
    platform_specs::{
        idp_directory_spec, idp_oidc_spec, idp_tokens_spec, vault_kms_audit_spec,
        vault_secrets_spec,
    },
};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, sync::Arc};

pub const TABLE_IDP_DIRECTORY: &str = "_gamja.idp.directory";
pub const TABLE_IDP_OIDC: &str = "_gamja.idp.oidc";
pub const TABLE_IDP_TOKENS: &str = "_gamja.idp.tokens";
pub const TABLE_VAULT_SECRETS: &str = "_gamja.vault.secrets";
pub const TABLE_VAULT_KMS_AUDIT: &str = "_gamja.vault.kms_audit";
pub const TTL_ATTR: &str = "expires_at_sec";
/// Canonical internal system tenant identifier for IdP/PKI/SSH/JWKS/mail envelope DEKs.
pub(crate) const SYSTEM_TENANT: &str = "__system__";

/// Resolved `TableId` handles for all 5 `gamja-id` platform-managed tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultTables {
    pub idp_directory: TableId,
    pub idp_oidc: TableId,
    pub idp_tokens: TableId,
    pub vault_secrets: TableId,
    pub vault_kms_audit: TableId,
}

/// Canonical declarative [`EnsurePlatformTablesRequest`] for all 5 `gamja-id` tables.
pub fn platform_table_specs() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: vec![
            idp_directory_spec(),
            idp_oidc_spec(),
            idp_tokens_spec(),
            vault_secrets_spec(),
            vault_kms_audit_spec(),
        ],
    }
}

/// Idempotently ensure the 5 `_gamja.{idp,vault}.*` tables and verify partition readiness.
pub fn ensure_vault_tables(
    ensure: &dyn PlatformTableEnsurePort,
    dir: &dyn PartitionDirectoryPort,
) -> Result<VaultTables> {
    let req = platform_table_specs();
    let reply = ensure.ensure_platform_tables(&req)?;
    let mut idp_directory = None;
    let mut idp_oidc = None;
    let mut idp_tokens = None;
    let mut vault_secrets = None;
    let mut vault_kms_audit = None;

    for ensured in reply.tables {
        let tn = TableName::parse(&ensured.name)?;
        let schema = dir.get_table_schema_by_name(&tn)?;
        let _ = dir.get_directory(schema.id)?;
        match ensured.name.as_str() {
            TABLE_IDP_DIRECTORY => idp_directory = Some(schema.id),
            TABLE_IDP_OIDC => idp_oidc = Some(schema.id),
            TABLE_IDP_TOKENS => idp_tokens = Some(schema.id),
            TABLE_VAULT_SECRETS => vault_secrets = Some(schema.id),
            TABLE_VAULT_KMS_AUDIT => vault_kms_audit = Some(schema.id),
            _ => {}
        }
    }
    Ok(VaultTables {
        idp_directory: idp_directory
            .ok_or_else(|| Error::backend_message("missing _gamja.idp.directory"))?,
        idp_oidc: idp_oidc.ok_or_else(|| Error::backend_message("missing _gamja.idp.oidc"))?,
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

    pub fn put_json_if<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        condition: ConditionExpr,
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
            condition: Some(condition),
            return_values: ReturnValues::None,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.table.put_item(&req)?;
        Ok(())
    }

    pub fn delete_item_if_returning_old<T: DeserializeOwned>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        condition: ConditionExpr,
    ) -> Result<Option<T>> {
        let resp = self.table.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition: Some(condition),
            return_values: ReturnValues::AllOld,
        })?;
        resp.attributes.as_ref().map(decode_payload).transpose()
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

    pub fn get_json_with_raw<T: DeserializeOwned>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
    ) -> Result<Option<(T, String)>> {
        let Some(item) = self.get_item(table_id, pk, sk)? else {
            return Ok(None);
        };
        let raw = match item.get("payload") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => return Err(Error::corruption("missing JSON payload attribute")),
        };
        let decoded = serde_json::from_str(&raw)
            .map_err(|e| Error::corruption(format!("corrupt JSON payload: {e}")))?;
        Ok(Some((decoded, raw)))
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

    pub fn query_tenant_group(
        &self,
        gsi_pk: &str,
        sk_prefix: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Item>> {
        let mut names = BTreeMap::from([("#gpk".to_owned(), "gsi_tenant_group_pk".to_owned())]);
        let mut values = BTreeMap::from([(":v".to_owned(), AttributeValue::S(gsi_pk.to_owned()))]);
        let expression = if let Some(prefix) = sk_prefix {
            names.insert("#gsk".to_owned(), "gsi_tenant_group_sk".to_owned());
            values.insert(":p".to_owned(), AttributeValue::S(prefix.to_owned()));
            "#gpk = :v AND begins_with(#gsk, :p)".to_owned()
        } else {
            "#gpk = :v".to_owned()
        };
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let remaining = limit.saturating_sub(all.len());
            if remaining == 0 {
                break;
            }
            let page = self.table.query(&QueryReq {
                table_id: self.ids.vault_secrets,
                index_name: Some("gsi_tenant_group".to_owned()),
                key_condition: KeyCondition {
                    expression: expression.clone(),
                    expr_attr_names: names.clone(),
                    expr_attr_values: values.clone(),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: remaining.clamp(1, 1024),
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
