//! Expression wire contracts and bounded single-item / query / scan DTOs.

pub use super::dto::*;
use super::{
    item::{AttributeValue, Item, MAX_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::{TableId, TableSchema, validate_dynamo_identifier},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum byte length of a DynamoDB-style expression string (`4 KiB`).
pub const MAX_EXPR_BYTES: usize = 4096;

/// Maximum `#name` placeholder entries in a single expression attribute-name map.
pub const MAX_EXPR_ATTR_NAMES: usize = 256;

/// Maximum `:value` placeholder entries in a single expression attribute-value map.
pub const MAX_EXPR_ATTR_VALUES: usize = 256;

/// Maximum items returned by a single `Query` or `Scan` page.
pub const MAX_QUERY_LIMIT: usize = 1024;

/// Maximum parallel scan segments allowed on `ScanReq`.
pub const MAX_SCAN_SEGMENTS: u32 = 1024;

pub(crate) fn validate_expr_maps(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<()> {
    validate_expr_maps_with_limit(expr, names, values, MAX_ITEM_BYTES)
}

pub(crate) fn validate_expr_maps_with_limit(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
    max_attr_bytes: usize,
) -> Result<()> {
    if expr.is_empty() || expr.len() > MAX_EXPR_BYTES {
        return Err(Error::InvalidArgument(
            "expression string must be 1..=4096 UTF-8 bytes".into(),
        ));
    }
    validate_attr_names_map(names)?;
    if values.len() > MAX_EXPR_ATTR_VALUES {
        return Err(Error::InvalidArgument(
            "expression attribute values map exceeds 256 entries".into(),
        ));
    }
    for (k, v) in values {
        if k.len() < 2 || k.len() > 255 || !k.starts_with(':') {
            return Err(Error::InvalidArgument(
                "expression attribute value placeholder must start with ':'".into(),
            ));
        }
        v.validate_with_limit(max_attr_bytes)?;
    }
    Ok(())
}

pub(crate) fn validate_attr_names_map(names: &BTreeMap<String, String>) -> Result<()> {
    if names.len() > MAX_EXPR_ATTR_NAMES {
        return Err(Error::InvalidArgument(
            "expression attribute names map exceeds 256 entries".into(),
        ));
    }
    for (k, v) in names {
        if k.len() < 2 || k.len() > 255 || !k.starts_with('#') {
            return Err(Error::InvalidArgument(
                "expression attribute name placeholder must start with '#'".into(),
            ));
        }
        if v.is_empty() || v.len() > 255 {
            return Err(Error::InvalidArgument(
                "expression attribute target name must be 1..=255 bytes".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_projection_opt(projection: Option<&str>) -> Result<()> {
    if let Some(p) = projection
        && (p.is_empty() || p.len() > MAX_EXPR_BYTES)
    {
        return Err(Error::InvalidArgument(
            "projection expression must be 1..=4096 UTF-8 bytes".into(),
        ));
    }
    Ok(())
}

macro_rules! define_expr_struct {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            pub expression: String,
            pub expr_attr_names: BTreeMap<String, String>,
            pub expr_attr_values: BTreeMap<String, AttributeValue>,
        }

        impl $name {
            pub fn validate(&self) -> Result<()> {
                validate_expr_maps(
                    &self.expression,
                    &self.expr_attr_names,
                    &self.expr_attr_values,
                )
            }

            pub fn validate_with_limit(&self, max_attr_bytes: usize) -> Result<()> {
                validate_expr_maps_with_limit(
                    &self.expression,
                    &self.expr_attr_names,
                    &self.expr_attr_values,
                    max_attr_bytes,
                )
            }
        }
    };
}

define_expr_struct!(
    /// Key condition expression for `QueryReq` (`pk = :pk [AND sk ...]`).
    KeyCondition
);
define_expr_struct!(
    /// Conditional write guard expression (`Put`, `Update`, `Delete`, `ConditionCheck`).
    ConditionExpr
);
define_expr_struct!(
    /// Post-read filter expression for `Query`, `Scan`, and `VectorQuery`.
    FilterExpr
);
define_expr_struct!(
    /// Mutation expression (`SET`, `REMOVE`, `ADD`, `DELETE`) for `UpdateItem`.
    UpdateExpr
);

/// Controls which item attributes a mutation returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReturnValues {
    #[default]
    None,
    AllOld,
    AllNew,
    UpdatedOld,
    UpdatedNew,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutItemReq {
    pub table_id: TableId,
    pub item: Item,
    pub condition: Option<ConditionExpr>,
    pub return_values: ReturnValues,
}

impl PutItemReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.table_id.validate()?;
        validate_item_with_limit(&self.item, max_item_bytes)?;
        if let Some(cond) = &self.condition {
            cond.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutItemResp {
    pub attributes: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetItemReq {
    pub table_id: TableId,
    pub key: TableKey,
    pub consistent_read: bool,
    pub projection_expr: Option<String>,
    pub expr_attr_names: BTreeMap<String, String>,
}

impl GetItemReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.key.validate()?;
        validate_projection_opt(self.projection_expr.as_deref())?;
        validate_attr_names_map(&self.expr_attr_names)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GetItemResp {
    pub item: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateItemReq {
    pub table_id: TableId,
    pub key: TableKey,
    pub update: UpdateExpr,
    pub condition: Option<ConditionExpr>,
    pub return_values: ReturnValues,
}

impl UpdateItemReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.table_id.validate()?;
        self.key.validate()?;
        self.update.validate_with_limit(max_item_bytes)?;
        if let Some(cond) = &self.condition {
            cond.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateItemResp {
    pub attributes: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeleteItemReq {
    pub table_id: TableId,
    pub key: TableKey,
    pub condition: Option<ConditionExpr>,
    pub return_values: ReturnValues,
}

impl DeleteItemReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.key.validate()?;
        if let Some(cond) = &self.condition {
            cond.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeleteItemResp {
    pub attributes: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryReq {
    pub table_id: TableId,
    pub index_name: Option<String>,
    pub key_condition: KeyCondition,
    pub filter: Option<FilterExpr>,
    pub projection_expr: Option<String>,
    #[serde(default)]
    pub expr_attr_names: BTreeMap<String, String>,
    pub consistent_read: bool,
    pub scan_index_forward: bool,
    pub limit: usize,
    pub exclusive_start_key: Option<TableKey>,
}

impl QueryReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        if let Some(idx) = &self.index_name {
            validate_dynamo_identifier(idx, "index name must be 3..=255 ASCII [a-zA-Z0-9_.-]")?;
        }
        self.key_condition.validate()?;
        if let Some(filter) = &self.filter {
            filter.validate()?;
        }
        validate_projection_opt(self.projection_expr.as_deref())?;
        validate_attr_names_map(&self.expr_attr_names)?;
        if self.limit == 0 || self.limit > MAX_QUERY_LIMIT {
            return Err(Error::InvalidArgument(
                "query limit must be within 1..=1024".into(),
            ));
        }
        if let Some(start) = &self.exclusive_start_key {
            start.validate()?;
        }
        Ok(())
    }

    /// Extract the order-encoded base-table partition key from an equality predicate in
    /// `key_condition` (`pk = :v` or `#alias = :v`) for base-table and LSI queries.
    ///
    /// Returns `None` for GSI queries (whose partition key differs from the base table's
    /// partition boundaries) or when no equality predicate on the base partition key is found.
    pub fn extract_base_partition_key_bytes(&self, schema: &TableSchema) -> Option<Vec<u8>> {
        if let Some(idx) = &self.index_name
            && !schema.lsis.iter().any(|lsi| lsi.name == *idx)
        {
            return None;
        }
        self.extract_eq_key_bytes(
            &schema.key_schema.partition_key.name,
            schema.key_schema.partition_key.kind,
        )
    }

    /// Extract `(gsi_index_name, order_encoded_gsi_pk)` from an equality predicate in
    /// `key_condition` (`gsi_pk = :v` or `#alias = :v`) when querying a Global Secondary Index.
    ///
    /// Returns `None` for base-table/LSI queries or when no matching equality predicate exists.
    pub fn extract_gsi_partition_key_bytes<'a>(
        &'a self,
        schema: &'a TableSchema,
    ) -> Option<(&'a str, Vec<u8>)> {
        let idx_name = self.index_name.as_deref()?;
        let gsi = schema.gsis.iter().find(|g| g.name == idx_name)?;
        let pk_bytes = self.extract_eq_key_bytes(
            &gsi.key_schema.partition_key.name,
            gsi.key_schema.partition_key.kind,
        )?;
        Some((gsi.name.as_str(), pk_bytes))
    }

    fn extract_eq_key_bytes(
        &self,
        pk_name: &str,
        expected_kind: super::schema::AttributeType,
    ) -> Option<Vec<u8>> {
        let mut candidates = vec![pk_name];
        for (alias, target) in self
            .key_condition
            .expr_attr_names
            .iter()
            .chain(self.expr_attr_names.iter())
        {
            if target == pk_name {
                candidates.push(alias.as_str());
            }
        }
        let expr = &self.key_condition.expression;
        let bytes = expr.as_bytes();
        for ident in candidates {
            let mut search_from = 0;
            while let Some(rel) = expr[search_from..].find(ident) {
                let start = search_from + rel;
                let end = start + ident.len();
                let before_ok = start == 0
                    || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
                let after_ok = end == bytes.len()
                    || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
                let after = expr[end..].trim_start();
                if before_ok
                    && after_ok
                    && let Some(rhs_raw) = after.strip_prefix('=')
                    && !rhs_raw.starts_with('=')
                {
                    let rhs = rhs_raw.trim_start();
                    if rhs.starts_with(':') {
                        let token_len = rhs
                            .bytes()
                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b':')
                            .count();
                        if let Some(attr) =
                            self.key_condition.expr_attr_values.get(&rhs[..token_len])
                            && let Ok(scalar) = attr.as_key_scalar(expected_kind)
                        {
                            return scalar.encode_order_key().ok();
                        }
                    }
                }
                search_from = end;
            }
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryResp {
    pub items: Vec<Item>,
    pub last_evaluated_key: Option<TableKey>,
    pub scanned_count: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanReq {
    pub table_id: TableId,
    pub index_name: Option<String>,
    pub filter: Option<FilterExpr>,
    pub projection_expr: Option<String>,
    #[serde(default)]
    pub expr_attr_names: BTreeMap<String, String>,
    pub consistent_read: bool,
    pub segment: u32,
    pub total_segments: u32,
    pub limit: usize,
    pub exclusive_start_key: Option<TableKey>,
}

impl ScanReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        if let Some(idx) = &self.index_name {
            validate_dynamo_identifier(idx, "index name must be 3..=255 ASCII [a-zA-Z0-9_.-]")?;
        }
        if let Some(filter) = &self.filter {
            filter.validate()?;
        }
        validate_projection_opt(self.projection_expr.as_deref())?;
        validate_attr_names_map(&self.expr_attr_names)?;
        if self.total_segments == 0
            || self.total_segments > MAX_SCAN_SEGMENTS
            || self.segment >= self.total_segments
        {
            return Err(Error::InvalidArgument(
                "scan segment must satisfy 0 <= segment < total_segments <= 1024".into(),
            ));
        }
        if self.limit == 0 || self.limit > MAX_QUERY_LIMIT {
            return Err(Error::InvalidArgument(
                "scan limit must be within 1..=1024".into(),
            ));
        }
        if let Some(start) = &self.exclusive_start_key {
            start.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanResp {
    pub items: Vec<Item>,
    pub last_evaluated_key: Option<TableKey>,
    pub scanned_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{
        AttributeType, GlobalSecondaryIndex, KeyAttribute, KeyScalar, KeySchema,
        LocalSecondaryIndex, Projection, ProvisionedThroughput, TableOwnership,
    };

    fn test_schema() -> TableSchema {
        TableSchema {
            id: TableId(1),
            name: "orders".into(),
            ownership: TableOwnership::User,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".into(),
                    kind: AttributeType::String,
                }),
            },
            lsis: vec![LocalSecondaryIndex {
                name: "lsi_ts".into(),
                sort_key: KeyAttribute {
                    name: "ts".into(),
                    kind: AttributeType::Number,
                },
                projection: Projection::All,
            }],
            gsis: vec![GlobalSecondaryIndex {
                name: "gsi_status".into(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "status".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                projection: Projection::All,
            }],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn extract_base_partition_key_bytes_handles_base_alias_lsi_and_skips_gsi() {
        let schema = test_schema();
        let expected = KeyScalar::String("acct-42".into())
            .encode_order_key()
            .unwrap();

        let base_req = QueryReq {
            table_id: TableId(1),
            index_name: None,
            key_condition: KeyCondition {
                expression: "#p = :v AND sk > :s".into(),
                expr_attr_names: BTreeMap::from([("#p".into(), "pk".into())]),
                expr_attr_values: BTreeMap::from([
                    (":v".into(), AttributeValue::S("acct-42".into())),
                    (":s".into(), AttributeValue::S("2026".into())),
                ]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        };
        assert_eq!(
            base_req.extract_base_partition_key_bytes(&schema),
            Some(expected.clone())
        );

        let mut lsi_req = base_req.clone();
        lsi_req.index_name = Some("lsi_ts".into());
        assert_eq!(
            lsi_req.extract_base_partition_key_bytes(&schema),
            Some(expected)
        );

        let mut gsi_req = base_req;
        gsi_req.index_name = Some("gsi_status".into());
        assert_eq!(gsi_req.extract_base_partition_key_bytes(&schema), None);
    }
}
