//! Expression wire contracts and bounded single-item / query / scan DTOs.

pub use super::dto::*;
use super::{
    item::{AttributeValue, Item, TableKey, validate_item},
    schema::{TableId, validate_dynamo_identifier},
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
        v.validate()?;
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
        self.table_id.validate()?;
        validate_item(&self.item)?;
        if let Some(cond) = &self.condition {
            cond.validate()?;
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
        self.table_id.validate()?;
        self.key.validate()?;
        self.update.validate()?;
        if let Some(cond) = &self.condition {
            cond.validate()?;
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
