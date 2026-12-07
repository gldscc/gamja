#![forbid(unsafe_code)]
//! Partition routing and cursor helpers for User Tables, delegating JSON codecs to
//! [`contracts::table::json_codec`].

pub use contracts::table::json_codec::CreateUserTableRequest;
pub(crate) use contracts::table::json_codec::{
    document_json_to_item as json_to_item, document_json_to_table_key as json_to_table_key,
    item_to_document_json as item_to_json, parse_key_scalar_str,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{
    PartitionDirectoryPort, PartitionDirectorySnapshot, TableId, TableKey, TableSchema,
};
use model::{Error, Result};
use transport::{AgentPool, TableClient};

pub(crate) fn build_schema_from_req(req: CreateUserTableRequest) -> Result<TableSchema> {
    contracts::table::json_codec::build_user_table_schema(req, crate::shared::now_ms())
}

pub(crate) fn primary_table_client(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
) -> Result<TableClient> {
    if let Some(d) = dir
        && let Some(first) = d.partitions.first()
        && let Ok(client) = pool.table_client_for_group(first.group_id)
    {
        return Ok(client);
    }
    pool.table_client()
}

pub(crate) fn client_for_key(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    table_id: TableId,
    key: &TableKey,
) -> Result<TableClient> {
    if let Some(d) = dir
        && d.partitions.len() > 1
    {
        let pk_bytes = key.encode_partition_key()?;
        if let Some(part) = d.partitions.iter().find(|p| {
            pk_bytes.as_slice() >= p.start_key.as_slice()
                && p.end_key
                    .as_deref()
                    .is_none_or(|end| pk_bytes.as_slice() < end)
        }) && let Ok(client) = pool.table_client_for_group(part.group_id)
        {
            return Ok(client);
        }
    }
    let client = primary_table_client(pool, dir)?;
    if dir.is_none()
        && let Ok(range) = client.route_key(table_id, &key.encode_partition_key()?)
        && let Ok(routed) = pool.table_client_for_group(range.group_id)
    {
        return Ok(routed);
    }
    Ok(client)
}

pub(crate) fn encode_cursor(key: &TableKey) -> Result<String> {
    let bytes = serde_json::to_vec(key).map_err(Error::backend)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn decode_cursor(raw: &str) -> Result<TableKey> {
    if raw.len() > 8192 {
        return Err(Error::InvalidArgument("cursor exceeds max length".into()));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| Error::InvalidArgument("invalid table cursor".into()))?;
    let key: TableKey = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid table cursor".into()))?;
    key.validate()?;
    Ok(key)
}
