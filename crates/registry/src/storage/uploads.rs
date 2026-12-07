use super::{
    Counters, RegistryTables, encoded, extract_val, manifests::repo_marker_item, map_table_err,
    rev_cond,
};
use crate::{
    server::State,
    upload::{Intent, Upload},
    wire::{Error, Result},
};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, Item, KeyScalar,
    MAX_QUERY_LIMIT, PutItemReq, ReturnValues, ScanReq, TableKey, TransactWriteAction,
    TransactWriteReq, UpdateExpr, UpdateItemReq,
};
use model::ChunkId;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;

pub(crate) const QUOTA_UPLOADS_KEY: &str = "quota/uploads";
pub(crate) const QUOTA_BYTES_KEY: &str = "quota/bytes";
const MAX_UPLOAD_ROW_BYTES: usize = 60 * 1024;

fn upload_key(key: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(key.to_owned()),
        sk: None,
    }
}

fn upload_item(key: &str, bytes: &[u8], ttl_secs: Option<u64>) -> Result<Item> {
    if key.len() + bytes.len() > MAX_UPLOAD_ROW_BYTES {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "registry upload record too large",
        ));
    }
    let rev = ChunkId::from_bytes(bytes);
    let mut item = BTreeMap::from([
        ("upload_key".to_owned(), AttributeValue::S(key.to_owned())),
        ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]);
    if let Some(ttl) = ttl_secs {
        item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
    }
    Ok(item)
}

pub(crate) fn load_upload_kv<T: DeserializeOwned>(
    state: &State,
    key: &str,
) -> Result<Option<(T, ChunkId)>> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: upload_key(key),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    resp.item.as_ref().map(extract_val::<T>).transpose()
}

pub(crate) fn put_intent(
    state: &State,
    key: &str,
    intent: &Intent,
    ttl_secs: u64,
) -> Result<ChunkId> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(intent)?;
    let rev = ChunkId::from_bytes(&bytes);
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: upload_item(key, &bytes, Some(ttl_secs))?,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(upload_key)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(rev)
}

pub(crate) fn delete_intent(state: &State, key: &str, rev: ChunkId) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: upload_key(key),
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn put_upload_kv_rev(
    state: &State,
    key: &str,
    old_rev: ChunkId,
    value: &impl Serialize,
    ttl_secs: Option<u64>,
) -> Result<ChunkId> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(value)?;
    let rev = ChunkId::from_bytes(&bytes);
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: upload_item(key, &bytes, ttl_secs)?,
            condition: Some(rev_cond(old_rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(rev)
}

pub(crate) struct AppendPartCommit<'a> {
    pub upload_k: &'a str,
    pub upload_rev: ChunkId,
    pub next: &'a Upload,
    pub part_k: &'a str,
    pub part_bytes: &'a [u8],
    pub intent_k: &'a str,
    pub intent_rev: ChunkId,
}

pub(crate) fn commit_append_part(state: &State, commit: &AppendPartCommit<'_>) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let next_bytes = encoded(commit.next)?;
    let actions = vec![
        TransactWriteAction::Put {
            table_id: tid,
            item: upload_item(commit.upload_k, &next_bytes, Some(commit.next.expires))?,
            condition: Some(rev_cond(commit.upload_rev)),
        },
        TransactWriteAction::Put {
            table_id: tid,
            item: upload_item(commit.part_k, commit.part_bytes, Some(commit.next.expires))?,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(upload_key)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
        },
        TransactWriteAction::Delete {
            table_id: tid,
            key: upload_key(commit.intent_k),
            condition: Some(rev_cond(commit.intent_rev)),
        },
    ];
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn create_upload_tx(
    state: &State,
    upload_k: &str,
    value: &Upload,
    max_uploads: u64,
) -> Result<()> {
    let uploads_id = state.tables.uploads().map_err(map_table_err)?;
    let manifests_id = state.tables.manifests().map_err(map_table_err)?;
    let bytes = encoded(value)?;
    let exp_key = format!("expiry/{:020}/{}", value.expires, value.id);
    let actions = vec![
        TransactWriteAction::Update {
            table_id: uploads_id,
            key: upload_key(QUOTA_UPLOADS_KEY),
            update: UpdateExpr {
                expression: "ADD uploads :one".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":one".to_owned(),
                    AttributeValue::N("1".into()),
                )]),
            },
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(uploads) OR uploads < :max".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":max".to_owned(),
                    AttributeValue::N(max_uploads.to_string()),
                )]),
            }),
        },
        TransactWriteAction::Put {
            table_id: uploads_id,
            item: upload_item(upload_k, &bytes, Some(value.expires))?,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(upload_key)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
        },
        TransactWriteAction::Put {
            table_id: manifests_id,
            item: repo_marker_item(&value.repo),
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: uploads_id,
            item: upload_item(&exp_key, &[1], Some(value.expires))?,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(upload_key)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
        },
    ];
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn terminal_upload_tx(
    state: &State,
    upload_k: &str,
    old_rev: ChunkId,
    value: &Upload,
) -> Result<()> {
    let uploads_id = state.tables.uploads().map_err(map_table_err)?;
    let manifests_id = state.tables.manifests().map_err(map_table_err)?;
    let bytes = encoded(value)?;
    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: uploads_id,
            item: upload_item(upload_k, &bytes, Some(value.expires))?,
            condition: Some(rev_cond(old_rev)),
        },
        TransactWriteAction::Update {
            table_id: uploads_id,
            key: upload_key(QUOTA_UPLOADS_KEY),
            update: UpdateExpr {
                expression: "ADD uploads :neg".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":neg".to_owned(),
                    AttributeValue::N("-1".into()),
                )]),
            },
            condition: Some(ConditionExpr {
                expression: "uploads >= :one".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":one".to_owned(),
                    AttributeValue::N("1".into()),
                )]),
            }),
        },
        TransactWriteAction::Put {
            table_id: manifests_id,
            item: repo_marker_item(&value.repo),
            condition: None,
        },
    ];
    let gc_key = format!("gc/{}", value.id);
    if value.cleanup < value.parts {
        actions.push(TransactWriteAction::Put {
            table_id: uploads_id,
            item: upload_item(&gc_key, &[1], None)?,
            condition: None,
        });
    } else {
        actions.push(TransactWriteAction::Delete {
            table_id: uploads_id,
            key: upload_key(&gc_key),
            condition: None,
        });
    }
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn cleanup_part_tx(
    state: &State,
    upload_k: &str,
    old_rev: ChunkId,
    next: &Upload,
    part_k: &str,
    part_rev: ChunkId,
    remove_gc: bool,
) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(next)?;
    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: tid,
            item: upload_item(upload_k, &bytes, Some(next.expires))?,
            condition: Some(rev_cond(old_rev)),
        },
        TransactWriteAction::Delete {
            table_id: tid,
            key: upload_key(part_k),
            condition: Some(rev_cond(part_rev)),
        },
    ];
    if remove_gc {
        actions.push(TransactWriteAction::Delete {
            table_id: tid,
            key: upload_key(&format!("gc/{}", next.id)),
            condition: None,
        });
    }
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn clear_gc_marker(state: &State, key: &str) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: upload_key(key),
            condition: None,
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn remove_upload_expired(state: &State, upload_k: &str, expiry_k: &str) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Delete {
                    table_id: tid,
                    key: upload_key(upload_k),
                    condition: None,
                },
                TransactWriteAction::Delete {
                    table_id: tid,
                    key: upload_key(expiry_k),
                    condition: None,
                },
            ],
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn list_uploads_prefix(
    state: &State,
    prefix: &str,
    limit: usize,
) -> Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let mut keys = Vec::new();
    let mut cursor = None;
    loop {
        let resp = state
            .tables
            .client
            .tables()
            .scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: Some(FilterExpr {
                    expression: "begins_with(upload_key, :p)".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":p".to_owned(),
                        AttributeValue::S(prefix.to_owned()),
                    )]),
                }),
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                segment: 0,
                total_segments: 1,
                limit: MAX_QUERY_LIMIT,
                exclusive_start_key: cursor,
            })
            .map_err(map_table_err)?;
        for item in &resp.items {
            if let Some(AttributeValue::S(k)) = item.get("upload_key") {
                keys.push(k.clone());
                if keys.len() >= limit {
                    keys.sort();
                    return Ok(keys);
                }
            }
        }
        if resp.last_evaluated_key.is_none() {
            break;
        }
        cursor = resp.last_evaluated_key;
    }
    keys.sort();
    Ok(keys)
}

pub(crate) fn load_counters(tables: &RegistryTables) -> Result<Counters> {
    let Some(uploads_id) = tables.uploads_opt().map_err(map_table_err)? else {
        return Ok(Counters::default());
    };
    let up_item = tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: uploads_id,
            key: upload_key(QUOTA_UPLOADS_KEY),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?
        .item;
    let uploads = up_item
        .as_ref()
        .and_then(|it| it.get("uploads"))
        .and_then(|v| match v {
            AttributeValue::N(n) => n.parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(0);
    let b_item = tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: uploads_id,
            key: upload_key(QUOTA_BYTES_KEY),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?
        .item;
    let bytes = b_item
        .as_ref()
        .and_then(|it| it.get("bytes"))
        .and_then(|v| match v {
            AttributeValue::N(n) => n.parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(0);
    Ok(Counters { uploads, bytes })
}

pub(crate) fn reserve_spool_bytes(
    tables: &RegistryTables,
    grant: u64,
    max_spool_bytes: u64,
) -> model::Result<()> {
    let uploads_id = tables.uploads()?;
    let cap = max_spool_bytes
        .checked_sub(grant)
        .ok_or_else(|| model::Error::Conflict("spool quota exhausted".into()))?;
    tables.client.tables().update_item(&UpdateItemReq {
        table_id: uploads_id,
        key: upload_key(QUOTA_BYTES_KEY),
        update: UpdateExpr {
            expression: "ADD bytes :grant".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":grant".to_owned(),
                AttributeValue::N(grant.to_string()),
            )]),
        },
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(bytes) OR bytes <= :cap".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":cap".to_owned(),
                AttributeValue::N(cap.to_string()),
            )]),
        }),
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub(crate) fn release_spool_bytes(tables: &RegistryTables, returned: u64) -> model::Result<()> {
    let uploads_id = tables.uploads()?;
    let neg = format!("-{returned}");
    tables.client.tables().update_item(&UpdateItemReq {
        table_id: uploads_id,
        key: upload_key(QUOTA_BYTES_KEY),
        update: UpdateExpr {
            expression: "ADD bytes :neg".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":neg".to_owned(), AttributeValue::N(neg))]),
        },
        condition: Some(ConditionExpr {
            expression: "bytes >= :min".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":min".to_owned(),
                AttributeValue::N(returned.to_string()),
            )]),
        }),
        return_values: ReturnValues::None,
    })?;
    Ok(())
}
