use super::Locks;
use crate::{Error, Result, request};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    MAX_TRANSACT_WRITE_ITEMS, PlatformTableClient, QueryReq, TableId, TableKey,
    TransactWriteAction, TransactWriteReq, platform_specs::webdav_locks_spec,
};
use dav_server::{davpath::DavPath, ls::DavLock};
use model::ChunkId;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, UNIX_EPOCH},
};
use xmltree::Element;

pub(super) const MAX_LOCKS: u64 = 256;
pub(super) const MAX_PRUNE_PER_SCAN: usize = 15;
pub(super) const MAX_CAS_RETRIES: usize = 16;
pub(super) const META_TOKEN: &str = "__meta";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) path: String,
    pub(super) token: String,
    pub(super) principal: String,
    pub(super) owner: Option<String>,
    pub(super) expires: u64,
    pub(super) shared: bool,
    pub(super) deep: bool,
}

impl Record {
    pub(super) fn dav(&self) -> Result<DavLock> {
        let path = DavPath::new(&request::path::url(&self.path))
            .map_err(|_| Error::Corruption("invalid DAV lock path".into()))?;
        Ok(DavLock {
            token: self.token.clone(),
            path: Box::new(path),
            principal: Some(self.principal.clone()),
            owner: self
                .owner
                .as_ref()
                .and_then(|s| Element::parse(s.as_bytes()).ok())
                .map(Box::new),
            timeout_at: Some(UNIX_EPOCH + Duration::from_secs(self.expires)),
            timeout: Some(Duration::from_secs(self.expires.saturating_sub(now()))),
            shared: self.shared,
            deep: self.deep,
        })
    }
}

pub(super) fn now() -> u64 {
    model::time::now_secs()
}

pub(super) fn table_id(tables: &PlatformTableClient) -> Result<TableId> {
    tables.ensure_table(&webdav_locks_spec())
}

pub(super) fn lock_key(scope_key: &str, token_id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(scope_key.to_owned()),
        sk: Some(KeyScalar::String(token_id.to_owned())),
    }
}

pub(super) fn rev_condition(rev: ChunkId) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":rev".to_owned(), AttributeValue::B(rev.0.to_vec()))]),
    }
}

pub(super) fn missing_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(scope_key)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn lock_item(scope_key: &str, token_id: &str, record: &Record) -> Result<Item> {
    let bytes = encode(record)?;
    let rev = ChunkId::from_bytes(&bytes);
    Ok(BTreeMap::from([
        (
            "scope_key".to_owned(),
            AttributeValue::S(scope_key.to_owned()),
        ),
        ("token".to_owned(), AttributeValue::S(token_id.to_owned())),
        ("record".to_owned(), AttributeValue::B(bytes)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(record.expires.to_string()),
        ),
    ]))
}

pub(super) fn meta_put_action(
    tid: TableId,
    scope_key: &str,
    next_epoch: u64,
    prev_rev: Option<ChunkId>,
) -> TransactWriteAction {
    let bytes = next_epoch.to_be_bytes();
    let new_rev = ChunkId::from_bytes(&bytes);
    let item = BTreeMap::from([
        (
            "scope_key".to_owned(),
            AttributeValue::S(scope_key.to_owned()),
        ),
        ("token".to_owned(), AttributeValue::S(META_TOKEN.to_owned())),
        (
            "epoch".to_owned(),
            AttributeValue::N(next_epoch.to_string()),
        ),
        ("rev".to_owned(), AttributeValue::B(new_rev.0.to_vec())),
    ]);
    TransactWriteAction::Put {
        table_id: tid,
        item,
        condition: Some(match prev_rev {
            Some(rev) => rev_condition(rev),
            None => missing_condition(),
        }),
    }
}

pub(super) struct ScannedLocks {
    pub(super) active: Vec<(String, Record, ChunkId)>,
    pub(super) expired: Vec<(String, ChunkId)>,
    pub(super) meta_epoch: u64,
    pub(super) meta_rev: Option<ChunkId>,
}

pub(super) fn scan_scope_with_revs(
    tables: &PlatformTableClient,
    scope_key: &str,
) -> Result<ScannedLocks> {
    let tid = table_id(tables)?;
    let mut active = Vec::new();
    let mut expired = Vec::new();
    let mut meta_epoch = 0u64;
    let mut meta_rev = None;
    let mut cursor = None;
    let cutoff = now();
    loop {
        let resp = tables.tables().query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "scope_key = :sk".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":sk".to_owned(),
                    AttributeValue::S(scope_key.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: cursor,
        })?;
        for item in &resp.items {
            let Some(AttributeValue::S(token_id)) = item.get("token") else {
                continue;
            };
            if token_id == META_TOKEN {
                meta_epoch = match item.get("epoch") {
                    Some(AttributeValue::N(n)) => n.parse::<u64>().unwrap_or(0),
                    _ => 0,
                };
                meta_rev = item_rev(item);
                continue;
            }
            let (record, rev) = decode_item(item)?;
            if record.expires > cutoff {
                active.push((token_id.clone(), record, rev));
                if active.len() > MAX_LOCKS as usize {
                    return Err(Error::Corruption("DAV lock count exceeds bounds".into()));
                }
            } else if expired.len() < MAX_PRUNE_PER_SCAN {
                expired.push((token_id.clone(), rev));
            }
        }
        if resp.last_evaluated_key.is_none() {
            break;
        }
        cursor = resp.last_evaluated_key;
    }
    Ok(ScannedLocks {
        active,
        expired,
        meta_epoch,
        meta_rev,
    })
}

fn item_rev(item: &Item) -> Option<ChunkId> {
    let Some(AttributeValue::B(b)) = item.get("rev") else {
        return None;
    };
    let arr: [u8; 32] = b.as_slice().try_into().ok()?;
    Some(ChunkId(arr))
}

fn decode_item(item: &Item) -> Result<(Record, ChunkId)> {
    let Some(AttributeValue::B(raw)) = item.get("record") else {
        return Err(Error::Corruption("DAV lock item missing record".into()));
    };
    let rec: Record = decode(raw)?;
    let rev = item_rev(item).unwrap_or_else(|| ChunkId::from_bytes(raw));
    Ok((rec, rev))
}

pub(super) fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(Error::backend)?;
    if b.len() > 48 * 1024 {
        return Err(Error::InvalidArgument(
            "DAV lock record exceeds bound".into(),
        ));
    }
    Ok(b)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > 48 * 1024 {
        return Err(Error::Corruption("oversized DAV lock".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid DAV lock record".into()))
}

pub(super) fn load_with_rev(
    tables: &PlatformTableClient,
    scope_key: &str,
    token_id: &str,
) -> Result<Option<(Record, ChunkId)>> {
    let tid = table_id(tables)?;
    let resp = tables.tables().get_item(&GetItemReq {
        table_id: tid,
        key: lock_key(scope_key, token_id),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    resp.item.as_ref().map(decode_item).transpose()
}

pub(super) fn prune_expired(
    tables: &PlatformTableClient,
    scope_key: &str,
    token_ids: &[String],
) -> Result<()> {
    if token_ids.is_empty() {
        return Ok(());
    }
    let tid = table_id(tables)?;
    let cutoff = now();
    let mut actions = Vec::new();
    for token_id in token_ids.iter().take(MAX_PRUNE_PER_SCAN) {
        let Some((record, rev)) = load_with_rev(tables, scope_key, token_id)? else {
            continue;
        };
        if record.expires > cutoff {
            continue;
        }
        actions.push(TransactWriteAction::Delete {
            table_id: tid,
            key: lock_key(scope_key, token_id),
            condition: Some(rev_condition(rev)),
        });
        if actions.len() >= MAX_TRANSACT_WRITE_ITEMS {
            break;
        }
    }
    if actions.is_empty() {
        return Ok(());
    }
    tables.tables().transact_write(&TransactWriteReq {
        client_request_token: None,
        items: actions,
    })?;
    Ok(())
}

impl Locks {
    pub(super) fn token_id(&self, token: &str) -> Result<String> {
        let id = token
            .strip_prefix("urn:uuid:")
            .ok_or(Error::InvalidArgument("invalid DAV lock token".into()))?;
        if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(Error::InvalidArgument("invalid DAV lock token".into()));
        }
        Ok(id.to_owned())
    }

    #[cfg(test)]
    pub(super) fn key(&self, token: &str) -> Result<String> {
        let id = self.token_id(token)?;
        Ok(format!("{}{id}", self.prefix()))
    }

    pub(super) async fn scan(&self) -> Result<Vec<Record>> {
        let state = self.scope.state().clone();
        let scope_key = self.scope_key.to_string();
        let (result, expired) = self
            .scope
            .state()
            .work(move || {
                let scanned = scan_scope_with_revs(&state.tables, &scope_key)?;
                let result = scanned.active.into_iter().map(|(_, rec, _)| rec).collect();
                let expired_ids = scanned
                    .expired
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect::<Vec<_>>();
                Ok((result, expired_ids))
            })
            .await?;
        if !expired.is_empty()
            && let Ok(serial) = self.scope.state().lock_mutation.clone().try_lock_owned()
        {
            let state = self.scope.state().clone();
            let scope_key = self.scope_key.to_string();
            let _ = self
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    prune_expired(&state.tables, &scope_key, &expired)
                })
                .await;
        }
        Ok(result)
    }
}
