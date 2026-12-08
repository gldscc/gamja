use super::{
    decode, encoded, extract_val,
    gc::delete_manifest_gc,
    map_table_err, rev_from_item,
    uploads::{clear_gc_marker, list_uploads_prefix, load_upload_kv},
};
use crate::{
    manifest::{Orphan, Record},
    server::State,
    upload::Upload,
    wire::{Error, Result},
};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_QUERY_LIMIT, PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TransactWriteAction,
    TransactWriteReq,
};
use model::ChunkId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const REPO_CATALOG_PK: &str = "repos";
const DELETE_BATCH_LIMIT: usize = 25;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ImageTagMutability {
    #[default]
    Mutable,
    Immutable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRecord {
    pub name: String,
    #[serde(default)]
    pub created_at_secs: u64,
    #[serde(default)]
    pub image_tag_mutability: ImageTagMutability,
}

impl RepoRecord {
    pub fn new(
        name: impl Into<String>,
        created_at_secs: u64,
        mutability: ImageTagMutability,
    ) -> Self {
        Self {
            name: name.into(),
            created_at_secs,
            image_tag_mutability: mutability,
        }
    }
}

#[derive(Debug)]
pub(crate) enum RepoError {
    NotFound,
    AlreadyExists,
    NotEmpty,
    Storage(Error),
}

impl From<Error> for RepoError {
    fn from(error: Error) -> Self {
        Self::Storage(error)
    }
}

fn repo_key(repo: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(REPO_CATALOG_PK.to_owned()),
        sk: Some(KeyScalar::String(repo.to_owned())),
    }
}

fn repo_record_item(record: &RepoRecord) -> Result<Item> {
    let val = encoded(record)?;
    let rev = ChunkId::from_bytes(&val);
    Ok(BTreeMap::from([
        (
            "catalog".to_owned(),
            AttributeValue::S(REPO_CATALOG_PK.to_owned()),
        ),
        ("repo".to_owned(), AttributeValue::S(record.name.clone())),
        ("val".to_owned(), AttributeValue::B(val)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]))
}

fn decode_repo_item(item: &Item) -> Result<(RepoRecord, ChunkId)> {
    let Some(AttributeValue::S(name)) = item.get("repo") else {
        return Err(Error::new(500, "UNKNOWN", "registry repo row missing name"));
    };
    let Some(AttributeValue::B(raw)) = item.get("val") else {
        return Err(Error::new(
            500,
            "UNKNOWN",
            "registry repo row missing payload",
        ));
    };
    let rev = rev_from_item(item, raw);
    if raw.first() == Some(&b'{') {
        let (mut record, _) = decode::<RepoRecord>(raw)?;
        if record.name.is_empty() {
            record.name = name.clone();
        }
        return Ok((record, rev));
    }
    Ok((
        RepoRecord::new(name.clone(), 0, ImageTagMutability::Mutable),
        rev,
    ))
}

pub(super) fn repo_marker_item_preserving(state: &State, repo: &str) -> Result<Item> {
    if let Some((existing, _)) = load_repo(state, repo)? {
        return repo_record_item(&existing);
    }
    repo_record_item(&RepoRecord::new(
        repo,
        super::now(),
        ImageTagMutability::Mutable,
    ))
}

pub(crate) fn load_repo(state: &State, repo: &str) -> Result<Option<(RepoRecord, ChunkId)>> {
    let Some(tid) = state.tables.repos_opt().map_err(map_table_err)? else {
        return Ok(None);
    };
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: repo_key(repo),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    resp.item.as_ref().map(decode_repo_item).transpose()
}

pub(crate) fn repo_exists(state: &State, repo: &str) -> Result<bool> {
    Ok(load_repo(state, repo)?.is_some())
}

pub(crate) fn mark_repo(state: &State, repo: &str) -> Result<()> {
    if repo_exists(state, repo)? {
        return Ok(());
    }
    let tid = state.tables.repos().map_err(map_table_err)?;
    let item = repo_record_item(&RepoRecord::new(
        repo,
        super::now(),
        ImageTagMutability::Mutable,
    ))?;
    let res = state.tables.client.tables().put_item(&PutItemReq {
        table_id: tid,
        item,
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(catalog)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        }),
        return_values: ReturnValues::None,
    });
    match res {
        Ok(_) | Err(model::Error::Conflict(_)) => Ok(()),
        Err(err) => Err(map_table_err(err)),
    }
}

pub(crate) fn create_repo(
    state: &State,
    repo: &str,
    mutability: ImageTagMutability,
) -> std::result::Result<RepoRecord, RepoError> {
    let tid = state.tables.repos().map_err(map_table_err)?;
    let record = RepoRecord::new(repo, super::now(), mutability);
    let item = repo_record_item(&record)?;
    match state.tables.client.tables().put_item(&PutItemReq {
        table_id: tid,
        item,
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(catalog)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        }),
        return_values: ReturnValues::None,
    }) {
        Ok(_) => Ok(record),
        Err(model::Error::Conflict(_)) => Err(RepoError::AlreadyExists),
        Err(err) => Err(RepoError::Storage(map_table_err(err))),
    }
}

pub(crate) fn create_repo_strict(state: &State, repo: &str) -> Result<()> {
    match create_repo(state, repo, ImageTagMutability::Mutable) {
        Ok(_) => Ok(()),
        Err(RepoError::AlreadyExists) => {
            Err(model::Error::Conflict("repository already exists".into()).into())
        }
        Err(RepoError::Storage(err)) => Err(err),
        Err(RepoError::NotFound | RepoError::NotEmpty) => {
            Err(Error::new(500, "UNKNOWN", "unexpected repository state"))
        }
    }
}

pub(crate) fn list_repo_records(
    state: &State,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<RepoRecord>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after {
        Some(a) => (
            "catalog = :c AND repo > :a".to_owned(),
            BTreeMap::from([
                (
                    ":c".to_owned(),
                    AttributeValue::S(REPO_CATALOG_PK.to_owned()),
                ),
                (":a".to_owned(), AttributeValue::S(a.to_owned())),
            ]),
        ),
        None if !prefix.is_empty() => (
            "catalog = :c AND begins_with(repo, :p)".to_owned(),
            BTreeMap::from([
                (
                    ":c".to_owned(),
                    AttributeValue::S(REPO_CATALOG_PK.to_owned()),
                ),
                (":p".to_owned(), AttributeValue::S(prefix.to_owned())),
            ]),
        ),
        None => (
            "catalog = :c".to_owned(),
            BTreeMap::from([(
                ":c".to_owned(),
                AttributeValue::S(REPO_CATALOG_PK.to_owned()),
            )]),
        ),
    };
    let Some(tid) = state.tables.repos_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
    let req_limit = limit.saturating_add(1).min(MAX_QUERY_LIMIT);
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: req_limit,
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        let (record, _) = decode_repo_item(&item)?;
        if !prefix.is_empty() && !record.name.starts_with(prefix) {
            more = false;
            break;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(record);
    }
    Ok((out, more))
}

pub(crate) fn list_repos(
    state: &State,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<String>, bool)> {
    let (records, more) = list_repo_records(state, prefix, after, limit)?;
    Ok((records.into_iter().map(|r| r.name).collect(), more))
}

fn has_any_repo_rows(state: &State, table_id: Option<TableId>, repo: &str) -> Result<bool> {
    let Some(tid) = table_id else {
        return Ok(false);
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "repo = :r".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":r".to_owned(),
                    AttributeValue::S(repo.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 1,
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    Ok(!resp.items.is_empty())
}

fn delete_keys_batched(state: &State, table_id: TableId, keys: Vec<TableKey>) -> Result<()> {
    for chunk in keys.chunks(DELETE_BATCH_LIMIT) {
        let items = chunk
            .iter()
            .cloned()
            .map(|key| TransactWriteAction::Delete {
                table_id,
                key,
                condition: None,
            })
            .collect();
        state
            .tables
            .client
            .tables()
            .transact_write(&TransactWriteReq {
                client_request_token: None,
                items,
            })
            .map_err(map_table_err)?;
    }
    Ok(())
}

fn delete_all_repo_tags(state: &State, repo: &str) -> Result<()> {
    let Some(tid) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok(());
    };
    loop {
        let resp = state
            .tables
            .client
            .tables()
            .query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "repo = :r".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":r".to_owned(),
                        AttributeValue::S(repo.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 100,
                exclusive_start_key: None,
            })
            .map_err(map_table_err)?;
        if resp.items.is_empty() {
            break;
        }
        let mut keys = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            if let Some(AttributeValue::S(sk)) = item.get("tag") {
                keys.push(TableKey {
                    pk: KeyScalar::String(repo.to_owned()),
                    sk: Some(KeyScalar::String(sk.clone())),
                });
            }
        }
        delete_keys_batched(state, tid, keys)?;
    }
    Ok(())
}

fn delete_all_repo_manifests(state: &State, repo: &str) -> Result<()> {
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok(());
    };
    loop {
        let resp = state
            .tables
            .client
            .tables()
            .query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "repo = :r".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":r".to_owned(),
                        AttributeValue::S(repo.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 100,
                exclusive_start_key: None,
            })
            .map_err(map_table_err)?;
        if resp.items.is_empty() {
            break;
        }
        let mut keys = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            let Some(AttributeValue::S(sk)) = item.get("digest") else {
                continue;
            };
            if sk.starts_with("m/")
                && let Ok((record, _)) = extract_val::<Record>(item)
            {
                match state.objects.delete_object(
                    state.config.dataset,
                    &record.key,
                    model::ObjectCondition::Any,
                ) {
                    Ok(()) | Err(model::Error::NotFound) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            keys.push(TableKey {
                pk: KeyScalar::String(repo.to_owned()),
                sk: Some(KeyScalar::String(sk.clone())),
            });
        }
        delete_keys_batched(state, tid, keys)?;
    }
    Ok(())
}

fn delete_repo_gc_markers(state: &State, repo: &str) -> Result<()> {
    let Some(tid) = state.tables.gc_opt().map_err(map_table_err)? else {
        return Ok(());
    };
    let mut cursor = None;
    loop {
        let resp = state
            .tables
            .client
            .tables()
            .query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "gc_kind = :k AND begins_with(task_key, :p)".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (
                            ":k".to_owned(),
                            AttributeValue::S(super::gc::GC_KIND_MANIFEST.to_owned()),
                        ),
                        (
                            ":p".to_owned(),
                            AttributeValue::S("manifest-gc/".to_owned()),
                        ),
                    ]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 100,
                exclusive_start_key: cursor,
            })
            .map_err(map_table_err)?;
        for item in &resp.items {
            let Some(AttributeValue::S(key)) = item.get("task_key") else {
                continue;
            };
            let (orphan, rev) = extract_val::<Orphan>(item)?;
            if orphan.repo == repo {
                match state.objects.delete_object(
                    state.config.dataset,
                    &orphan.key,
                    model::ObjectCondition::Any,
                ) {
                    Ok(()) | Err(model::Error::NotFound) => {}
                    Err(err) => return Err(err.into()),
                }
                delete_manifest_gc(state, key, rev)?;
            }
        }
        if resp.last_evaluated_key.is_none() {
            break;
        }
        cursor = resp.last_evaluated_key;
    }
    Ok(())
}

fn delete_repo_upload_markers(state: &State, repo: &str) -> Result<()> {
    if state.tables.uploads_opt().map_err(map_table_err)?.is_none() {
        return Ok(());
    }
    let keys = list_uploads_prefix(state, "upload/", MAX_QUERY_LIMIT)?;
    for upload_key in keys {
        let Some((upload, _)) = load_upload_kv::<Upload>(state, &upload_key)? else {
            continue;
        };
        if upload.repo != repo {
            continue;
        }
        let part_prefix = format!("part/{}/", upload.id);
        for part_key in list_uploads_prefix(state, &part_prefix, MAX_QUERY_LIMIT)? {
            clear_gc_marker(state, &part_key)?;
        }
        clear_gc_marker(state, &format!("gc/{}", upload.id))?;
        clear_gc_marker(
            state,
            &format!("expiry/{:020}/{}", upload.expires, upload.id),
        )?;
        clear_gc_marker(state, &upload_key)?;
    }
    Ok(())
}

/// Delete a repository catalog entry and, when `force == true`, deterministically remove all
/// tags, manifests, referrers, manifest objects, GC markers, and upload markers for `repo`.
pub(crate) fn delete_repo(
    state: &State,
    repo: &str,
    force: bool,
) -> std::result::Result<RepoRecord, RepoError> {
    let _guard = state.lock_repository(repo);
    let Some((record, _)) = load_repo(state, repo)? else {
        return Err(RepoError::NotFound);
    };
    if !force {
        let tags_tid = state.tables.tags_opt().map_err(map_table_err)?;
        let manifests_tid = state.tables.manifests_opt().map_err(map_table_err)?;
        if has_any_repo_rows(state, tags_tid, repo)?
            || has_any_repo_rows(state, manifests_tid, repo)?
        {
            return Err(RepoError::NotEmpty);
        }
    } else {
        delete_all_repo_tags(state, repo)?;
        delete_all_repo_manifests(state, repo)?;
        delete_repo_gc_markers(state, repo)?;
        delete_repo_upload_markers(state, repo)?;
    }
    let tid = state.tables.repos().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: repo_key(repo),
            condition: None,
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(record)
}
