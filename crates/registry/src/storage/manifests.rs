use super::{
    encoded, extract_val, gc::GC_REPO_PK, manifest_sk, map_table_err, referrer_prefix, referrer_sk,
    rev_cond, tag_sk,
};
use crate::{
    manifest::{Record, Tag},
    server::State,
    wire::Result,
};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, DeleteItemReq, GetItemReq, Item,
    KeyCondition, KeyScalar, MAX_QUERY_LIMIT, PutItemReq, QueryReq, ReturnValues, TableKey,
    TransactWriteAction, TransactWriteReq,
};
use model::ChunkId;
use std::collections::BTreeMap;

pub(crate) const REPO_SK: &str = "__repo__";

fn manifest_key(repo: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(repo.to_owned()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    }
}

fn tag_key(repo: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(repo.to_owned()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    }
}

pub(super) fn repo_marker_item(repo: &str) -> Item {
    let val = repo.as_bytes().to_vec();
    let rev = ChunkId::from_bytes(&val);
    BTreeMap::from([
        ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
        ("digest".to_owned(), AttributeValue::S(REPO_SK.to_owned())),
        ("kind".to_owned(), AttributeValue::S("repo".to_owned())),
        ("repo_digest".to_owned(), AttributeValue::S(repo.to_owned())),
        ("val".to_owned(), AttributeValue::B(val)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ])
}

pub(crate) fn repo_exists(state: &State, repo: &str) -> Result<bool> {
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok(false);
    };
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: manifest_key(repo, REPO_SK),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    Ok(resp.item.is_some())
}

pub(crate) fn mark_repo(state: &State, repo: &str) -> Result<()> {
    let tid = state.tables.manifests().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: repo_marker_item(repo),
            condition: None,
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn create_repo_strict(state: &State, repo: &str) -> Result<()> {
    let tid = state.tables.manifests().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: repo_marker_item(repo),
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(repo)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn list_repos(
    state: &State,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<String>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after {
        Some(a) => (
            "kind = :k AND repo_digest > :a".to_owned(),
            BTreeMap::from([
                (":k".to_owned(), AttributeValue::S("repo".to_owned())),
                (":a".to_owned(), AttributeValue::S(a.to_owned())),
            ]),
        ),
        None if !prefix.is_empty() => (
            "kind = :k AND begins_with(repo_digest, :p)".to_owned(),
            BTreeMap::from([
                (":k".to_owned(), AttributeValue::S("repo".to_owned())),
                (":p".to_owned(), AttributeValue::S(prefix.to_owned())),
            ]),
        ),
        None => (
            "kind = :k".to_owned(),
            BTreeMap::from([(":k".to_owned(), AttributeValue::S("repo".to_owned()))]),
        ),
    };
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
    let req_limit = limit.saturating_add(1).min(MAX_QUERY_LIMIT);
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: Some("by_kind".to_owned()),
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: req_limit,
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        let Some(AttributeValue::S(name)) = item.get("repo_digest") else {
            continue;
        };
        if !prefix.is_empty() && !name.starts_with(prefix) {
            more = false;
            break;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(name.clone());
    }
    Ok((out, more))
}

pub(crate) fn load_manifest(
    state: &State,
    repo: &str,
    digest: &str,
) -> Result<Option<(Record, ChunkId)>> {
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok(None);
    };
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: manifest_key(repo, &manifest_sk(digest)),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    resp.item.as_ref().map(extract_val::<Record>).transpose()
}

pub(crate) fn batch_get_manifests(
    state: &State,
    repo: &str,
    digests: &[String],
) -> Result<Vec<(String, Record)>> {
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok(Vec::new());
    };
    let keys: Vec<TableKey> = digests
        .iter()
        .map(|d| manifest_key(repo, &manifest_sk(d)))
        .collect();
    let resp = state
        .tables
        .client
        .tables()
        .batch_get(&BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
            }],
        })
        .map_err(map_table_err)?;
    let mut out = Vec::new();
    for entry in resp.tables {
        for item in entry.items {
            if let Ok((rec, _)) = extract_val::<Record>(&item) {
                out.push((rec.digest.clone(), rec));
            }
        }
    }
    Ok(out)
}

pub(crate) fn load_tag(
    state: &State,
    repo: &str,
    tag_name: &str,
) -> Result<Option<(Tag, ChunkId)>> {
    let Some(tid) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok(None);
    };
    let resp = state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: tag_key(repo, &tag_sk(tag_name)),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(map_table_err)?;
    resp.item.as_ref().map(extract_val::<Tag>).transpose()
}

pub(crate) fn list_manifests(
    state: &State,
    repo: &str,
    after_digest: Option<&str>,
    limit: usize,
) -> Result<(Vec<(Record, ChunkId)>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after_digest {
        Some(d) => (
            "repo = :r AND digest > :a".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":a".to_owned(), AttributeValue::S(manifest_sk(d))),
            ]),
        ),
        None => (
            "repo = :r AND begins_with(digest, :p)".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":p".to_owned(), AttributeValue::S("m/".to_owned())),
            ]),
        ),
    };
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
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
            limit: limit.saturating_add(1).min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        let Some(AttributeValue::S(sk)) = item.get("digest") else {
            continue;
        };
        if !sk.starts_with("m/") {
            more = false;
            break;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(extract_val::<Record>(&item)?);
    }
    Ok((out, more))
}

pub(crate) fn list_tags(
    state: &State,
    repo: &str,
    after_tag: Option<&str>,
    limit: usize,
) -> Result<(Vec<(Tag, ChunkId)>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after_tag {
        Some(t) => (
            "repo = :r AND tag > :a".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":a".to_owned(), AttributeValue::S(tag_sk(t))),
            ]),
        ),
        None => (
            "repo = :r".to_owned(),
            BTreeMap::from([(":r".to_owned(), AttributeValue::S(repo.to_owned()))]),
        ),
    };
    let Some(tid) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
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
            limit: limit.saturating_add(1).min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(extract_val::<Tag>(&item)?);
    }
    Ok((out, more))
}

pub(crate) fn list_referrers(
    state: &State,
    repo: &str,
    subject: &str,
    after_digest: Option<&str>,
    limit: usize,
) -> Result<(Vec<Record>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let prefix = referrer_prefix(subject);
    let (expr, vals) = match after_digest {
        Some(d) => (
            "repo = :r AND digest > :a".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":a".to_owned(), AttributeValue::S(referrer_sk(subject, d))),
            ]),
        ),
        None => (
            "repo = :r AND begins_with(digest, :p)".to_owned(),
            BTreeMap::from([
                (":r".to_owned(), AttributeValue::S(repo.to_owned())),
                (":p".to_owned(), AttributeValue::S(prefix.clone())),
            ]),
        ),
    };
    let Some(tid) = state.tables.manifests_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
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
            limit: limit.saturating_add(1).min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len().min(limit));
    let mut more = resp.last_evaluated_key.is_some();
    for item in resp.items {
        let Some(AttributeValue::S(sk)) = item.get("digest") else {
            continue;
        };
        if !sk.starts_with(&prefix) {
            more = false;
            break;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push(extract_val::<Record>(&item)?.0);
    }
    Ok((out, more))
}

pub(crate) fn put_manifest_bundle(
    state: &State,
    repo: &str,
    tag_name: Option<&str>,
    record: &Record,
    orphan_key: &str,
) -> Result<()> {
    let manifests_id = state.tables.manifests().map_err(map_table_err)?;
    let rec_bytes = encoded(record)?;
    let rec_rev = ChunkId::from_bytes(&rec_bytes);
    let m_sk = manifest_sk(&record.digest);
    let m_item = BTreeMap::from([
        ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
        ("digest".to_owned(), AttributeValue::S(m_sk.clone())),
        ("kind".to_owned(), AttributeValue::S("manifest".to_owned())),
        (
            "repo_digest".to_owned(),
            AttributeValue::S(format!("{repo}\0{m_sk}")),
        ),
        ("val".to_owned(), AttributeValue::B(rec_bytes.clone())),
        ("rev".to_owned(), AttributeValue::B(rec_rev.0.to_vec())),
    ]);
    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: manifests_id,
            item: m_item,
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: manifests_id,
            item: repo_marker_item(repo),
            condition: None,
        },
        TransactWriteAction::Delete {
            table_id: manifests_id,
            key: manifest_key(GC_REPO_PK, orphan_key),
            condition: None,
        },
    ];
    if let Some(tag_ref) = tag_name {
        let tags_id = state.tables.tags().map_err(map_table_err)?;
        let tag = Tag {
            digest: record.digest.clone(),
            incarnation: record.incarnation.clone(),
            name: tag_ref.to_owned(),
        };
        let tbytes = encoded(&tag)?;
        let trev = ChunkId::from_bytes(&tbytes);
        let t_item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            ("tag".to_owned(), AttributeValue::S(tag_sk(tag_ref))),
            ("digest".to_owned(), AttributeValue::S(tag.digest)),
            (
                "repo_tag".to_owned(),
                AttributeValue::S(format!("{repo}\0{tag_ref}")),
            ),
            ("val".to_owned(), AttributeValue::B(tbytes)),
            ("rev".to_owned(), AttributeValue::B(trev.0.to_vec())),
        ]);
        actions.push(TransactWriteAction::Put {
            table_id: tags_id,
            item: t_item,
            condition: None,
        });
    }
    if let Some(subject) = &record.subject {
        let f_sk = referrer_sk(subject, &record.digest);
        let f_item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            ("digest".to_owned(), AttributeValue::S(f_sk.clone())),
            ("kind".to_owned(), AttributeValue::S("referrer".to_owned())),
            (
                "repo_digest".to_owned(),
                AttributeValue::S(format!("{repo}\0{f_sk}")),
            ),
            ("val".to_owned(), AttributeValue::B(rec_bytes)),
            ("rev".to_owned(), AttributeValue::B(rec_rev.0.to_vec())),
        ]);
        actions.push(TransactWriteAction::Put {
            table_id: manifests_id,
            item: f_item,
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

pub(crate) fn delete_tag_if_rev(
    state: &State,
    repo: &str,
    tag_name: &str,
    rev: ChunkId,
) -> Result<()> {
    let tags_id = state.tables.tags().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tags_id,
            key: tag_key(repo, &tag_sk(tag_name)),
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn delete_manifest_tx(
    state: &State,
    repo: &str,
    digest: &str,
    rev: ChunkId,
    subject: Option<&str>,
) -> Result<()> {
    let manifests_id = state.tables.manifests().map_err(map_table_err)?;
    let mut actions = vec![TransactWriteAction::Delete {
        table_id: manifests_id,
        key: manifest_key(repo, &manifest_sk(digest)),
        condition: Some(rev_cond(rev)),
    }];
    if let Some(sub) = subject {
        actions.push(TransactWriteAction::Delete {
            table_id: manifests_id,
            key: manifest_key(repo, &referrer_sk(sub, digest)),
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
