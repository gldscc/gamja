use super::map_table_err;
use crate::{server::State, wire::Result};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    PutItemReq, QueryReq, ReturnValues, TableKey,
};
use model::ChunkId;
use std::collections::BTreeMap;

pub(super) const REPO_CATALOG_PK: &str = "repos";

fn repo_key(repo: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(REPO_CATALOG_PK.to_owned()),
        sk: Some(KeyScalar::String(repo.to_owned())),
    }
}

pub(super) fn repo_marker_item(repo: &str) -> Item {
    let val = repo.as_bytes().to_vec();
    let rev = ChunkId::from_bytes(&val);
    BTreeMap::from([
        (
            "catalog".to_owned(),
            AttributeValue::S(REPO_CATALOG_PK.to_owned()),
        ),
        ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
        ("val".to_owned(), AttributeValue::B(val)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ])
}

pub(crate) fn repo_exists(state: &State, repo: &str) -> Result<bool> {
    let Some(tid) = state.tables.repos_opt().map_err(map_table_err)? else {
        return Ok(false);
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
    Ok(resp.item.is_some())
}

pub(crate) fn mark_repo(state: &State, repo: &str) -> Result<()> {
    let tid = state.tables.repos().map_err(map_table_err)?;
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
    let tid = state.tables.repos().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: repo_marker_item(repo),
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(catalog)".to_owned(),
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
        let Some(AttributeValue::S(name)) = item.get("repo") else {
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
