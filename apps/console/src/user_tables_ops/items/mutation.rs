//! User Table item write paths (`put`, `update`, `delete`) with branch routing.

use super::{
    super::{
        DeleteUserTableItemRequest, PutUserTableItemRequest, UpdateUserTableItemRequest,
        resolve_table,
    },
    resolve_table_branch_context, send_branch_table_rpc,
};
use crate::user_table_codec::{client_for_key, item_to_json, json_to_item, json_to_table_key};
use contracts::table::{
    BranchTableRpcReq, BranchTableRpcResp, DeleteItemReq, PutItemReq, ReturnValues, TableKey,
    TablePort, UpdateExpr, UpdateItemReq, validate_item,
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

pub fn put_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: PutUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let item = json_to_item(&req.item, &schema)?;
    validate_item(&item)?;
    let key = TableKey::from_item(&item, &schema.key_schema)?;
    let put_req = PutItemReq {
        table_id: schema.id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    };
    if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(pool, &BranchTableRpcReq::PutItem { req: put_req, ctx })? {
            BranchTableRpcResp::PutItem(_) => {}
            _ => {
                return Err(Error::backend_message("unexpected branch PutItem response"));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir.as_ref(), schema.id, &key)?;
        client.put_item(&put_req)?;
    }
    Ok(serde_json::json!({ "ok": true }))
}

pub fn update_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: UpdateUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = json_to_table_key(&req.key, &schema.key_schema)?;
    let updates_item = json_to_item(&req.updates, &schema)?;
    let pk_name = &schema.key_schema.partition_key.name;
    let sk_name = schema.key_schema.sort_key.as_ref().map(|k| k.name.as_str());

    let mut clauses = Vec::new();
    let mut expr_attr_names = BTreeMap::new();
    let mut expr_attr_values = BTreeMap::new();
    for (idx, (attr, val)) in updates_item.into_iter().enumerate() {
        if attr == *pk_name || sk_name == Some(attr.as_str()) {
            continue;
        }
        let n_ph = format!("#u{idx}");
        let v_ph = format!(":u{idx}");
        clauses.push(format!("{n_ph} = {v_ph}"));
        expr_attr_names.insert(n_ph, attr);
        expr_attr_values.insert(v_ph, val);
    }
    if clauses.is_empty() {
        return Ok(serde_json::json!({ "ok": true }));
    }
    let update = UpdateExpr {
        expression: format!("SET {}", clauses.join(", ")),
        expr_attr_names,
        expr_attr_values,
    };
    update.validate()?;
    let update_req = UpdateItemReq {
        table_id: schema.id,
        key: key.clone(),
        update,
        condition: None,
        return_values: ReturnValues::AllNew,
    };
    let resp = if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::UpdateItem {
                req: update_req,
                ctx,
            },
        )? {
            BranchTableRpcResp::UpdateItem(r) => r,
            _ => {
                return Err(Error::backend_message(
                    "unexpected branch UpdateItem response",
                ));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir.as_ref(), schema.id, &key)?;
        client.update_item(&update_req)?
    };
    Ok(serde_json::json!({
        "ok": true,
        "attributes": resp.attributes.map(item_to_json),
    }))
}

pub fn delete_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: DeleteUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = json_to_table_key(&req.key, &schema.key_schema)?;
    let delete_req = DeleteItemReq {
        table_id: schema.id,
        key: key.clone(),
        condition: None,
        return_values: ReturnValues::None,
    };
    if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::DeleteItem {
                req: delete_req,
                ctx,
            },
        )? {
            BranchTableRpcResp::DeleteItem(_) => {}
            _ => {
                return Err(Error::backend_message(
                    "unexpected branch DeleteItem response",
                ));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir.as_ref(), schema.id, &key)?;
        client.delete_item(&delete_req)?;
    }
    Ok(serde_json::json!({ "ok": true }))
}
