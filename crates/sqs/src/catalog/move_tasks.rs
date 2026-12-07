//! `_gamja.sqs.move_tasks` CRUD operations on `SqsCatalog`.

use super::{
    SqsCatalog,
    record::{attr_str, move_task_from_item},
};
use contracts::{
    sqs::{MessageMoveTaskInfo, SqsError, SqsResult},
    table::{AttributeValue, KeyCondition, PutItemReq, QueryReq, ReturnValues, ScanReq},
};
use std::collections::BTreeMap;

impl SqsCatalog {
    pub fn put_move_task(&self, task_id: &str, info: &MessageMoveTaskInfo) -> SqsResult<()> {
        let tables = self.ensure_tables()?;
        let mut item = BTreeMap::new();
        item.insert(
            "source_arn".into(),
            AttributeValue::S(info.source_arn.clone()),
        );
        item.insert("task_id".into(), AttributeValue::S(task_id.to_owned()));
        if let Some(ref h) = info.task_handle {
            item.insert("task_handle".into(), AttributeValue::S(h.clone()));
        }
        item.insert("status".into(), AttributeValue::S(info.status.clone()));
        if let Some(ref d) = info.destination_arn {
            item.insert("destination_arn".into(), AttributeValue::S(d.clone()));
        }
        if let Some(m) = info.max_number_of_messages_per_second {
            item.insert("max_per_sec".into(), AttributeValue::N(m.to_string()));
        }
        item.insert(
            "approx_moved".into(),
            AttributeValue::N(info.approximate_number_of_messages_moved.to_string()),
        );
        if let Some(t) = info.approximate_number_of_messages_to_move {
            item.insert("approx_to_move".into(), AttributeValue::N(t.to_string()));
        }
        if let Some(ref r) = info.failure_reason {
            item.insert("failure_reason".into(), AttributeValue::S(r.clone()));
        }
        item.insert(
            "started_ts".into(),
            AttributeValue::N(info.started_timestamp.to_string()),
        );
        self.table
            .put_item(&PutItemReq {
                table_id: tables.move_tasks_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(SqsError::from_model_error)?;
        Ok(())
    }

    pub fn get_move_task_by_handle(
        &self,
        task_handle: &str,
    ) -> SqsResult<Option<(String, MessageMoveTaskInfo)>> {
        let tables = self.ensure_tables()?;
        let resp = self
            .table
            .query(&QueryReq {
                table_id: tables.move_tasks_id,
                index_name: Some("by_handle".to_owned()),
                key_condition: KeyCondition {
                    expression: "task_handle = :h".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":h".to_owned(),
                        AttributeValue::S(task_handle.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: 1,
                exclusive_start_key: None,
            })
            .map_err(SqsError::from_model_error)?;
        if let Some(item) = resp.items.into_iter().next() {
            let task_id = attr_str(&item, "task_id")?;
            return Ok(Some((task_id, move_task_from_item(&item)?)));
        }
        // Consistent fallback before async GSI propagation catches up.
        let mut cursor = None;
        loop {
            let page = self
                .table
                .scan(&ScanReq {
                    table_id: tables.move_tasks_id,
                    index_name: None,
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                    segment: 0,
                    total_segments: 1,
                    limit: 128,
                    exclusive_start_key: cursor.take(),
                })
                .map_err(SqsError::from_model_error)?;
            for item in &page.items {
                if item.get("task_handle") == Some(&AttributeValue::S(task_handle.to_owned())) {
                    let task_id = attr_str(item, "task_id")?;
                    return Ok(Some((task_id, move_task_from_item(item)?)));
                }
            }
            match page.last_evaluated_key {
                Some(k) => cursor = Some(k),
                None => return Ok(None),
            }
        }
    }

    pub fn list_move_tasks(
        &self,
        source_arn: &str,
        max_results: u32,
    ) -> SqsResult<Vec<MessageMoveTaskInfo>> {
        let tables = self.ensure_tables()?;
        let resp = self
            .table
            .query(&QueryReq {
                table_id: tables.move_tasks_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "source_arn = :sa".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":sa".to_owned(),
                        AttributeValue::S(source_arn.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: false,
                limit: max_results.clamp(1, 10) as usize,
                exclusive_start_key: None,
            })
            .map_err(SqsError::from_model_error)?;
        resp.items.iter().map(move_task_from_item).collect()
    }
}
