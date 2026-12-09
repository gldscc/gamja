//! SQS queue & DLQ move-task catalog backed by `_gamja.sqs.queues` and `_gamja.sqs.move_tasks`
//! over `Arc<dyn TablePort>` + `Arc<dyn PlatformTableEnsurePort>`.

mod move_tasks;
pub mod record;

pub use record::{QueueRecord, RedriveAllowPolicy, RedrivePolicy};

use contracts::{
    sqs::{
        AddPermissionReq, CreateQueueReq, CreateQueueResp, DEFAULT_MAX_MESSAGE_SIZE,
        DEFAULT_MESSAGE_RETENTION_SECS, DEFAULT_VISIBILITY_TIMEOUT_SECS, RemovePermissionReq,
        SQS_MOVE_TASKS_TABLE, SQS_QUEUES_TABLE, SqsError, SqsErrorCode, SqsResult,
        format_queue_arn, parse_queue_arn, parse_queue_url_parts, platform_table_specs,
        validate_queue_name,
    },
    table::{
        AttributeValue, DeleteItemReq, GetItemReq, KeyCondition, KeyScalar,
        PlatformTableEnsurePort, PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TablePort,
    },
};
use model::{
    cache::ShardedTtlClockCache,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
use record::{apply_attributes, attributes_match_existing};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

const CATALOG_CACHE_TTL: Duration = Duration::from_secs(2);
const CATALOG_CACHE_CAP: usize = 4096;

#[derive(Clone, Copy, Debug)]
pub(crate) struct EnsuredSqsTables {
    pub(crate) queues_id: TableId,
    pub(crate) move_tasks_id: TableId,
}

/// Catalog adapter over `_gamja.sqs.queues` and `_gamja.sqs.move_tasks`.
pub struct SqsCatalog {
    pub(crate) table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    region: String,
    endpoint_base: String,
    clock: Arc<dyn Clock>,
    tables: Mutex<Option<EnsuredSqsTables>>,
    cache: ShardedTtlClockCache<String, QueueRecord>,
}

impl SqsCatalog {
    pub fn new(
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        region: impl Into<String>,
        endpoint_base: impl Into<String>,
    ) -> Self {
        Self::with_clock(table, ensure, region, endpoint_base, Arc::new(SystemClock))
    }

    pub fn with_clock(
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        region: impl Into<String>,
        endpoint_base: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            table,
            ensure,
            region: region.into(),
            endpoint_base: endpoint_base.into().trim_end_matches('/').to_owned(),
            clock,
            tables: Mutex::new(None),
            cache: ShardedTtlClockCache::new(CATALOG_CACHE_CAP, CATALOG_CACHE_TTL),
        }
    }

    pub fn queue_pk(namespace: &str, queue_name: &str) -> String {
        format!("{namespace}/{queue_name}")
    }

    fn split_queue_pk(pk: &str) -> SqsResult<(&str, &str)> {
        let Some((namespace, queue_name)) = pk.split_once('/') else {
            return Err(SqsError::non_existent_queue());
        };
        if namespace.is_empty() || queue_name.is_empty() {
            return Err(SqsError::non_existent_queue());
        }
        Ok((namespace, queue_name))
    }

    pub fn format_url(&self, namespace: &str, queue_name: &str) -> String {
        let acct = if namespace == "root" {
            "000000000000"
        } else {
            namespace
        };
        format!("{}/{acct}/{queue_name}", self.endpoint_base)
    }

    pub(crate) fn ensure_tables(&self) -> SqsResult<EnsuredSqsTables> {
        let mut guard = self.tables.lock();
        if let Some(t) = *guard {
            return Ok(t);
        }
        let reply = self
            .ensure
            .ensure_platform_tables(&platform_table_specs())
            .map_err(SqsError::from_model_error)?;
        let queues_id = reply
            .tables
            .iter()
            .find(|t| t.name == SQS_QUEUES_TABLE)
            .map(|t| t.table_id)
            .ok_or_else(|| SqsError::internal("missing _gamja.sqs.queues table"))?;
        let move_tasks_id = reply
            .tables
            .iter()
            .find(|t| t.name == SQS_MOVE_TASKS_TABLE)
            .map(|t| t.table_id)
            .ok_or_else(|| SqsError::internal("missing _gamja.sqs.move_tasks table"))?;
        let ensured = EnsuredSqsTables {
            queues_id,
            move_tasks_id,
        };
        *guard = Some(ensured);
        Ok(ensured)
    }

    pub fn create_queue(&self, req: &CreateQueueReq) -> SqsResult<(CreateQueueResp, bool)> {
        let ns = if req.namespace.is_empty() {
            "root"
        } else {
            req.namespace.as_str()
        };
        let wants_fifo = req
            .attributes
            .get("FifoQueue")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let is_fifo_name = req.queue_name.ends_with(".fifo");
        if is_fifo_name && !wants_fifo && req.attributes.contains_key("FifoQueue") {
            return Err(SqsError::invalid_attr_val(
                "FIFO queue name must have FifoQueue=true",
            ));
        }
        let fifo = wants_fifo || is_fifo_name;
        validate_queue_name(&req.queue_name, fifo)?;

        let pk = Self::queue_pk(ns, &req.queue_name);
        if let Some(existing) = self.get_queue_by_pk_uncached_raw(&pk)? {
            if existing.deleting {
                return Err(SqsError::new(
                    SqsErrorCode::QueueDeletedRecently,
                    "A queue with this name is currently being deleted",
                ));
            }
            if !attributes_match_existing(&existing, &req.attributes, fifo) {
                return Err(SqsError::queue_exists(
                    "A queue already exists with the same name and a different value for an attribute",
                ));
            }
            return Ok((
                CreateQueueResp {
                    queue_url: existing.queue_url,
                    queue_arn: existing.queue_arn,
                },
                false,
            ));
        }

        let now = self.clock.now_secs();
        let mut rec = QueueRecord {
            pk: pk.clone(),
            namespace: ns.to_owned(),
            queue_name: req.queue_name.clone(),
            queue_arn: format_queue_arn(&self.region, ns, &req.queue_name),
            queue_url: self.format_url(ns, &req.queue_name),
            fifo,
            content_based_dedup: false,
            dedup_scope: if fifo {
                "queue".to_owned()
            } else {
                String::new()
            },
            fifo_throughput_limit: if fifo {
                "perQueue".to_owned()
            } else {
                String::new()
            },
            delay_seconds: 0,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            message_retention_period: DEFAULT_MESSAGE_RETENTION_SECS,
            receive_wait_time_seconds: 0,
            visibility_timeout: DEFAULT_VISIBILITY_TIMEOUT_SECS,
            policy: None,
            redrive_policy: None,
            dlq_target_arn: None,
            redrive_allow_policy: None,
            tags: req.tags.clone(),
            created_ts: now,
            last_modified_ts: now,
            last_purge_ms: 0,
            deleting: false,
        };
        apply_attributes(&mut rec, &req.attributes, true)?;
        self.save_queue(&rec)?;
        Ok((
            CreateQueueResp {
                queue_url: rec.queue_url,
                queue_arn: rec.queue_arn,
            },
            true,
        ))
    }

    pub fn get_queue_by_url(&self, queue_url: &str, default_ns: &str) -> SqsResult<QueueRecord> {
        let (ns, name) = parse_queue_url_parts(queue_url, default_ns)?;
        let pk = Self::queue_pk(&ns, &name);
        self.get_queue_by_pk(&pk)
    }

    pub fn get_queue_by_pk(&self, pk: &str) -> SqsResult<QueueRecord> {
        if let Some(hit) = self.cache.get(&pk.to_owned())
            && !hit.deleting
        {
            return Ok(hit);
        }
        self.get_queue_by_pk_uncached_active(pk)?
            .ok_or_else(SqsError::non_existent_queue)
    }

    pub fn get_queue_by_pk_uncached_active(&self, pk: &str) -> SqsResult<Option<QueueRecord>> {
        match self.get_queue_by_pk_uncached_raw(pk)? {
            Some(rec) if !rec.deleting => {
                self.cache.insert(pk.to_owned(), rec.clone());
                Ok(Some(rec))
            }
            _ => {
                self.cache.remove(&pk.to_owned());
                Ok(None)
            }
        }
    }

    fn get_queue_by_pk_uncached_raw(&self, pk: &str) -> SqsResult<Option<QueueRecord>> {
        let (namespace, queue_name) = Self::split_queue_pk(pk)?;
        let tables = self.ensure_tables()?;
        let resp = self
            .table
            .get_item(&GetItemReq {
                table_id: tables.queues_id,
                key: TableKey {
                    pk: KeyScalar::String(namespace.to_owned()),
                    sk: Some(KeyScalar::String(queue_name.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(SqsError::from_model_error)?;
        match resp.item {
            Some(item) => Ok(Some(QueueRecord::from_item(&item)?)),
            None => Ok(None),
        }
    }

    /// Persist `deleting = true` in `_gamja.sqs.queues` and evict the cache entry so concurrent
    /// opens and restarts fail closed while purge and route unpinning complete (retryable if
    /// already marked `deleting = true`).
    pub fn mark_queue_deleting_by_url(
        &self,
        queue_url: &str,
        default_ns: &str,
    ) -> SqsResult<QueueRecord> {
        let (ns, name) = parse_queue_url_parts(queue_url, default_ns)?;
        let pk = Self::queue_pk(&ns, &name);
        let mut rec = self
            .get_queue_by_pk_uncached_raw(&pk)?
            .ok_or_else(SqsError::non_existent_queue)?;
        if !rec.deleting {
            rec.deleting = true;
            rec.last_modified_ts = self.clock.now_secs();
            self.save_queue(&rec)?;
        } else {
            self.cache.remove(&pk);
        }
        Ok(rec)
    }

    pub fn get_queue_by_arn(&self, arn: &str) -> SqsResult<QueueRecord> {
        let (_, ns, name) = parse_queue_arn(arn)?;
        let pk = Self::queue_pk(&ns, &name);
        if let Ok(rec) = self.get_queue_by_pk(&pk)
            && rec.queue_arn == arn
        {
            return Ok(rec);
        }
        let tables = self.ensure_tables()?;
        let resp = self
            .table
            .query(&QueryReq {
                table_id: tables.queues_id,
                index_name: Some("by_arn".to_owned()),
                key_condition: KeyCondition {
                    expression: "queue_arn = :arn".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":arn".to_owned(),
                        AttributeValue::S(arn.to_owned()),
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
        let item = resp
            .items
            .into_iter()
            .next()
            .ok_or_else(SqsError::non_existent_queue)?;
        let rec = QueueRecord::from_item(&item)?;
        if rec.deleting {
            return Err(SqsError::non_existent_queue());
        }
        Ok(rec)
    }

    pub fn delete_queue(&self, pk: &str) -> SqsResult<()> {
        let (namespace, queue_name) = Self::split_queue_pk(pk)?;
        let tables = self.ensure_tables()?;
        self.table
            .delete_item(&DeleteItemReq {
                table_id: tables.queues_id,
                key: TableKey {
                    pk: KeyScalar::String(namespace.to_owned()),
                    sk: Some(KeyScalar::String(queue_name.to_owned())),
                },
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(SqsError::from_model_error)?;
        self.cache.remove(&pk.to_owned());
        Ok(())
    }

    pub fn set_queue_attributes(
        &self,
        pk: &str,
        attrs: &BTreeMap<String, String>,
    ) -> SqsResult<QueueRecord> {
        let mut rec = self
            .get_queue_by_pk_uncached_active(pk)?
            .ok_or_else(SqsError::non_existent_queue)?;
        apply_attributes(&mut rec, attrs, false)?;
        rec.last_modified_ts = self.clock.now_secs();
        self.save_queue(&rec)?;
        Ok(rec)
    }

    pub fn record_purge(&self, pk: &str, ts_ms: u64) -> SqsResult<()> {
        let mut rec = self
            .get_queue_by_pk_uncached_active(pk)?
            .ok_or_else(SqsError::non_existent_queue)?;
        rec.last_purge_ms = ts_ms;
        rec.last_modified_ts = self.clock.now_secs();
        self.save_queue(&rec)
    }

    pub fn add_permission(&self, req: &AddPermissionReq) -> SqsResult<QueueRecord> {
        if req.label.is_empty() || req.label.len() > 80 {
            return Err(SqsError::invalid_param("Invalid permission Label"));
        }
        if req.aws_account_ids.is_empty() || req.actions.is_empty() {
            return Err(SqsError::missing_param(
                "AWSAccountId and ActionName are required",
            ));
        }
        let mut rec = self.get_queue_by_url(&req.queue_url, "root")?;
        let mut doc: Value = match &rec.policy {
            Some(p) => serde_json::from_str(p)
                .map_err(|_| SqsError::invalid_attr_val("Corrupt queue policy JSON"))?,
            None => json!({
                "Version": "2012-10-17",
                "Id": format!("{}/SQSDefaultPolicy", rec.queue_arn),
                "Statement": []
            }),
        };
        let principals: Vec<Value> = req
            .aws_account_ids
            .iter()
            .map(|id| Value::String(id.clone()))
            .collect();
        let actions: Vec<Value> = req
            .actions
            .iter()
            .map(|act| {
                if act.starts_with("sqs:") || act == "*" {
                    Value::String(act.clone())
                } else {
                    Value::String(format!("sqs:{act}"))
                }
            })
            .collect();
        let stmt = json!({
            "Sid": req.label,
            "Effect": "Allow",
            "Principal": { "AWS": principals },
            "Action": actions,
            "Resource": rec.queue_arn,
        });
        let stmts = doc
            .as_object_mut()
            .and_then(|o| o.get_mut("Statement"))
            .and_then(Value::as_array_mut)
            .ok_or_else(|| SqsError::invalid_attr_val("Policy Statement must be an array"))?;
        stmts.retain(|s| s.get("Sid").and_then(Value::as_str) != Some(req.label.as_str()));
        stmts.push(stmt);
        rec.policy =
            Some(serde_json::to_string(&doc).map_err(|e| SqsError::internal(e.to_string()))?);
        rec.last_modified_ts = self.clock.now_secs();
        self.save_queue(&rec)?;
        Ok(rec)
    }

    pub fn remove_permission(&self, req: &RemovePermissionReq) -> SqsResult<QueueRecord> {
        let mut rec = self.get_queue_by_url(&req.queue_url, "root")?;
        let Some(ref p) = rec.policy else {
            return Err(SqsError::invalid_param("Queue policy does not exist"));
        };
        let mut doc: Value = serde_json::from_str(p)
            .map_err(|_| SqsError::invalid_attr_val("Corrupt queue policy JSON"))?;
        let stmts = doc
            .as_object_mut()
            .and_then(|o| o.get_mut("Statement"))
            .and_then(Value::as_array_mut)
            .ok_or_else(|| SqsError::invalid_attr_val("Policy Statement must be an array"))?;
        let before = stmts.len();
        stmts.retain(|s| s.get("Sid").and_then(Value::as_str) != Some(req.label.as_str()));
        if stmts.len() == before {
            return Err(SqsError::invalid_param("Permission label not found"));
        }
        rec.policy = if stmts.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&doc).map_err(|e| SqsError::internal(e.to_string()))?)
        };
        rec.last_modified_ts = self.clock.now_secs();
        self.save_queue(&rec)?;
        Ok(rec)
    }

    pub fn tag_queue(&self, queue_url: &str, tags: &BTreeMap<String, String>) -> SqsResult<()> {
        let mut rec = self.get_queue_by_url(queue_url, "root")?;
        for (k, v) in tags {
            rec.tags.insert(k.clone(), v.clone());
        }
        if rec.tags.len() > contracts::sqs::validation::MAX_TAGS_PER_QUEUE {
            return Err(SqsError::invalid_param("Exceeded max tags per queue (50)"));
        }
        rec.last_modified_ts = self.clock.now_secs();
        self.save_queue(&rec)
    }

    pub fn untag_queue(&self, queue_url: &str, keys: &[String]) -> SqsResult<()> {
        let mut rec = self.get_queue_by_url(queue_url, "root")?;
        for k in keys {
            rec.tags.remove(k);
        }
        rec.last_modified_ts = self.clock.now_secs();
        self.save_queue(&rec)
    }

    pub fn list_queues(
        &self,
        namespace: &str,
        prefix: Option<&str>,
        next_token: Option<&str>,
        max_results: Option<u32>,
    ) -> SqsResult<(Vec<String>, Option<String>)> {
        let tables = self.ensure_tables()?;
        let limit = max_results.unwrap_or(1000).clamp(1, 1000) as usize;
        let name_prefix = prefix.filter(|p| !p.is_empty());
        let (expression, expr_attr_values) = if let Some(pfx) = name_prefix {
            (
                "namespace = :ns AND begins_with(queue_name, :pfx)".to_owned(),
                BTreeMap::from([
                    (":ns".to_owned(), AttributeValue::S(namespace.to_owned())),
                    (":pfx".to_owned(), AttributeValue::S(pfx.to_owned())),
                ]),
            )
        } else {
            (
                "namespace = :ns".to_owned(),
                BTreeMap::from([(":ns".to_owned(), AttributeValue::S(namespace.to_owned()))]),
            )
        };
        let start_key = next_token.map(|sk| TableKey {
            pk: KeyScalar::String(namespace.to_owned()),
            sk: Some(KeyScalar::String(sk.to_owned())),
        });
        let resp = self
            .table
            .query(&QueryReq {
                table_id: tables.queues_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression,
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values,
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit,
                exclusive_start_key: start_key,
            })
            .map_err(SqsError::from_model_error)?;
        let mut urls = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            if let Ok(rec) = QueueRecord::from_item(item)
                && !rec.deleting
            {
                urls.push(rec.queue_url);
            }
        }
        let next = resp.last_evaluated_key.and_then(|k| match k.sk {
            Some(KeyScalar::String(s)) => Some(s),
            _ => None,
        });
        Ok((urls, next))
    }

    pub fn list_dlq_source_queues(
        &self,
        dlq_arn: &str,
        next_token: Option<&str>,
        max_results: Option<u32>,
    ) -> SqsResult<(Vec<String>, Option<String>)> {
        let tables = self.ensure_tables()?;
        let limit = max_results.unwrap_or(1000).clamp(1, 1000) as usize;
        let start_key = next_token.map(|pk| TableKey {
            pk: KeyScalar::String(dlq_arn.to_owned()),
            sk: Some(KeyScalar::String(pk.to_owned())),
        });
        let resp = self
            .table
            .query(&QueryReq {
                table_id: tables.queues_id,
                index_name: Some("by_dlq_target".to_owned()),
                key_condition: KeyCondition {
                    expression: "dlq_target_arn = :arn".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":arn".to_owned(),
                        AttributeValue::S(dlq_arn.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit,
                exclusive_start_key: start_key,
            })
            .map_err(SqsError::from_model_error)?;
        let mut urls = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            if let Ok(rec) = QueueRecord::from_item(item)
                && !rec.deleting
            {
                urls.push(rec.queue_url);
            }
        }
        let next = resp.last_evaluated_key.and_then(|k| match k.sk {
            Some(KeyScalar::String(s)) => Some(s),
            _ => None,
        });
        Ok((urls, next))
    }

    fn save_queue(&self, rec: &QueueRecord) -> SqsResult<()> {
        let tables = self.ensure_tables()?;
        self.table
            .put_item(&PutItemReq {
                table_id: tables.queues_id,
                item: rec.to_item(),
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(SqsError::from_model_error)?;
        if rec.deleting {
            self.cache.remove(&rec.pk);
        } else {
            self.cache.insert(rec.pk.clone(), rec.clone());
        }
        Ok(())
    }
}
