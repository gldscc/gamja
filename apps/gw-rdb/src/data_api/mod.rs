//! `:8086` AWS RDS Data API (`RDSDataService`) REST JSON HTTP/1.1 router & server.

pub mod error;
mod http_server;
pub mod params;
pub mod secret;
pub mod types;

pub use http_server::serve_data_api;

use crate::auth::RdsDataVerifier;
use auth::sigv4::SigV4Request;
use bytes::Bytes;
use contracts::{
    authz::parse_arn,
    iam_actions::rds_data as iam,
    rdb::{RdbCommandTag, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbTxId},
};
use error::{DataApiError, to_http_error};
use http::{Method, Request, Response};
use http_body_util::Full;
use http_server::{collect_limited_body, ok_json_response};
use hyper::body::Incoming;
use params::{bind_parameters, rewrite_named_sql};
use parking_lot::Mutex;
use secret::{SecretResolver, resolve_and_verify_db_user, validate_secret_arn};
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
use types::{
    AwsField, BatchExecuteStatementRequest, BatchExecuteStatementResponse, BeginTransactionRequest,
    BeginTransactionResponse, CommitTransactionRequest, CommitTransactionResponse,
    ExecuteStatementRequest, ExecuteStatementResponse, RollbackTransactionRequest,
    RollbackTransactionResponse, UpdateResult, column_metadata_from_rdb, format_records_as_json,
};

const MAX_TRACKED_DATA_API_TXS: usize = 4096;

#[derive(Clone, Debug)]
struct TrackedTx {
    cluster: String,
    database: String,
    schema: String,
    user: String,
}

#[derive(Default)]
struct TxRegistry {
    map: HashMap<u64, TrackedTx>,
    order: VecDeque<u64>,
}

impl TxRegistry {
    fn insert(&mut self, tx_id: RdbTxId, meta: TrackedTx) {
        let id = tx_id.get();
        if self.map.insert(id, meta).is_none() {
            self.order.push_back(id);
            while self.order.len() > MAX_TRACKED_DATA_API_TXS {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                }
            }
        }
    }

    fn get(&self, tx_id: RdbTxId) -> Option<TrackedTx> {
        self.map.get(&tx_id.get()).cloned()
    }

    fn remove(&mut self, tx_id: RdbTxId) -> Option<TrackedTx> {
        self.map.remove(&tx_id.get())
    }
}

/// Shared stateless AWS RDS Data API (`RDSDataService`) application.
pub struct RdsDataApiApp {
    backend: Arc<dyn RdbPort>,
    verifier: Arc<RdsDataVerifier>,
    secret_resolver: Option<Arc<dyn SecretResolver>>,
    default_cluster: String,
    active_limit: Arc<Semaphore>,
    max_body_bytes: usize,
    request_timeout: Duration,
    req_seq: AtomicU64,
    txs: Mutex<TxRegistry>,
}

impl RdsDataApiApp {
    pub fn new(
        backend: Arc<dyn RdbPort>,
        verifier: Arc<RdsDataVerifier>,
        default_cluster: impl Into<String>,
        max_active_requests: usize,
        max_body_bytes: usize,
        request_timeout: Duration,
    ) -> Arc<Self> {
        Self::with_secret_resolver(
            backend,
            verifier,
            None,
            default_cluster,
            max_active_requests,
            max_body_bytes,
            request_timeout,
        )
    }

    pub fn with_secret_resolver(
        backend: Arc<dyn RdbPort>,
        verifier: Arc<RdsDataVerifier>,
        secret_resolver: Option<Arc<dyn SecretResolver>>,
        default_cluster: impl Into<String>,
        max_active_requests: usize,
        max_body_bytes: usize,
        request_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend,
            verifier,
            secret_resolver,
            default_cluster: default_cluster.into(),
            active_limit: Arc::new(Semaphore::new(max_active_requests.max(1))),
            max_body_bytes,
            request_timeout,
            req_seq: AtomicU64::new(1),
            txs: Mutex::new(TxRegistry::default()),
        })
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let req_id = format!("gjrdb-{}", self.req_seq.fetch_add(1, Ordering::Relaxed));
        let (parts, body) = req.into_parts();
        let peer_ip = parts.extensions.get::<SocketAddr>().map(SocketAddr::ip);

        if parts.method != Method::POST {
            return to_http_error(
                &DataApiError::bad_request("RDS Data API requires HTTP POST"),
                &req_id,
            );
        }

        let Ok(_permit) = self.active_limit.try_acquire() else {
            return to_http_error(
                &DataApiError::bad_request("gateway active request limit reached"),
                &req_id,
            );
        };

        let body_bytes = match collect_limited_body(body, self.max_body_bytes).await {
            Ok(b) => b,
            Err(err) => return to_http_error(&err, &req_id),
        };

        let path = parts.uri.path();
        let query = parts.uri.query().unwrap_or("");
        let sig_req = SigV4Request {
            method: parts.method.as_str(),
            path,
            query,
            headers: &parts.headers,
            body: &body_bytes,
        };

        let result = match path {
            "/Execute" => self.handle_execute(sig_req, &body_bytes, peer_ip).await,
            "/BatchExecute" => {
                self.handle_batch_execute(sig_req, &body_bytes, peer_ip)
                    .await
            }
            "/BeginTransaction" => self.handle_begin_tx(sig_req, &body_bytes, peer_ip).await,
            "/CommitTransaction" => self.handle_commit_tx(sig_req, &body_bytes, peer_ip).await,
            "/RollbackTransaction" => self.handle_rollback_tx(sig_req, &body_bytes, peer_ip).await,
            _ => Err(DataApiError::not_found(format!(
                "unknown RDS Data API route '{path}'"
            ))),
        };

        match result {
            Ok(json_bytes) => ok_json_response(json_bytes, &req_id),
            Err(err) => to_http_error(&err, &req_id),
        }
    }

    async fn handle_execute(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        peer_ip: Option<std::net::IpAddr>,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: ExecuteStatementRequest = parse_json(body)?;
        let cluster = parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::EXECUTE_STATEMENT,
                &req.resource_arn,
                Some(secret_arn),
                peer_ip,
            )
            .await?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;

        let tx_id = match req.transaction_id.as_deref() {
            Some(raw) => Some(parse_tx_id(raw)?),
            None => None,
        };
        let tracked = tx_id.and_then(|id| self.txs.lock().get(id));
        let session = build_session(
            cluster,
            req.database,
            req.schema,
            db_user,
            tx_id,
            tracked.as_ref(),
        );

        let (rewritten_sql, ordered_names) = rewrite_named_sql(&req.sql);
        let values = bind_parameters(&ordered_names, &req.parameters)?;

        let res = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .execute_statement(&session, &rewritten_sql, &values),
        )
        .await
        .map_err(|_| DataApiError::timeout("SQL statement execution timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        let format_json = req
            .format_records_as
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("JSON"));
        if let Some(ref fmt) = req.format_records_as
            && !fmt.eq_ignore_ascii_case("NONE")
            && !fmt.eq_ignore_ascii_case("JSON")
        {
            return Err(DataApiError::bad_request(format!(
                "unsupported formatRecordsAs value '{fmt}'"
            )));
        }

        let num_updated = match res.command_tag {
            RdbCommandTag::Select(_) | RdbCommandTag::Show | RdbCommandTag::Explain => 0,
            _ => res.rows_affected as i64,
        };
        let (column_metadata, records, formatted_records) = if format_json {
            let formatted = format_records_as_json(&res.columns, &res.rows)?;
            (None, None, Some(formatted))
        } else {
            let meta = if req.include_result_metadata && !res.columns.is_empty() {
                Some(
                    res.columns
                        .iter()
                        .map(|c| column_metadata_from_rdb(c, &session.schema))
                        .collect(),
                )
            } else {
                None
            };
            let recs = if !res.columns.is_empty() || !res.rows.is_empty() {
                Some(
                    res.rows
                        .iter()
                        .map(|row| row.values.iter().map(AwsField::from_rdb).collect())
                        .collect(),
                )
            } else {
                None
            };
            (meta, recs, None)
        };

        let generated_fields = if matches!(res.command_tag, RdbCommandTag::Insert(_)) {
            res.rows
                .first()
                .map(|r| r.values.iter().map(AwsField::from_rdb).collect())
        } else {
            None
        };

        to_json_vec(&ExecuteStatementResponse {
            column_metadata,
            records,
            formatted_records,
            number_of_records_updated: num_updated,
            generated_fields,
        })
    }

    async fn handle_batch_execute(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        peer_ip: Option<std::net::IpAddr>,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: BatchExecuteStatementRequest = parse_json(body)?;
        let cluster = parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::BATCH_EXECUTE_STATEMENT,
                &req.resource_arn,
                Some(secret_arn),
                peer_ip,
            )
            .await?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;

        let tx_id = match req.transaction_id.as_deref() {
            Some(raw) => Some(parse_tx_id(raw)?),
            None => None,
        };
        let tracked = tx_id.and_then(|id| self.txs.lock().get(id));
        let session = build_session(
            cluster,
            req.database,
            req.schema,
            db_user,
            tx_id,
            tracked.as_ref(),
        );

        let (rewritten_sql, ordered_names) = rewrite_named_sql(&req.sql);
        let mut bound_sets = Vec::with_capacity(req.parameter_sets.len());
        for set in &req.parameter_sets {
            bound_sets.push(bind_parameters(&ordered_names, set)?);
        }

        let batch = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .batch_execute(&session, &rewritten_sql, &bound_sets),
        )
        .await
        .map_err(|_| DataApiError::timeout("batch statement execution timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        let update_results = batch
            .results
            .iter()
            .map(|r| UpdateResult {
                generated_fields: r
                    .rows
                    .first()
                    .map(|row| row.values.iter().map(AwsField::from_rdb).collect())
                    .unwrap_or_default(),
            })
            .collect();

        to_json_vec(&BatchExecuteStatementResponse { update_results })
    }

    async fn handle_begin_tx(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        peer_ip: Option<std::net::IpAddr>,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: BeginTransactionRequest = parse_json(body)?;
        let cluster = parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::BEGIN_TRANSACTION,
                &req.resource_arn,
                Some(secret_arn),
                peer_ip,
            )
            .await?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;

        let session = build_session(
            cluster.clone(),
            req.database,
            req.schema,
            db_user,
            None,
            None,
        );
        let resp = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .begin_tx(&session, RdbIsolationLevel::ReadCommitted, false),
        )
        .await
        .map_err(|_| DataApiError::timeout("BeginTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        self.txs.lock().insert(
            resp.tx_id,
            TrackedTx {
                cluster,
                database: session.database,
                schema: session.schema,
                user: session.user,
            },
        );
        to_json_vec(&BeginTransactionResponse {
            transaction_id: format!("tx-{}", resp.tx_id.get()),
        })
    }

    async fn handle_commit_tx(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        peer_ip: Option<std::net::IpAddr>,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: CommitTransactionRequest = parse_json(body)?;
        let cluster = parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = req
            .secret_arn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| validate_secret_arn(Some(s)))
            .transpose()?;
        let _id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::COMMIT_TRANSACTION,
                &req.resource_arn,
                secret_arn,
                peer_ip,
            )
            .await?;

        let tx_id = parse_tx_id(&req.transaction_id)?;
        let tracked = self.txs.lock().remove(tx_id);
        let session = build_session(cluster, None, None, None, Some(tx_id), tracked.as_ref());
        tokio::time::timeout(
            self.request_timeout,
            self.backend.commit_tx(&session, tx_id),
        )
        .await
        .map_err(|_| DataApiError::timeout("CommitTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        to_json_vec(&CommitTransactionResponse {
            transaction_status: "Transaction Committed".to_owned(),
        })
    }

    async fn handle_rollback_tx(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        peer_ip: Option<std::net::IpAddr>,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: RollbackTransactionRequest = parse_json(body)?;
        let cluster = parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = req
            .secret_arn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| validate_secret_arn(Some(s)))
            .transpose()?;
        let _id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::ROLLBACK_TRANSACTION,
                &req.resource_arn,
                secret_arn,
                peer_ip,
            )
            .await?;

        let tx_id = parse_tx_id(&req.transaction_id)?;
        let tracked = self.txs.lock().remove(tx_id);
        let session = build_session(cluster, None, None, None, Some(tx_id), tracked.as_ref());
        tokio::time::timeout(
            self.request_timeout,
            self.backend.rollback_tx(&session, tx_id),
        )
        .await
        .map_err(|_| DataApiError::timeout("RollbackTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        to_json_vec(&RollbackTransactionResponse {
            transaction_status: "Rollback Complete".to_owned(),
        })
    }
}

fn parse_cluster_from_arn(
    resource_arn: &str,
    default_cluster: &str,
) -> std::result::Result<String, DataApiError> {
    let arn = parse_arn(resource_arn)
        .map_err(|e| DataApiError::bad_request(format!("invalid resourceArn: {e}")))?;
    if arn.service != "rds" {
        return Err(DataApiError::bad_request(
            "resourceArn must target service 'rds'",
        ));
    }
    let cluster = arn
        .resource
        .strip_prefix("cluster:")
        .filter(|s| !s.is_empty())
        .unwrap_or(default_cluster);
    Ok(cluster.to_owned())
}

fn parse_tx_id(raw: &str) -> std::result::Result<RdbTxId, DataApiError> {
    let digits = raw.strip_prefix("tx-").unwrap_or(raw);
    let id: u64 = digits
        .parse()
        .map_err(|_| DataApiError::bad_request(format!("invalid transactionId '{raw}'")))?;
    Ok(RdbTxId(id))
}

fn build_session(
    cluster: String,
    database: Option<String>,
    schema: Option<String>,
    resolved_user: Option<String>,
    tx_id: Option<RdbTxId>,
    tracked: Option<&TrackedTx>,
) -> RdbSessionContext {
    let db = database
        .or_else(|| tracked.map(|t| t.database.clone()))
        .unwrap_or_else(|| "postgres".to_owned());
    let sch = schema
        .or_else(|| tracked.map(|t| t.schema.clone()))
        .unwrap_or_else(|| "public".to_owned());
    let user = resolved_user
        .or_else(|| tracked.map(|t| t.user.clone()))
        .unwrap_or_else(|| "postgres".to_owned());
    RdbSessionContext {
        cluster: tracked.map_or(cluster, |t| t.cluster.clone()),
        database: db,
        schema: sch.clone(),
        user,
        tx_id,
        search_path: vec![sch],
        ..Default::default()
    }
}

fn parse_json<T: for<'de> serde::Deserialize<'de>>(
    bytes: &[u8],
) -> std::result::Result<T, DataApiError> {
    serde_json::from_slice(bytes)
        .map_err(|e| DataApiError::bad_request(format!("invalid JSON request body: {e}")))
}

fn to_json_vec<T: Serialize>(value: &T) -> std::result::Result<Vec<u8>, DataApiError> {
    serde_json::to_vec(value)
        .map_err(|e| DataApiError::bad_request(format!("response serialization error: {e}")))
}
