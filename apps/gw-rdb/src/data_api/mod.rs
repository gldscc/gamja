//! `:8086` AWS RDS Data API (`RDSDataService`) REST JSON HTTP/1.1 router & server.
//!
//! Strictly stateless across `gamja-gw-rdb` replicas: transaction context is carried inside an
//! HMAC-SHA256-authenticated `transactionId` token ([`tx_token::StatelessTxToken`]) with zero
//! pod-local volatile transaction state.

pub mod error;
mod http_server;
pub mod params;
pub mod secret;
pub mod tx_token;
pub mod types;

pub use http_server::serve_data_api;
pub use tx_token::{StatelessTxToken, TX_TOKEN_DOMAIN, TxCallerIdentity};

use crate::auth::RdsDataVerifier;
use auth::sigv4::SigV4Request;
use bytes::{Buf, Bytes};
use contracts::{
    authz::parse_arn,
    iam_actions::rds_data as iam,
    rdb::{RdbCommandTag, RdbIsolationLevel, RdbPort, RdbSessionContext},
};
use error::{DataApiError, body_collect_error_response, to_http_error};
use gateway_kit::http::{BodyByteBudget, request_id, with_request_id_span};
use http::{Method, Request, Response};
use http_body_util::Full;
use http_server::{collect_budgeted_body, ok_json_response};
use hyper::body::{Body, Incoming};
use params::{bind_parameters, rewrite_named_sql};
use secret::{SecretResolver, resolve_and_verify_db_user, validate_secret_arn};
use serde::Serialize;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use tx_token::{decode_tx_token, encode_tx_token};
use types::{
    AwsField, BatchExecuteStatementRequest, BatchExecuteStatementResponse, BeginTransactionRequest,
    BeginTransactionResponse, CommitTransactionRequest, CommitTransactionResponse,
    ExecuteStatementRequest, ExecuteStatementResponse, RollbackTransactionRequest,
    RollbackTransactionResponse, UpdateResult, column_metadata_from_rdb, format_records_as_json,
};
use zeroize::Zeroizing;

/// Runtime options for [`RdsDataApiApp`].
pub struct DataApiOptions {
    pub default_cluster: String,
    pub tx_token_key: Zeroizing<[u8; 32]>,
    pub max_active_requests: usize,
    pub max_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
}

/// Shared stateless AWS RDS Data API (`RDSDataService`) application.
pub struct RdsDataApiApp {
    backend: Arc<dyn RdbPort>,
    verifier: Arc<RdsDataVerifier>,
    secret_resolver: Option<Arc<dyn SecretResolver>>,
    default_cluster: String,
    tx_token_key: Zeroizing<[u8; 32]>,
    active_limit: Arc<Semaphore>,
    body_budget: Arc<BodyByteBudget>,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    request_timeout: Duration,
}

impl RdsDataApiApp {
    pub fn new(
        backend: Arc<dyn RdbPort>,
        verifier: Arc<RdsDataVerifier>,
        secret_resolver: Option<Arc<dyn SecretResolver>>,
        options: DataApiOptions,
    ) -> Arc<Self> {
        let budget_limit = options
            .max_inflight_body_bytes
            .max(options.max_body_bytes.max(1));
        Arc::new(Self {
            backend,
            verifier,
            secret_resolver,
            default_cluster: options.default_cluster,
            tx_token_key: options.tx_token_key,
            active_limit: Arc::new(Semaphore::new(options.max_active_requests.max(1))),
            body_budget: Arc::new(BodyByteBudget::new(budget_limit)),
            max_body_bytes: options.max_body_bytes,
            body_read_timeout: options.body_read_timeout,
            request_timeout: options.request_timeout,
        })
    }

    pub fn body_budget(&self) -> &Arc<BodyByteBudget> {
        &self.body_budget
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        self.handle_http_body(req).await
    }

    pub async fn handle_http_body<B>(self: Arc<Self>, req: Request<B>) -> Response<Full<Bytes>>
    where
        B: Body + Unpin,
        B::Data: Buf,
    {
        let (parts, body) = req.into_parts();
        let Ok(req_id_val) = request_id(&parts) else {
            return gateway_kit::http::request_id_unavailable_response();
        };
        let req_id = req_id_val.to_string();
        with_request_id_span(req_id_val, async move {
            let transport = self.verifier.resolve_edge_transport(
                parts.extensions.get::<SocketAddr>().map(SocketAddr::ip),
                gateway_kit::http::verified_peer(&parts.extensions),
                &parts.headers,
            );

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

            let body_bytes = match collect_budgeted_body(
                body,
                &parts.headers,
                self.max_body_bytes,
                &self.body_budget,
                self.body_read_timeout,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => return body_collect_error_response(err, &req_id),
            };

            let path = parts.uri.path();
            let query = parts.uri.query().unwrap_or("");
            let sig_req = SigV4Request {
                method: parts.method.as_str(),
                path,
                query,
                headers: &parts.headers,
                body: body_bytes.as_bytes(),
            };

            let result = match path {
                "/Execute" => {
                    self.handle_execute(sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/BatchExecute" => {
                    self.handle_batch_execute(sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/BeginTransaction" => {
                    self.handle_begin_tx(sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/CommitTransaction" => {
                    self.handle_commit_tx(sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/RollbackTransaction" => {
                    self.handle_rollback_tx(sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                _ => Err(DataApiError::not_found(format!(
                    "unknown RDS Data API route '{path}'"
                ))),
            };
            drop(body_bytes);

            match result {
                Ok(json_bytes) => ok_json_response(json_bytes, &req_id),
                Err(err) => to_http_error(&err, &req_id),
            }
        })
        .await
    }

    async fn handle_execute(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: ExecuteStatementRequest = parse_json(body)?;
        let (cluster, resource_arn) =
            parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::EXECUTE_STATEMENT,
                &resource_arn,
                Some(secret_arn),
                transport,
            )
            .await?;
        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = req
            .transaction_id
            .as_deref()
            .map(|raw| decode_tx_token(&self.tx_token_key, raw, &cluster, caller))
            .transpose()?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;
        let session = build_session(
            cluster,
            req.database,
            req.schema,
            db_user,
            tx_token.as_ref(),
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
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: BatchExecuteStatementRequest = parse_json(body)?;
        let (cluster, resource_arn) =
            parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::BATCH_EXECUTE_STATEMENT,
                &resource_arn,
                Some(secret_arn),
                transport,
            )
            .await?;
        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = req
            .transaction_id
            .as_deref()
            .map(|raw| decode_tx_token(&self.tx_token_key, raw, &cluster, caller))
            .transpose()?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;
        let session = build_session(
            cluster,
            req.database,
            req.schema,
            db_user,
            tx_token.as_ref(),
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
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: BeginTransactionRequest = parse_json(body)?;
        let (cluster, resource_arn) =
            parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::BEGIN_TRANSACTION,
                &resource_arn,
                Some(secret_arn),
                transport,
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

        let session = build_session(cluster.clone(), req.database, req.schema, db_user, None);
        let resp = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .begin_tx(&session, RdbIsolationLevel::ReadCommitted, false),
        )
        .await
        .map_err(|_| DataApiError::timeout("BeginTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        let transaction_id = encode_tx_token(
            &self.tx_token_key,
            &StatelessTxToken {
                tx_id: resp.tx_id,
                cluster,
                database: session.database,
                schema: session.schema,
                user: session.user,
                node_hint: String::new(),
                caller_principal: id.principal,
                caller_namespace: id.namespace,
            },
        )?;
        to_json_vec(&BeginTransactionResponse { transaction_id })
    }

    async fn handle_commit_tx(
        &self,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: CommitTransactionRequest = parse_json(body)?;
        let (cluster, resource_arn) =
            parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = req
            .secret_arn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| validate_secret_arn(Some(s)))
            .transpose()?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::COMMIT_TRANSACTION,
                &resource_arn,
                secret_arn,
                transport,
            )
            .await?;

        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = decode_tx_token(&self.tx_token_key, &req.transaction_id, &cluster, caller)?;
        let session = build_session(cluster, None, None, None, Some(&tx_token));
        tokio::time::timeout(
            self.request_timeout,
            self.backend.commit_tx(&session, tx_token.tx_id),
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
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: RollbackTransactionRequest = parse_json(body)?;
        let (cluster, resource_arn) =
            parse_cluster_from_arn(&req.resource_arn, &self.default_cluster)?;
        let secret_arn = req
            .secret_arn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| validate_secret_arn(Some(s)))
            .transpose()?;
        let id = self
            .verifier
            .verify_and_authorize(
                sig_req,
                iam::ROLLBACK_TRANSACTION,
                &resource_arn,
                secret_arn,
                transport,
            )
            .await?;

        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = decode_tx_token(&self.tx_token_key, &req.transaction_id, &cluster, caller)?;
        let session = build_session(cluster, None, None, None, Some(&tx_token));
        tokio::time::timeout(
            self.request_timeout,
            self.backend.rollback_tx(&session, tx_token.tx_id),
        )
        .await
        .map_err(|_| DataApiError::timeout("RollbackTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        to_json_vec(&RollbackTransactionResponse {
            transaction_status: "Rollback Complete".to_owned(),
        })
    }
}

/// Resolve the target cluster and the canonical `arn:gamja:rdb:` Authorizer resource from a
/// client `resourceArn` written in either the `arn:aws:rds:` or `arn:gamja:rdb:` spelling.
fn parse_cluster_from_arn(
    resource_arn: &str,
    default_cluster: &str,
) -> std::result::Result<(String, String), DataApiError> {
    let arn = parse_arn(resource_arn)
        .map_err(|e| DataApiError::bad_request(format!("invalid resourceArn: {e}")))?;
    if arn.canonical_service() != "rdb" {
        return Err(DataApiError::bad_request(
            "resourceArn must target service 'rds' or 'rdb'",
        ));
    }
    let cluster = arn
        .resource
        .strip_prefix("cluster:")
        .filter(|s| !s.is_empty())
        .unwrap_or(default_cluster);
    Ok((cluster.to_owned(), arn.to_gamja_arn()))
}

fn build_session(
    cluster: String,
    database: Option<String>,
    schema: Option<String>,
    resolved_user: Option<String>,
    tx_token: Option<&StatelessTxToken>,
) -> RdbSessionContext {
    let db = database
        .or_else(|| tx_token.map(|t| t.database.clone()))
        .unwrap_or_else(|| "postgres".to_owned());
    let sch = schema
        .or_else(|| tx_token.map(|t| t.schema.clone()))
        .unwrap_or_else(|| "public".to_owned());
    let user = resolved_user
        .or_else(|| tx_token.map(|t| t.user.clone()))
        .unwrap_or_else(|| "postgres".to_owned());
    RdbSessionContext {
        cluster: tx_token.map_or(cluster, |t| t.cluster.clone()),
        database: db,
        schema: sch.clone(),
        user,
        tx_id: tx_token.map(|t| t.tx_id),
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

#[cfg(test)]
mod arn_tests {
    use super::parse_cluster_from_arn;

    #[test]
    fn parse_cluster_from_arn_accepts_aws_and_gamja_spellings_and_returns_canonical_resource() {
        for raw in [
            "arn:aws:rds:us-east-1:000000000000:cluster:orders",
            "arn:aws:rds:us-east-1:root:cluster:orders",
            "arn:gamja:rdb:us-east-1:root:cluster:orders",
            "arn:gamja:rdb:us-east-1:000000000000:cluster:orders",
        ] {
            let (cluster, resource) = parse_cluster_from_arn(raw, "default").unwrap();
            assert_eq!(cluster, "orders", "{raw}");
            assert_eq!(
                resource, "arn:gamja:rdb:us-east-1:root:cluster:orders",
                "{raw}"
            );
        }
        let (cluster, resource) =
            parse_cluster_from_arn("arn:aws:rds:us-east-1:tenant-a:db:main", "default").unwrap();
        assert_eq!(cluster, "default");
        assert_eq!(resource, "arn:gamja:rdb:us-east-1:tenant-a:db:main");
        for bad in [
            "arn:aws:s3:::bucket",
            "arn:gamja:table:us-east-1:root:table/orders",
            "arn:other:rds:us-east-1:root:cluster:orders",
            "arn:aws:rds:us-east-1:root:cluster:",
            "not-an-arn",
        ] {
            assert!(parse_cluster_from_arn(bad, "default").is_err(), "{bad}");
        }
    }
}
