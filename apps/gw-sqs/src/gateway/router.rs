//! Dual wire HTTP/1.1 router auto-negotiating `X-Amz-Target: AmazonSQS.<Op>` (`awsJson1_0`)
//! and `2012-11-05` `AWS Query` XML (`application/x-www-form-urlencoded`).

use super::response::{encode_response, response_budget_exhausted};
use crate::{
    auth_sigv4::{SigV4Request, SigV4Verifier, SqsAuthContext},
    config::receive_admission_bytes,
    error::{SqsWireFormat, body_collect_error_response, to_http_error},
    wire_json::decode_json_request,
    wire_xml::decode_query_request,
};
use bytes::Bytes;
use contracts::{
    controller::PeerRole,
    iam_actions::sqs as iam,
    sqs::{
        SqsError, SqsPort, SqsResult, SqsRpcRequest, SqsRpcResponse, format_queue_arn,
        parse_queue_url_parts,
    },
};
use gateway_kit::http::{
    BodyByteBudget, ClusterTlsSlot, HttpServerConfig, collect_budgeted_body, parse_content_length,
    serve_api_http,
};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use model::Result;
use parking_lot::Mutex;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Bounded pre-auth request admission, buffered-body memory, and timeout limits for [`SqsGatewayApp`].
#[derive(Clone, Copy, Debug)]
pub struct SqsGatewayLimits {
    pub max_active_requests: usize,
    pub max_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    pub max_inflight_response_bytes: usize,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
}

/// Shared stateless SQS HTTP gateway application.
pub struct SqsGatewayApp {
    backend: Arc<dyn SqsPort>,
    verifier: Arc<SigV4Verifier>,
    active_limit: Arc<Semaphore>,
    body_budget: Arc<BodyByteBudget>,
    response_budget: Arc<BodyByteBudget>,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    request_timeout: Duration,
    req_seq: AtomicU64,
}

impl SqsGatewayApp {
    pub fn new(
        backend: Arc<dyn SqsPort>,
        verifier: Arc<SigV4Verifier>,
        limits: SqsGatewayLimits,
    ) -> Arc<Self> {
        let inflight_limit = limits.max_inflight_body_bytes.max(limits.max_body_bytes);
        Arc::new(Self {
            backend,
            verifier,
            active_limit: Arc::new(Semaphore::new(limits.max_active_requests.max(1))),
            body_budget: Arc::new(BodyByteBudget::new(inflight_limit)),
            response_budget: Arc::new(BodyByteBudget::new(limits.max_inflight_response_bytes)),
            max_body_bytes: limits.max_body_bytes,
            body_read_timeout: limits.body_read_timeout,
            request_timeout: limits.request_timeout,
            req_seq: AtomicU64::new(1),
        })
    }

    /// Number of currently available active-request permits.
    #[cfg(test)]
    pub(crate) fn available_active_permits(&self) -> usize {
        self.active_limit.available_permits()
    }

    /// Current aggregate buffered request body bytes reserved across in-flight requests.
    #[cfg(test)]
    pub(crate) fn inflight_body_bytes(&self) -> usize {
        self.body_budget.in_use()
    }

    /// Current aggregate buffered response bytes reserved across in-flight receives.
    #[cfg(test)]
    pub(crate) fn inflight_response_bytes(&self) -> usize {
        self.response_budget.in_use()
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let req_id = format!("gjsqs-{}", self.req_seq.fetch_add(1, Ordering::Relaxed));
        let (parts, body) = req.into_parts();
        let peer_ip = parts.extensions.get::<SocketAddr>().map(SocketAddr::ip);
        let fmt = negotiate_wire_format(&parts.headers);

        let Ok(_permit) = self.active_limit.try_acquire() else {
            return to_http_error(
                &SqsError::over_limit("Gateway active request limit reached"),
                fmt,
                &req_id,
            );
        };

        let declared_len = parse_content_length(&parts.headers);
        let body_bytes = match collect_budgeted_body(
            body,
            declared_len,
            self.max_body_bytes,
            &self.body_budget,
            self.body_read_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => return body_collect_error_response(err, fmt, &req_id),
        };

        let path = parts.uri.path();
        let query = parts.uri.query().unwrap_or("");
        let method = parts.method.as_str();

        // Determine IAM operation & parsed request cleanly. Note we parse first so we know exact
        // target resource ARN + queue policy for `Authorizer`, while verifying SigV4 & authorization
        // before returning any existence errors (`NonExistentQueue`).
        let (op_name, parsed) = match fmt {
            SqsWireFormat::Json10 => {
                let target = parts
                    .headers
                    .get("x-amz-target")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("AmazonSQS."))
                    .unwrap_or("");
                if target.is_empty() {
                    return to_http_error(
                        &SqsError::missing_param("Missing X-Amz-Target AmazonSQS.<Operation>"),
                        fmt,
                        &req_id,
                    );
                }
                match decode_json_request(target, &body_bytes, "root") {
                    Ok(r) => (target.to_owned(), r),
                    Err(e) => return to_http_error(&e, fmt, &req_id),
                }
            }
            SqsWireFormat::QueryXml => match decode_query_request(path, query, &body_bytes, "root")
            {
                Ok(pair) => pair,
                Err(e) => return to_http_error(&e, fmt, &req_id),
            },
        };

        let (action, is_write, queue_url_opt, fallback_arn) =
            classify_op(&op_name, &parsed, self.verifier.region());
        let transport = self.verifier.resolve_edge_transport(
            peer_ip,
            gateway_kit::http::verified_peer(&parts.extensions),
            &parts.headers,
        );
        let mut auth_ctx = SqsAuthContext {
            resource_arn: fallback_arn,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            ..Default::default()
        };
        if let Some(ref url) = queue_url_opt
            && let Ok(info) = self.backend.get_queue_authz_info(url).await
        {
            auth_ctx.resource_arn = info.queue_arn;
            auth_ctx.resource_policy_json = info.policy_json;
            auth_ctx.resource_policy_namespace = Some(info.namespace);
        }

        let sig_req = SigV4Request {
            method,
            path,
            query,
            headers: &parts.headers,
            body: &body_bytes,
        };
        let identity = match self
            .verifier
            .verify_and_authorize(sig_req, action, is_write, auth_ctx)
            .await
        {
            Ok(id) => id,
            Err(e) => return to_http_error(&e, fmt, &req_id),
        };

        // Release raw request body buffer and its aggregate byte-budget lease before executing
        // potentially long-polling SQS operations (e.g. ReceiveMessage WaitTimeSeconds).
        drop(body_bytes);

        let final_req = bind_caller_namespace(parsed, &identity.namespace);
        self.execute_request(final_req, &op_name, fmt, &req_id)
            .await
    }

    pub(crate) async fn execute_request(
        &self,
        request: SqsRpcRequest,
        op_name: &str,
        fmt: SqsWireFormat,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let shared_lease = if matches!(request, SqsRpcRequest::ReceiveMessage(_)) {
            let Some(lease) = self
                .response_budget
                .try_reserve(receive_admission_bytes(fmt))
            else {
                return to_http_error(&response_budget_exhausted(), fmt, req_id);
            };
            Some(Arc::new(Mutex::new(Some(lease))))
        } else {
            None
        };
        let wait_timeout = self.request_timeout.max(Duration::from_secs(25));
        let rpc_fut =
            tokio::time::timeout(wait_timeout, execute_sqs(self.backend.as_ref(), request));
        let rpc_result = match shared_lease.as_ref() {
            Some(token) => transport::scope_rpc_lifetime(Arc::clone(token), rpc_fut).await,
            None => rpc_fut.await,
        }
        .unwrap_or_else(|_| Err(SqsError::internal("SQS request timed out")));

        let result = rpc_result.and_then(|response| {
            let lease = shared_lease.as_ref().and_then(|slot| slot.lock().take());
            encode_response(response, fmt, op_name, req_id, &self.response_budget, lease)
        });

        match result {
            Ok(bytes) => {
                let mut resp = Response::new(Full::new(bytes));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(fmt.content_type()),
                );
                if let Ok(v) = header::HeaderValue::from_str(req_id) {
                    resp.headers_mut().insert("x-amzn-requestid", v);
                }
                resp
            }
            Err(err) => to_http_error(&err, fmt, req_id),
        }
    }
}

fn negotiate_wire_format(headers: &http::HeaderMap) -> SqsWireFormat {
    if headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("AmazonSQS."))
    {
        return SqsWireFormat::Json10;
    }
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("x-amz-json"))
    {
        return SqsWireFormat::Json10;
    }
    SqsWireFormat::QueryXml
}

fn bind_caller_namespace(mut req: SqsRpcRequest, namespace: &str) -> SqsRpcRequest {
    match &mut req {
        SqsRpcRequest::CreateQueue(r) => r.namespace = namespace.to_owned(),
        SqsRpcRequest::GetQueueUrl(r) => r.namespace = namespace.to_owned(),
        SqsRpcRequest::ListQueues(r) => r.namespace = namespace.to_owned(),
        _ => {}
    }
    req
}

fn classify_op(
    op: &str,
    req: &SqsRpcRequest,
    region: &str,
) -> (&'static str, bool, Option<String>, String) {
    let action = match op {
        "CreateQueue" => iam::CREATE_QUEUE,
        "DeleteQueue" => iam::DELETE_QUEUE,
        "GetQueueUrl" => iam::GET_QUEUE_URL,
        "GetQueueAttributes" => iam::GET_QUEUE_ATTRIBUTES,
        "SetQueueAttributes" => iam::SET_QUEUE_ATTRIBUTES,
        "ListQueues" => iam::LIST_QUEUES,
        "PurgeQueue" => iam::PURGE_QUEUE,
        "SendMessage" | "SendMessageBatch" => iam::SEND_MESSAGE,
        "ReceiveMessage" => iam::RECEIVE_MESSAGE,
        "DeleteMessage" | "DeleteMessageBatch" => iam::DELETE_MESSAGE,
        "ChangeMessageVisibility" | "ChangeMessageVisibilityBatch" => {
            iam::CHANGE_MESSAGE_VISIBILITY
        }
        "AddPermission" => iam::ADD_PERMISSION,
        "RemovePermission" => iam::REMOVE_PERMISSION,
        "TagQueue" => iam::TAG_QUEUE,
        "UntagQueue" => iam::UNTAG_QUEUE,
        "ListQueueTags" => iam::LIST_QUEUE_TAGS,
        "ListDeadLetterSourceQueues" => iam::LIST_DEAD_LETTER_SOURCE_QUEUES,
        "StartMessageMoveTask" => iam::START_MESSAGE_MOVE_TASK,
        "CancelMessageMoveTask" => iam::CANCEL_MESSAGE_MOVE_TASK,
        "ListMessageMoveTasks" => iam::LIST_MESSAGE_MOVE_TASKS,
        _ => iam::ALL,
    };
    let is_write = !matches!(
        op,
        "GetQueueUrl"
            | "GetQueueAttributes"
            | "ListQueues"
            | "ListQueueTags"
            | "ListDeadLetterSourceQueues"
            | "ListMessageMoveTasks"
            | "ReceiveMessage"
    );
    let url = match req {
        SqsRpcRequest::DeleteQueue(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::GetQueueAttributes(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::SetQueueAttributes(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::PurgeQueue(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::SendMessage(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::SendMessageBatch(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::ReceiveMessage(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::DeleteMessage(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::DeleteMessageBatch(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::ChangeMessageVisibility(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::AddPermission(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::RemovePermission(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::TagQueue(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::UntagQueue(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::ListQueueTags(r) => Some(r.queue_url.clone()),
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => Some(r.queue_url.clone()),
        _ => None,
    };
    let fallback_arn = match req {
        SqsRpcRequest::CreateQueue(r) => format_queue_arn(region, &r.namespace, &r.queue_name),
        SqsRpcRequest::GetQueueUrl(r) => format_queue_arn(region, &r.namespace, &r.queue_name),
        SqsRpcRequest::StartMessageMoveTask(r) => r.source_arn.clone(),
        SqsRpcRequest::ListMessageMoveTasks(r) => r.source_arn.clone(),
        _ => match url
            .as_deref()
            .and_then(|u| parse_queue_url_parts(u, "root").ok())
        {
            Some((ns, name)) => format_queue_arn(region, &ns, &name),
            None => "*".to_owned(),
        },
    };
    (action, is_write, url, fallback_arn)
}

async fn execute_sqs(backend: &dyn SqsPort, req: SqsRpcRequest) -> SqsResult<SqsRpcResponse> {
    Ok(match req {
        SqsRpcRequest::CreateQueue(r) => {
            SqsRpcResponse::CreateQueue(backend.create_queue(&r).await?)
        }
        SqsRpcRequest::DeleteQueue(r) => {
            backend.delete_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::GetQueueUrl(r) => {
            SqsRpcResponse::GetQueueUrl(backend.get_queue_url(&r).await?)
        }
        SqsRpcRequest::GetQueueAttributes(r) => {
            SqsRpcResponse::GetQueueAttributes(backend.get_queue_attributes(&r).await?)
        }
        SqsRpcRequest::SetQueueAttributes(r) => {
            backend.set_queue_attributes(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::ListQueues(r) => SqsRpcResponse::ListQueues(backend.list_queues(&r).await?),
        SqsRpcRequest::PurgeQueue(r) => {
            backend.purge_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::SendMessage(r) => {
            SqsRpcResponse::SendMessage(backend.send_message(&r).await?)
        }
        SqsRpcRequest::SendMessageBatch(r) => {
            SqsRpcResponse::SendMessageBatch(backend.send_message_batch(&r).await?)
        }
        SqsRpcRequest::ReceiveMessage(r) => {
            SqsRpcResponse::ReceiveMessage(backend.receive_message(&r).await?)
        }
        SqsRpcRequest::DeleteMessage(r) => {
            backend.delete_message(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::DeleteMessageBatch(r) => {
            SqsRpcResponse::DeleteMessageBatch(backend.delete_message_batch(&r).await?)
        }
        SqsRpcRequest::ChangeMessageVisibility(r) => {
            backend.change_message_visibility(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => {
            SqsRpcResponse::ChangeMessageVisibilityBatch(
                backend.change_message_visibility_batch(&r).await?,
            )
        }
        SqsRpcRequest::AddPermission(r) => {
            backend.add_permission(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::RemovePermission(r) => {
            backend.remove_permission(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::TagQueue(r) => {
            backend.tag_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::UntagQueue(r) => {
            backend.untag_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::ListQueueTags(r) => {
            SqsRpcResponse::ListQueueTags(backend.list_queue_tags(&r).await?)
        }
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => SqsRpcResponse::ListDeadLetterSourceQueues(
            backend.list_dead_letter_source_queues(&r).await?,
        ),
        SqsRpcRequest::StartMessageMoveTask(r) => {
            SqsRpcResponse::StartMessageMoveTask(backend.start_message_move_task(&r).await?)
        }
        SqsRpcRequest::CancelMessageMoveTask(r) => {
            SqsRpcResponse::CancelMessageMoveTask(backend.cancel_message_move_task(&r).await?)
        }
        SqsRpcRequest::ListMessageMoveTasks(r) => {
            SqsRpcResponse::ListMessageMoveTasks(backend.list_message_move_tasks(&r).await?)
        }
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => {
            SqsRpcResponse::GetQueueAuthzInfo(backend.get_queue_authz_info(&queue_url).await?)
        }
    })
}

/// Serve HTTP/2 + HTTP/1.1 (mTLS allowlist: `Edge`, `GatewayFunction`) until `stopping` fires.
pub async fn serve_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<SqsGatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout)
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction]),
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
}
