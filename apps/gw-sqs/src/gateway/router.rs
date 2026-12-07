//! Dual wire HTTP/1.1 router auto-negotiating `X-Amz-Target: AmazonSQS.<Op>` (`awsJson1_0`)
//! and `2012-11-05` `AWS Query` XML (`application/x-www-form-urlencoded`).

use crate::{
    auth_sigv4::{SigV4Request, SigV4Verifier, SqsAuthContext},
    error::{SqsWireFormat, to_http_error},
    wire_json::{decode_json_request, encode_json_response},
    wire_xml::{decode_query_request, encode_xml_response},
};
use bytes::Bytes;
use contracts::{
    iam_actions::sqs as iam,
    sqs::{
        SqsError, SqsErrorCode, SqsPort, SqsResult, SqsRpcRequest, SqsRpcResponse,
        format_queue_arn, parse_queue_url_parts,
    },
};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Result;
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

/// Shared stateless SQS HTTP gateway application.
pub struct SqsGatewayApp {
    backend: Arc<dyn SqsPort>,
    verifier: Arc<SigV4Verifier>,
    active_limit: Arc<Semaphore>,
    max_body_bytes: usize,
    request_timeout: Duration,
    req_seq: AtomicU64,
}

impl SqsGatewayApp {
    pub fn new(
        backend: Arc<dyn SqsPort>,
        verifier: Arc<SigV4Verifier>,
        max_active_requests: usize,
        max_body_bytes: usize,
        request_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend,
            verifier,
            active_limit: Arc::new(Semaphore::new(max_active_requests.max(1))),
            max_body_bytes,
            request_timeout,
            req_seq: AtomicU64::new(1),
        })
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

        let body_bytes = match collect_limited_body(body, self.max_body_bytes).await {
            Ok(b) => b,
            Err(err) => return to_http_error(&err, fmt, &req_id),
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
        let mut auth_ctx = SqsAuthContext {
            resource_arn: fallback_arn,
            source_ip: peer_ip,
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

        let final_req = bind_caller_namespace(parsed, &identity.namespace);
        let wait_timeout = self.request_timeout.max(Duration::from_secs(25));
        let result =
            tokio::time::timeout(wait_timeout, execute_sqs(self.backend.as_ref(), final_req))
                .await
                .unwrap_or_else(|_| Err(SqsError::internal("SQS request timed out")));

        match result {
            Ok(ok_resp) => {
                let bytes = match fmt {
                    SqsWireFormat::Json10 => encode_json_response(&ok_resp),
                    SqsWireFormat::QueryXml => encode_xml_response(&op_name, &ok_resp, &req_id),
                };
                let mut resp = Response::new(Full::new(Bytes::from(bytes)));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(fmt.content_type()),
                );
                if let Ok(v) = header::HeaderValue::from_str(&req_id) {
                    resp.headers_mut().insert("x-amzn-requestid", v);
                }
                resp
            }
            Err(err) => to_http_error(&err, fmt, &req_id),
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
        "SendMessage" => iam::SEND_MESSAGE,
        "SendMessageBatch" => iam::SEND_MESSAGE_BATCH,
        "ReceiveMessage" => iam::RECEIVE_MESSAGE,
        "DeleteMessage" => iam::DELETE_MESSAGE,
        "DeleteMessageBatch" => iam::DELETE_MESSAGE_BATCH,
        "ChangeMessageVisibility" => iam::CHANGE_MESSAGE_VISIBILITY,
        "ChangeMessageVisibilityBatch" => iam::CHANGE_MESSAGE_VISIBILITY_BATCH,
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

async fn collect_limited_body(mut body: Incoming, max_bytes: usize) -> SqsResult<Bytes> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame =
            frame_res.map_err(|_| SqsError::invalid_param("Failed to read request body"))?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(SqsError::new(
                    SqsErrorCode::OverLimit,
                    "Request body exceeds maximum gateway limit",
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(Bytes::from(out))
}

/// Serve HTTP/1.1 connections until `stopping` fires, bounding shutdown drain by `drain_timeout`.
pub async fn serve_http(
    listener: TcpListener,
    app: Arc<SqsGatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            res = stopping.changed() => {
                if res.is_err() || *stopping.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (stream, _) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let app_clone = Arc::clone(&app);
                let mut conn_stop = stopping.clone();
                let peer_addr = stream.peer_addr().ok();
                conns.spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let mut builder = transport::hardened_http1_builder();
                    builder
                        .keep_alive(true)
                        .header_read_timeout(header_timeout);
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        if let Some(addr) = peer_addr {
                            req.extensions_mut().insert(addr);
                        }
                        let app = Arc::clone(&app_clone);
                        async move { Ok::<_, std::convert::Infallible>(app.handle_http(req).await) }
                    });
                    let conn = builder.serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
                        }
                    }
                });
            }
        }
    }
    while conns.join_next().await.is_some() {}
    Ok(())
}
