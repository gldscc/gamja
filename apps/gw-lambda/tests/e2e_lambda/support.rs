use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, SigV4Request, sha256_hex, sign_v4},
    static_key::{CreateStaticKeyRequest, StaticKeyCreated},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    headers::amz,
    sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageReq,
        LAMBDA_ASYNC_QUEUE_NAME, ReceiveMessageReq, ReceiveMessageResp, SendMessageReq,
        SendMessageResp, SqsError, SqsFuture, SqsMessage, SqsPort,
    },
    table::{PlatformTableClient, TablePort, platform_specs::lambda_platform_table_specs},
    test_support::{MemObjects, MemTable},
};
use function::{
    aws::router::LAMBDA_SERVICE_PRINCIPAL,
    ports::AsyncInvocationQueue,
    runtime::SandboxWorkerSpec,
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gamja_gw_lambda::{
    LambdaGatewayConfig,
    gateway::{AsyncWorkerConfig, AsyncWorkerPool, LambdaGatewayApp, build_service, serve_http},
};
use gateway_kit::{
    http::{Http1ServerConfig, collect_limited_body, serve_http1},
    sigv4::GatewaySigV4Authorizer,
};
use http::{HeaderValue, Method, Response, StatusCode};
use http_body_util::Full;
use rawzip::ZipArchiveWriter;
use serde_json::{Value, json};
use std::{io::Write, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::http_client::{HttpClient, HttpRequest, HttpResponse};

pub const FUNCTIONS: &str = "/2015-03-31/functions";
pub const EVENT_INVOKE_FUNCTIONS: &str = "/2019-09-25/functions";
pub const ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
pub const UNTRUSTED_ROLE: &str = "arn:gamja:iam::root:role/ec2-exec";
pub const ALLOWED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:root:allowed-dest";
pub const DENIED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:root:denied-dest";
const REGION: &str = "us-east-1";
const PASSWORD: &str = "Lambda-E2E-admin-2026!";

#[derive(Clone, Copy)]
pub enum PassRole {
    Missing,
    Ec2,
    Lambda,
}

struct Server {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<model::Result<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

pub type S3DrainGate = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

pub struct Fixture {
    gateway: Server,
    _s3: Server,
    _sqs: Server,
    workers: Option<AsyncWorkerPool>,
    pub s3_gate: Arc<parking_lot::Mutex<Option<S3DrainGate>>>,
    pub sqs_deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    pub sqs_denied: Arc<parking_lot::Mutex<Vec<String>>>,
    pub async_queue: Arc<dyn AsyncInvocationQueue>,
    client: HttpClient,
    key: StaticKeyCreated,
    table: Arc<MemTable>,
    objects: Arc<MemObjects>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(workers) = self.workers.take() {
            tokio::spawn(workers.shutdown(Duration::from_secs(2)));
        }
    }
}

impl Fixture {
    pub async fn start(pass_role: PassRole) -> Self {
        let table = Arc::new(MemTable::new());
        let tables = PlatformTableClient::from_unified(table.clone());
        let mut auth_cfg = Config::new("http://127.0.0.1:8087").unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password = Some(PASSWORD.to_owned().into());
        let authority = Authority::new(tables.clone(), auth_cfg).await.unwrap();
        setup_roles(&authority);
        let key = caller_key(&authority, pass_role).await;
        let s3_gate = Arc::new(parking_lot::Mutex::new(None));
        let s3 = mock_s3(authority.clone(), s3_gate.clone()).await;
        let sqs_deliveries = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sqs_denied = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sqs_srv = mock_sqs(
            authority.clone(),
            sqs_deliveries.clone(),
            sqs_denied.clone(),
        )
        .await;
        let listener = listen().await;
        let addr = listener.local_addr().unwrap();
        let mut config = LambdaGatewayConfig::default();
        config.runtime.max_isolates = 1;
        config.runtime.max_async_workers = 1;
        config.internal_gateways.s3_endpoint = Some(format!("http://{}", s3.addr));
        config.internal_gateways.sqs_endpoint = Some(format!("http://{}", sqs_srv.addr));
        let objects = Arc::new(MemObjects::new());
        let metadata = PlatformFunctionMetadataStore::new(tables).unwrap();
        let stub_sqs: Arc<dyn SqsPort> = Arc::new(InMemorySqsPort::default());
        let async_queue: Arc<dyn AsyncInvocationQueue> =
            Arc::new(SqsAsyncInvocationQueue::ensure(stub_sqs).await.unwrap());
        let service = build_service(
            &config,
            metadata,
            objects.clone(),
            authority.clone(),
            SandboxWorkerSpec {
                program: std::path::PathBuf::from(env!("CARGO_BIN_EXE_gamja-gw-lambda")),
                args: vec!["_sandbox-worker".into()],
                denied_read_paths: Vec::new(),
                extra_env: Vec::new(),
            },
            async_queue.clone(),
        )
        .unwrap();
        let workers = AsyncWorkerPool::spawn(
            Arc::clone(&service),
            AsyncWorkerConfig {
                worker_count: 1,
                poll_wait_secs: 1,
                visibility_timeout_secs: 30,
                base_backoff_secs: 1,
                error_backoff: Duration::from_millis(50),
            },
        );
        let verifier = GatewaySigV4Authorizer::new(REGION, &["lambda"], 300, Some(authority));
        let app = LambdaGatewayApp::new(service, verifier, &config);
        let (stop, stopping) = watch::channel(false);
        let task = tokio::spawn(serve_http(
            listener,
            app,
            8,
            Duration::from_secs(5),
            Duration::from_secs(5),
            stopping,
        ));
        Self {
            gateway: Server { addr, stop, task },
            _s3: s3,
            _sqs: sqs_srv,
            workers: Some(workers),
            s3_gate,
            sqs_deliveries,
            sqs_denied,
            async_queue,
            client: HttpClient::new(Default::default()).unwrap(),
            key,
            table,
            objects,
        }
    }

    pub fn take_workers(&mut self) -> Option<AsyncWorkerPool> {
        self.workers.take()
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
        headers: &[(&str, &str)],
    ) -> HttpResponse {
        let mut request = self.prepare(method, path, payload);
        for (name, value) in headers {
            request.headers.insert(
                name.parse::<http::HeaderName>().unwrap(),
                value.parse().unwrap(),
            );
        }
        self.sign(&mut request, path);
        self.send(request).await
    }

    pub fn prepare(&self, method: Method, path: &str, payload: Option<Value>) -> HttpRequest {
        let mut request = HttpRequest::new(method, format!("http://{}{path}", self.gateway.addr));
        if let Some(payload) = payload {
            request.body = payload.to_string().into();
            request.headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        request
    }

    pub fn sign(&self, request: &mut HttpRequest, target: &str) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&request.body);
        request.headers.insert(
            http::header::HOST,
            self.gateway.addr.to_string().parse().unwrap(),
        );
        request.headers.insert(amz::DATE, date.parse().unwrap());
        request
            .headers
            .insert(amz::CONTENT_SHA256, hash.parse().unwrap());
        let signed_headers: Vec<_> = request
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        let signature = sign_v4(
            SigV4Credentials {
                access_key: &self.key.access_key,
                secret_key: self.key.secret_access_key.expose_secret(),
                region: REGION,
                service: "lambda",
            },
            request.method.as_str(),
            path,
            query,
            &signed_headers,
            &date,
            &hash,
        );
        request
            .headers
            .insert(http::header::AUTHORIZATION, signature.parse().unwrap());
    }

    pub fn addr(&self) -> SocketAddr {
        self.gateway.addr
    }

    pub async fn send(&self, request: HttpRequest) -> HttpResponse {
        self.client.send(request).await.unwrap()
    }

    pub async fn create(
        &self,
        name: &str,
        role: &str,
        timeout: u32,
        files: &[(&str, &str)],
    ) -> HttpResponse {
        self.request(Method::POST, FUNCTIONS, Some(json!({
            "FunctionName": name, "Runtime": "nodejs22.x", "Handler": "index.handler", "Role": role,
            "Timeout": timeout, "Code": {"ZipFile": zip(files)},
        })), &[]).await
    }

    pub fn assert_no_lambda_rows_or_blobs(&self) {
        let client = PlatformTableClient::from_unified(self.table.clone());
        for spec in lambda_platform_table_specs() {
            let id = client.ensure_table(&spec).unwrap();
            assert_eq!(
                self.table.table_metrics(id).unwrap().item_count,
                0,
                "{}",
                spec.name
            );
        }
        assert_eq!(self.objects.len(), 0);
    }
}

fn setup_roles(authority: &Authority) {
    let root = ActorAuthority::root();
    let store = authority.authz_store();
    store
        .upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    for (name, service) in [
        ("lambda-exec", LAMBDA_SERVICE_PRINCIPAL),
        ("ec2-exec", "ec2.amazonaws.com"),
    ] {
        store.upsert_role(&root, UpsertRoleInput {
            namespace: "root".into(), name: name.into(), description: None,
            trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                "Effect":"Allow", "Principal":{"Service":service}, "Action":"sts:AssumeRole",
            }]}).to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow", "Action":"s3:GetObject", "Resource":"arn:aws:s3:::allowed-bucket/*"},
                {"Effect":"Allow", "Action":"sqs:SendMessage", "Resource": ALLOWED_DEST_ARN}
            ]}).to_string()),
            permission_boundary: None, max_session_secs: 3600, allow_console_admin: false, enabled: true,
        }).unwrap();
    }
}

async fn caller_key(authority: &Authority, pass_role: PassRole) -> StaticKeyCreated {
    let session = authority
        .local_login(
            std::net::Ipv4Addr::LOCALHOST.into(),
            "admin",
            PASSWORD.to_owned().into(),
        )
        .await
        .unwrap();
    let mut statements = vec![json!({"Effect":"Allow","Action":"lambda:*","Resource":"*"})];
    let service = match pass_role {
        PassRole::Missing => None,
        PassRole::Ec2 => Some("ec2.amazonaws.com"),
        PassRole::Lambda => Some(LAMBDA_SERVICE_PRINCIPAL),
    };
    if let Some(service) = service {
        statements.push(json!({
            "Effect":"Allow", "Action":"iam:PassRole", "Resource": [ROLE, UNTRUSTED_ROLE],
            "Condition": {"StringEquals":{"iam:PassedToService": service}},
        }));
    }
    authority
        .create_static_key(
            &session.cookie,
            &session.csrf_token,
            CreateStaticKeyRequest {
                name: "lambda-e2e".into(),
                policy_json: Some(
                    json!({"Version":"2012-10-17","Statement":statements}).to_string(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap()
}

pub fn zip(files: &[(&str, &str)]) -> String {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, source) in files {
        let (mut entry, config) = archive.new_file(*name).start().unwrap();
        let mut writer = config.wrap(&mut entry);
        writer.write_all(source.as_bytes()).unwrap();
        let (_, descriptor) = writer.finish().unwrap();
        entry.finish(descriptor).unwrap();
    }
    STANDARD.encode(archive.finish().unwrap())
}

async fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn mock_s3(
    authority: Arc<Authority>,
    s3_gate: Arc<parking_lot::Mutex<Option<S3DrainGate>>>,
) -> Server {
    let listener = listen().await;
    let addr = listener.local_addr().unwrap();
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(serve_http1(
        listener,
        Http1ServerConfig {
            max_connections: 4,
            header_timeout: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
        },
        stopping,
        move |request, _| {
            let authority = Arc::clone(&authority);
            let s3_gate = Arc::clone(&s3_gate);
            async move {
                let (parts, body) = request.into_parts();
                let body = collect_limited_body(body, 4096).await.unwrap();
                let signature = authority
                    .verify_sigv4_session(
                        SigV4Request {
                            method: parts.method.as_str(),
                            path: parts.uri.path(),
                            query: parts.uri.query().unwrap_or_default(),
                            headers: &parts.headers,
                            body: &body,
                        },
                        REGION,
                        &["s3"],
                    )
                    .await;
                let (status, response) = match signature {
                    Ok((key, _)) if key.starts_with("ASIA") => {
                        let token = parts
                            .headers
                            .get(amz::SECURITY_TOKEN)
                            .unwrap()
                            .to_str()
                            .unwrap();
                        let resource =
                            format!("arn:aws:s3:::{}", parts.uri.path().trim_start_matches('/'));
                        if authority
                            .authorize(&key, Some(token), "s3:GetObject", &resource)
                            .await
                            .unwrap()
                        {
                            let gate = if parts.uri.path() == "/allowed-bucket/drain-gate" {
                                s3_gate.lock().take()
                            } else {
                                None
                            };
                            if let Some((started, release)) = gate {
                                started.notify_one();
                                release.notified().await;
                            }
                            (StatusCode::OK, "secret-allowed-data")
                        } else {
                            (StatusCode::FORBIDDEN, "AccessDenied")
                        }
                    }
                    _ => (StatusCode::UNAUTHORIZED, "InvalidSignature"),
                };
                let mut response =
                    Response::new(Full::new(Bytes::from_static(response.as_bytes())));
                *response.status_mut() = status;
                response
            }
        },
    ));
    Server { addr, stop, task }
}

pub fn assert_status(response: &HttpResponse, expected: StatusCode) {
    assert_eq!(
        response.status,
        expected,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
}

pub fn json_body(response: &HttpResponse) -> Value {
    response.json().unwrap()
}

struct StoredMsg {
    id: String,
    receipt_handle: String,
    body: String,
    receive_count: u32,
    visible_at: tokio::time::Instant,
}

#[derive(Default)]
struct InMemorySqsPort {
    seq: std::sync::atomic::AtomicU64,
    messages: parking_lot::Mutex<Vec<StoredMsg>>,
    notify: tokio::sync::Notify,
}

impl SqsPort for InMemorySqsPort {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async move {
            assert_eq!(req.queue_name, LAMBDA_ASYNC_QUEUE_NAME);
            Ok(CreateQueueResp {
                queue_url: format!("/{}/{}", req.namespace, req.queue_name),
                queue_arn: format!("arn:aws:sqs:{REGION}:{}:{}", req.namespace, req.queue_name),
            })
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            let id = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            self.messages.lock().push(StoredMsg {
                id: format!("msg-{id}"),
                receipt_handle: format!("rh-{id}"),
                body: req.message_body.clone(),
                receive_count: 0,
                visible_at: tokio::time::Instant::now(),
            });
            self.notify.notify_one();
            Ok(SendMessageResp {
                message_id: format!("msg-{id}"),
                ..Default::default()
            })
        })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            let wait = Duration::from_secs(u64::from(req.wait_time_seconds.unwrap_or(0)));
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let now = tokio::time::Instant::now();
                let mut next_visible = None;
                {
                    let mut msgs = self.messages.lock();
                    let max = req.max_number_of_messages.unwrap_or(1) as usize;
                    let vis = Duration::from_secs(u64::from(req.visibility_timeout.unwrap_or(30)));
                    let mut out = Vec::new();
                    for msg in msgs.iter_mut() {
                        if out.len() >= max {
                            break;
                        }
                        if msg.visible_at <= now {
                            msg.receive_count += 1;
                            msg.visible_at = now + vis;
                            let mut attributes = std::collections::BTreeMap::new();
                            attributes.insert(
                                "ApproximateReceiveCount".into(),
                                msg.receive_count.to_string(),
                            );
                            out.push(SqsMessage {
                                message_id: msg.id.clone(),
                                receipt_handle: msg.receipt_handle.clone(),
                                body: msg.body.clone(),
                                attributes,
                                ..Default::default()
                            });
                        } else if next_visible.is_none_or(|t| msg.visible_at < t) {
                            next_visible = Some(msg.visible_at);
                        }
                    }
                    if !out.is_empty() {
                        return Ok(ReceiveMessageResp { messages: out });
                    }
                }
                if now >= deadline {
                    return Ok(ReceiveMessageResp {
                        messages: Vec::new(),
                    });
                }
                let wake = next_visible.map_or(deadline, |t| t.min(deadline));
                let _ = tokio::time::timeout_at(wake, self.notify.notified()).await;
            }
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            self.messages
                .lock()
                .retain(|m| m.receipt_handle != req.receipt_handle);
            Ok(())
        })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(msg) = self
                .messages
                .lock()
                .iter_mut()
                .find(|m| m.receipt_handle == req.receipt_handle)
            {
                msg.visible_at = tokio::time::Instant::now()
                    + Duration::from_secs(u64::from(req.visibility_timeout));
                self.notify.notify_one();
            }
            Ok(())
        })
    }

    fn delete_queue<'a>(&'a self, _: &'a contracts::sqs::DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_url<'a>(
        &'a self,
        _: &'a contracts::sqs::GetQueueUrlReq,
    ) -> SqsFuture<'a, contracts::sqs::GetQueueUrlResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        _: &'a contracts::sqs::GetQueueAttributesReq,
    ) -> SqsFuture<'a, contracts::sqs::GetQueueAttributesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn set_queue_attributes<'a>(
        &'a self,
        _: &'a contracts::sqs::SetQueueAttributesReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn purge_queue<'a>(&'a self, _: &'a contracts::sqs::PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn send_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::SendMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::SendMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::DeleteMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::DeleteMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::ChangeMessageVisibilityBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn add_permission<'a>(&'a self, _: &'a contracts::sqs::AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn remove_permission<'a>(
        &'a self,
        _: &'a contracts::sqs::RemovePermissionReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn tag_queue<'a>(&'a self, _: &'a contracts::sqs::TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn untag_queue<'a>(&'a self, _: &'a contracts::sqs::UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queue_tags<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueueTagsReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueueTagsResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListDeadLetterSourceQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn start_message_move_task<'a>(
        &'a self,
        _: &'a contracts::sqs::StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, contracts::sqs::StartMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        _: &'a contracts::sqs::CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, contracts::sqs::CancelMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        _: &'a contracts::sqs::ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, contracts::sqs::ListMessageMoveTasksResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_authz_info<'a>(
        &'a self,
        _: &'a str,
    ) -> SqsFuture<'a, contracts::sqs::QueueAuthzInfo> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
}

async fn mock_sqs(
    authority: Arc<Authority>,
    deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    denied: Arc<parking_lot::Mutex<Vec<String>>>,
) -> Server {
    let listener = listen().await;
    let addr = listener.local_addr().unwrap();
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(serve_http1(
        listener,
        Http1ServerConfig {
            max_connections: 8,
            header_timeout: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
        },
        stopping,
        move |request, _| {
            let authority = Arc::clone(&authority);
            let deliveries = Arc::clone(&deliveries);
            let denied = Arc::clone(&denied);
            async move {
                let (parts, body) = request.into_parts();
                let body = collect_limited_body(body, 512 * 1024).await.unwrap();
                let signature = authority
                    .verify_sigv4_session(
                        SigV4Request {
                            method: parts.method.as_str(),
                            path: parts.uri.path(),
                            query: parts.uri.query().unwrap_or_default(),
                            headers: &parts.headers,
                            body: &body,
                        },
                        REGION,
                        &["sqs"],
                    )
                    .await;
                let (status, resp_body) = match signature {
                    Ok((key, _)) if key.starts_with("ASIA") => {
                        let token = parts
                            .headers
                            .get(amz::SECURITY_TOKEN)
                            .unwrap()
                            .to_str()
                            .unwrap();
                        let parsed: Value = serde_json::from_slice(&body).unwrap();
                        let queue_url = parsed["QueueUrl"].as_str().unwrap();
                        let (ns, queue_name) =
                            contracts::sqs::parse_queue_url_parts(queue_url, "root").unwrap();
                        let resource = contracts::sqs::format_queue_arn(REGION, &ns, &queue_name);
                        if authority
                            .authorize(&key, Some(token), "sqs:SendMessage", &resource)
                            .await
                            .unwrap()
                        {
                            let msg_body: Value =
                                serde_json::from_str(parsed["MessageBody"].as_str().unwrap())
                                    .unwrap();
                            deliveries.lock().push((resource, msg_body));
                            (StatusCode::OK, r#"{"MessageId":"dest-1"}"#)
                        } else {
                            denied.lock().push(resource);
                            (
                                StatusCode::FORBIDDEN,
                                r#"{"__type":"AccessDeniedException"}"#,
                            )
                        }
                    }
                    _ => (StatusCode::UNAUTHORIZED, r#"{"__type":"InvalidSignature"}"#),
                };
                let mut response =
                    Response::new(Full::new(Bytes::from_static(resp_body.as_bytes())));
                *response.status_mut() = status;
                response
            }
        },
    ));
    Server { addr, stop, task }
}
