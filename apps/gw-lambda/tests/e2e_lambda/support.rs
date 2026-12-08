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
    table::{PlatformTableClient, TablePort, platform_specs::lambda_platform_table_specs},
    test_support::{MemObjects, MemTable},
};
use function::{
    aws::router::LAMBDA_SERVICE_PRINCIPAL, runtime::SandboxWorkerSpec,
    store::PlatformFunctionMetadataStore,
};
use gamja_gw_lambda::{
    LambdaGatewayConfig,
    gateway::{LambdaGatewayApp, build_service, serve_http},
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
pub const ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
pub const UNTRUSTED_ROLE: &str = "arn:gamja:iam::root:role/ec2-exec";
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

pub struct Fixture {
    gateway: Server,
    _s3: Server,
    client: HttpClient,
    key: StaticKeyCreated,
    table: Arc<MemTable>,
    objects: Arc<MemObjects>,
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
        let s3 = mock_s3(authority.clone()).await;
        let listener = listen().await;
        let addr = listener.local_addr().unwrap();
        let mut config = LambdaGatewayConfig::default();
        config.runtime.max_isolates = 1;
        config.internal_gateways.s3_endpoint = Some(format!("http://{}", s3.addr));
        let objects = Arc::new(MemObjects::new());
        let metadata = PlatformFunctionMetadataStore::new(tables).unwrap();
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
        )
        .unwrap();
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
            client: HttpClient::new(Default::default()).unwrap(),
            key,
            table,
            objects,
        }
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
            inline_policy_json: Some(json!({"Version":"2012-10-17","Statement":[{
                "Effect":"Allow", "Action":"s3:GetObject", "Resource":"arn:aws:s3:::allowed-bucket/*",
            }]}).to_string()),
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

async fn mock_s3(authority: Arc<Authority>) -> Server {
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
