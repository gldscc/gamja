//! Regression tests for #589: SQS authorization binds the authenticated caller namespace before
//! building the canonical queue ARN, for both `awsJson1_0` and `2012-11-05` Query requests.

use crate::{
    auth_sigv4::SigV4Verifier,
    config::default_max_inflight_response_bytes,
    error::SQS_JSON_CONTENT_TYPE,
    gateway::{
        authz::{authz_context, bind_caller_namespace},
        router::{SqsGatewayApp, SqsGatewayLimits, serve_http},
    },
    tests::{StubSqsBackend, make_sqs_test_authority, send_signed_http},
    wire_json::decode_json_request,
    wire_xml::decode_query_request,
};
use contracts::sqs::{CreateQueueReq, SqsErrorCode, SqsPort, SqsResult, SqsRpcRequest};
use gateway_kit::security::FrontDoorTransport;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

const FORM: &str = "application/x-www-form-urlencoded";

struct Key {
    ak: String,
    sk: String,
}

struct Harness {
    backend: Arc<StubSqsBackend>,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    srv: JoinHandle<model::Result<()>>,
    /// Root-namespace principal allowed `sqs:*` on every resource.
    all: Key,
    /// Root-namespace principal allowed `sqs:*` only on root queue ARNs.
    root_scoped: Key,
    /// Root-namespace principal allowed `sqs:*` only on `tenant-b` queue ARNs.
    other_scoped: Key,
}

impl Harness {
    async fn start() -> Self {
        let backend = Arc::new(StubSqsBackend::default());
        for ns in ["root", "tenant-b"] {
            backend
                .create_queue(&CreateQueueReq {
                    namespace: ns.into(),
                    queue_name: "existing".into(),
                    attributes: Default::default(),
                    tags: Default::default(),
                })
                .await
                .unwrap();
        }
        let (authority, all_ak, all_sk) = make_sqs_test_authority().await;
        let sess = authority
            .local_login(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                "admin",
                "GwSqs-Test-Admin-1234!".to_owned().into(),
            )
            .await
            .unwrap();
        let mut keys = Vec::new();
        for (name, resource) in [
            ("root-scoped", "arn:aws:sqs:us-east-1:root:*"),
            ("tenant-b-scoped", "arn:aws:sqs:us-east-1:tenant-b:*"),
        ] {
            let created = authority
                .create_static_key(
                    &sess.cookie,
                    &sess.csrf_token,
                    auth::static_key::CreateStaticKeyRequest {
                        name: name.into(),
                        description: "gw-sqs namespace authz test".into(),
                        namespace: None,
                        role_arn: None,
                        policy_json: Some(format!(
                            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"sqs:*","Resource":"{resource}"}}]}}"#
                        )),
                        expires_at: None,
                    },
                )
                .await
                .unwrap();
            keys.push(Key {
                ak: created.access_key,
                sk: created.secret_access_key.expose_secret().to_owned(),
            });
        }
        let other_scoped = keys.pop().unwrap();
        let root_scoped = keys.pop().unwrap();
        let all = Key {
            ak: all_ak,
            sk: all_sk,
        };

        let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
        let app = SqsGatewayApp::new(
            Arc::clone(&backend) as Arc<dyn SqsPort>,
            verifier,
            SqsGatewayLimits {
                max_active_requests: 8,
                max_body_bytes: 64 * 1024,
                max_inflight_body_bytes: 256 * 1024,
                max_inflight_response_bytes: default_max_inflight_response_bytes(),
                body_read_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(5),
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http(
            listener,
            None,
            app,
            16,
            Duration::from_secs(5),
            Duration::from_secs(1),
            stop_rx,
        ));
        Self {
            backend,
            addr,
            stop,
            srv,
            all,
            root_scoped,
            other_scoped,
        }
    }

    async fn json(&self, key: &Key, op: &str, body: serde_json::Value) -> (u16, String) {
        let target = format!("AmazonSQS.{op}");
        let (st, _, body) = send_signed_http(
            self.addr,
            &key.ak,
            &key.sk,
            "/",
            &[
                ("X-Amz-Target", target.as_str()),
                ("Content-Type", SQS_JSON_CONTENT_TYPE),
            ],
            body.to_string().as_bytes(),
        )
        .await;
        (st, body)
    }

    async fn query(&self, key: &Key, path: &str, form: &str) -> (u16, String) {
        let body = format!("{form}&Version=2012-11-05");
        let (st, _, body) = send_signed_http(
            self.addr,
            &key.ak,
            &key.sk,
            path,
            &[("Content-Type", FORM)],
            body.as_bytes(),
        )
        .await;
        (st, body)
    }

    async fn queue_exists(&self, ns: &str, name: &str) -> bool {
        self.backend
            .get_queue_authz_info(&format!("/{ns}/{name}"))
            .await
            .is_ok()
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        self.srv.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn json_create_queue_authorizes_caller_namespace_arn() {
    let h = Harness::start().await;
    let create = |name: &str| serde_json::json!({ "QueueName": name });

    // A grant scoped to another namespace must not authorize a queue in the caller namespace.
    let (st, body) = h
        .json(&h.other_scoped, "CreateQueue", create("j-other"))
        .await;
    assert_eq!(st, 403, "other-namespace grant must be denied: {body}");
    assert!(!h.queue_exists("root", "j-other").await);
    assert!(!h.queue_exists("tenant-b", "j-other").await);

    // A caller-namespace grant authorizes the exact ARN that execution uses.
    let (st, body) = h.json(&h.root_scoped, "CreateQueue", create("j-ok")).await;
    assert_eq!(st, 200, "caller-namespace grant must be allowed: {body}");
    assert!(h.queue_exists("root", "j-ok").await);
    h.stop().await;
}

#[tokio::test]
async fn query_create_queue_authorizes_caller_namespace_arn() {
    let h = Harness::start().await;
    let (st, body) = h
        .query(&h.other_scoped, "/", "Action=CreateQueue&QueueName=q-other")
        .await;
    assert_eq!(st, 403, "other-namespace grant must be denied: {body}");
    assert!(!h.queue_exists("root", "q-other").await);
    assert!(!h.queue_exists("tenant-b", "q-other").await);

    let (st, body) = h
        .query(&h.root_scoped, "/", "Action=CreateQueue&QueueName=q-ok")
        .await;
    assert_eq!(st, 200, "caller-namespace grant must be allowed: {body}");
    assert!(h.queue_exists("root", "q-ok").await);
    h.stop().await;
}

#[tokio::test]
async fn json_get_queue_url_and_send_message_deny_cross_namespace() {
    let h = Harness::start().await;
    let get = |owner: Option<&str>| match owner {
        Some(owner) => {
            serde_json::json!({ "QueueName": "existing", "QueueOwnerAWSAccountId": owner })
        }
        None => serde_json::json!({ "QueueName": "existing" }),
    };
    let (st, body) = h.json(&h.root_scoped, "GetQueueUrl", get(None)).await;
    assert_eq!(st, 200, "same-namespace GetQueueUrl: {body}");
    // Even an allow-all identity policy cannot reach another namespace's queue.
    let (st, body) = h.json(&h.all, "GetQueueUrl", get(Some("tenant-b"))).await;
    assert_eq!(
        st, 403,
        "cross-namespace GetQueueUrl must be denied: {body}"
    );
    let (st, body) = h.json(&h.other_scoped, "GetQueueUrl", get(None)).await;
    assert_eq!(
        st, 403,
        "other-namespace grant must not resolve caller queue: {body}"
    );

    let send = |url: &str| serde_json::json!({ "QueueUrl": url, "MessageBody": "m" });
    let (st, body) = h.json(&h.all, "SendMessage", send("/root/existing")).await;
    assert_eq!(st, 200, "same-namespace SendMessage: {body}");
    let (st, body) = h
        .json(&h.all, "SendMessage", send("/tenant-b/existing"))
        .await;
    assert_eq!(
        st, 403,
        "cross-namespace SendMessage must be denied: {body}"
    );
    // A missing cross-namespace queue is denied before existence is revealed.
    let (st, body) = h
        .json(&h.all, "SendMessage", send("/tenant-b/missing"))
        .await;
    assert_eq!(
        st, 403,
        "cross-namespace missing queue must be denied: {body}"
    );
    h.stop().await;
}

#[tokio::test]
async fn query_get_queue_url_and_send_message_deny_cross_namespace() {
    let h = Harness::start().await;
    let (st, body) = h
        .query(&h.root_scoped, "/", "Action=GetQueueUrl&QueueName=existing")
        .await;
    assert_eq!(st, 200, "same-namespace GetQueueUrl: {body}");
    let (st, body) = h
        .query(
            &h.all,
            "/",
            "Action=GetQueueUrl&QueueName=existing&QueueOwnerAWSAccountId=tenant-b",
        )
        .await;
    assert_eq!(
        st, 403,
        "cross-namespace GetQueueUrl must be denied: {body}"
    );

    let send = "Action=SendMessage&MessageBody=m";
    let (st, body) = h.query(&h.all, "/root/existing", send).await;
    assert_eq!(st, 200, "same-namespace SendMessage: {body}");
    let (st, body) = h.query(&h.all, "/tenant-b/existing", send).await;
    assert_eq!(
        st, 403,
        "cross-namespace SendMessage must be denied: {body}"
    );
    h.stop().await;
}

/// Decode with both wire formats (JSON op + body, Query form), bind `caller_ns`, and build the
/// authorization context exactly as the router does.
async fn bound_ctx(
    backend: &StubSqsBackend,
    caller_ns: Option<&str>,
    json: (&str, serde_json::Value),
    query: (&str, &str),
) -> Vec<SqsResult<(SqsRpcRequest, String)>> {
    let decoded = [
        decode_json_request(json.0, json.1.to_string().as_bytes()),
        decode_query_request(query.0, "", query.1.as_bytes()).map(|(_, r)| r),
    ];
    let mut out = Vec::new();
    for req in decoded {
        let res = async {
            let req = bind_caller_namespace(req?, caller_ns)?;
            let ctx = authz_context(
                backend,
                "us-east-1",
                &req,
                caller_ns,
                FrontDoorTransport::default(),
            )
            .await?;
            Ok((req, ctx.resource_arn))
        }
        .await;
        out.push(res);
    }
    out
}

#[tokio::test]
async fn tenant_caller_binds_namespace_before_building_queue_arn() {
    let backend = StubSqsBackend::default();
    for ns in ["tenant-a", "tenant-b"] {
        backend
            .create_queue(&CreateQueueReq {
                namespace: ns.into(),
                queue_name: "orders".into(),
                attributes: Default::default(),
                tags: Default::default(),
            })
            .await
            .unwrap();
    }
    let tenant = Some("tenant-a");
    let arn_a = "arn:aws:sqs:us-east-1:tenant-a:orders";

    let create = bound_ctx(
        &backend,
        tenant,
        ("CreateQueue", serde_json::json!({ "QueueName": "orders" })),
        ("/", "Action=CreateQueue&QueueName=orders"),
    )
    .await;
    for res in create {
        let (req, arn) = res.unwrap();
        let SqsRpcRequest::CreateQueue(r) = req else {
            panic!("expected CreateQueue")
        };
        assert_eq!(r.namespace, "tenant-a");
        assert_eq!(arn, arn_a);
    }

    let get_same = bound_ctx(
        &backend,
        tenant,
        ("GetQueueUrl", serde_json::json!({ "QueueName": "orders" })),
        ("/", "Action=GetQueueUrl&QueueName=orders"),
    )
    .await;
    for res in get_same {
        assert_eq!(res.unwrap().1, arn_a);
    }

    let get_cross = bound_ctx(
        &backend,
        tenant,
        (
            "GetQueueUrl",
            serde_json::json!({ "QueueName": "orders", "QueueOwnerAWSAccountId": "tenant-b" }),
        ),
        (
            "/",
            "Action=GetQueueUrl&QueueName=orders&QueueOwnerAWSAccountId=tenant-b",
        ),
    )
    .await;
    for res in get_cross {
        assert_eq!(res.unwrap_err().code, SqsErrorCode::AccessDenied);
    }

    let send_same = bound_ctx(
        &backend,
        tenant,
        (
            "SendMessage",
            serde_json::json!({ "QueueUrl": "/tenant-a/orders", "MessageBody": "m" }),
        ),
        ("/tenant-a/orders", "Action=SendMessage&MessageBody=m"),
    )
    .await;
    for res in send_same {
        assert_eq!(res.unwrap().1, arn_a);
    }

    let send_cross = bound_ctx(
        &backend,
        tenant,
        (
            "SendMessage",
            serde_json::json!({ "QueueUrl": "/tenant-b/orders", "MessageBody": "m" }),
        ),
        ("/tenant-b/orders", "Action=SendMessage&MessageBody=m"),
    )
    .await;
    for res in send_cross {
        assert_eq!(res.unwrap_err().code, SqsErrorCode::AccessDenied);
    }

    // Anonymous callers own no namespace: namespace-scoped operations fail closed.
    let anon = bound_ctx(
        &backend,
        None,
        ("CreateQueue", serde_json::json!({ "QueueName": "orders" })),
        ("/", "Action=CreateQueue&QueueName=orders"),
    )
    .await;
    for res in anon {
        assert_eq!(res.unwrap_err().code, SqsErrorCode::AccessDenied);
    }
}
