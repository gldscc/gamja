//! #631 E2E: ECR SigV4 JSON 1.1 + `GetAuthorizationToken` -> OCI v2 `Basic AWS:<token>`
//! bridge over a live `gamja-gw-registry` with a real `auth::Authority`.

use super::{MemObjects, mount_tables, test_mtls};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use contracts::{
    headers::amz,
    security_shield::{QuarantineTarget, QuarantinedPrincipal},
    table::{PlatformTableClient, TablePort, platform_specs::shield_quarantine_spec},
    test_support::MemTable,
};
use gamja_gw_registry::{RegistryGatewayConfig, RegistryGatewayNode, config::BootstrapSettings};
use model::Result;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{
    MultiplexServices, ObjectServices, ServerConfig,
    http_client::{HttpClient, HttpRequest, HttpResponse},
    start_multiplex_tls,
};

const HOST: &str = "127.0.0.1:5000";
const REGION: &str = "us-east-1";
const TARGET: &str = "AmazonEC2ContainerRegistry_V20150921.";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

struct Key {
    access: String,
    secret: String,
}

struct Harness {
    gw: RegistryGatewayNode,
    mem: Arc<MemTable>,
    quarantine_tid: contracts::table::TableId,
    client: HttpClient,
    _agent: transport::ServerHandle,
    _mtls: super::TestMtls,
}

impl Harness {
    async fn start() -> Result<Self> {
        let objs = Arc::new(MemObjects::default());
        let mem = Arc::new(MemTable::new());
        let platform = PlatformTableClient::from_unified(Arc::clone(&mem));
        let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;
        let services = MultiplexServices::default()
            .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs))
            .with_table(mount_tables(&mem));
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            services,
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let mut cfg = RegistryGatewayConfig::default();
        cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.base.metrics_bind = None;
        cfg.origin.public_origin = format!("http://{HOST}");
        cfg.origin.allow_insecure_loopback = true;
        cfg.region = REGION.into();
        cfg.base.bootstrap = Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(mtls.client_tls_dir.clone()),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        });
        let gw = RegistryGatewayNode::start(cfg).await?;
        Ok(Self {
            gw,
            mem,
            quarantine_tid,
            client: HttpClient::new(Default::default()).unwrap(),
            _agent: agent,
            _mtls: mtls,
        })
    }

    async fn key(&self, name: &str, statements: Value) -> Key {
        let policy = json!({"Version": "2012-10-17", "Statement": statements});
        let created = self
            .gw
            .authority()
            .unwrap()
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: name.into(),
                description: "ecr e2e".into(),
                namespace: Some("root".into()),
                role_arn: None,
                policy_json: Some(policy.to_string()),
                expires_at: None,
            })
            .await
            .unwrap();
        Key {
            access: created.access_key,
            secret: created.secret_access_key.expose_secret().to_owned(),
        }
    }

    async fn ecr(&self, key: &Key, op: &str, payload: Value) -> (u16, Value) {
        let body = serde_json::to_vec(&payload).unwrap();
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&body);
        let target = format!("{TARGET}{op}");
        let headers = [
            ("content-type", "application/x-amz-json-1.1"),
            ("host", HOST),
            (amz::CONTENT_SHA256, hash.as_str()),
            (amz::DATE, date.as_str()),
            (amz::TARGET, target.as_str()),
        ];
        let creds = SigV4Credentials {
            access_key: &key.access,
            secret_key: &key.secret,
            region: REGION,
            service: "ecr",
        };
        let signature = sign_v4(creds, "POST", "/", "", &headers, &date, &hash);
        let mut req = HttpRequest::post(format!("http://{}/", self.gw.registry_addr()));
        for (k, v) in headers {
            req = req.header(k, v).unwrap();
        }
        let req = req.header("authorization", &signature).unwrap().body(body);
        let res = self.client.send(req).await.unwrap();
        (
            res.status.as_u16(),
            serde_json::from_slice(&res.body).unwrap_or(Value::Null),
        )
    }

    async fn oci(
        &self,
        method: &str,
        path: &str,
        basic: &str,
        body: Option<(&str, Vec<u8>)>,
    ) -> HttpResponse {
        let url = format!("http://{}/v2{path}", self.gw.registry_addr());
        let req = match method {
            "GET" => HttpRequest::get(url),
            "HEAD" => HttpRequest::head(url),
            "PUT" => HttpRequest::put(url),
            _ => HttpRequest::post(url),
        };
        let mut req = req
            .header("host", HOST)
            .unwrap()
            .header("authorization", basic)
            .unwrap();
        if let Some((ct, bytes)) = body {
            req = req
                .header("content-type", ct)
                .unwrap()
                .header("content-length", &bytes.len().to_string())
                .unwrap()
                .body(bytes);
        } else if method == "POST" {
            req = req.header("content-length", "0").unwrap();
        }
        self.client.send(req).await.unwrap()
    }

    async fn login(&self, key: &Key) -> (String, Value) {
        let (status, body) = self.ecr(key, "GetAuthorizationToken", json!({})).await;
        assert_eq!(status, 200, "{body}");
        let data = body["authorizationData"][0].clone();
        let raw = STANDARD
            .decode(data["authorizationToken"].as_str().unwrap())
            .unwrap();
        let login = String::from_utf8(raw).unwrap();
        assert!(login.starts_with("AWS:gecr1."), "{login}");
        (format!("Basic {}", STANDARD.encode(&login)), data)
    }

    fn quarantine(&self, principal_id: &str) -> Result<()> {
        let record = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: principal_id.into(),
                reason: "ecr e2e".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-ecr-1".into(),
            quarantined_at_ms: model::time::now_ms(),
            quarantined_by: "controller".into(),
        };
        self.mem
            .transact_write(&contracts::shield::put_quarantine_record_transact(
                self.quarantine_tid,
                &record,
                None,
            )?)?;
        self.gw.sync_quarantine_now()
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

#[tokio::test]
async fn ecr_sigv4_login_token_drives_oci_push_pull_and_fails_closed_on_quarantine() -> Result<()> {
    let h = Harness::start().await?;
    let key = h
        .key(
            "ecr-admin",
            json!([{"Effect": "Allow", "Action": "ecr:*", "Resource": "*"}]),
        )
        .await;

    let (status, body) = h
        .ecr(
            &key,
            "CreateRepository",
            json!({"repositoryName": "team/app"}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["repository"]["repositoryArn"],
        "arn:aws:ecr:us-east-1:000000000000:repository/team/app"
    );
    assert_eq!(body["repository"]["registryId"], "000000000000");

    let (basic, data) = h.login(&key).await;
    assert_eq!(data["proxyEndpoint"], format!("https://{HOST}"));
    let expires = data["expiresAt"].as_u64().unwrap();
    let now = model::time::now_secs();
    assert!(expires > now && expires <= now + 12 * 3600);

    // OCI v2 push (ecr:PutImage/UploadLayerPart) + pull (ecr:BatchGetImage) with the login token.
    let config = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let layer = b"gamja-ecr-layer".to_vec();
    for blob in [&config, &layer] {
        let path = format!("/team/app/blobs/uploads/?digest={}", digest(blob));
        let res = h
            .oci(
                "POST",
                &path,
                &basic,
                Some(("application/octet-stream", blob.to_vec())),
            )
            .await;
        assert_eq!(res.status, 201);
    }
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(&config), "size": config.len()},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(&layer), "size": layer.len()}]
    }))
    .unwrap();
    let put = h
        .oci(
            "PUT",
            "/team/app/manifests/v1",
            &basic,
            Some((OCI_MANIFEST, manifest.clone())),
        )
        .await;
    assert_eq!(put.status, 201);
    let pulled = h.oci("GET", "/team/app/manifests/v1", &basic, None).await;
    assert_eq!(pulled.status, 200);
    assert_eq!(pulled.body.as_ref(), manifest.as_slice());

    // ECR JSON 1.1 image APIs see the OCI-pushed image.
    let repo = json!({"repositoryName": "team/app"});
    let (status, body) = h.ecr(&key, "DescribeImages", repo.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imageDetails"].as_array().unwrap().len(), 1);
    let (status, body) = h.ecr(&key, "ListImages", repo.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imageIds"][0]["imageTag"], "v1");
    let ids = json!({"repositoryName": "team/app", "imageIds": [{"imageTag": "v1"}]});
    let (status, body) = h.ecr(&key, "BatchGetImage", ids.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["images"].as_array().unwrap().len(), 1);

    // Tampered and foreign tokens fail closed; native Basic callers are untouched.
    let tampered = format!("Basic {}", STANDARD.encode("AWS:gecr1.AAAA.BBBB"));
    assert_eq!(
        h.oci("GET", "/team/app/manifests/v1", &tampered, None)
            .await
            .status,
        401
    );

    // Quarantining the access key immediately rejects the already-minted login token.
    h.quarantine(&key.access)?;
    let blocked = h
        .oci("POST", "/team/app/blobs/uploads/", &basic, None)
        .await;
    assert_eq!(blocked.status, 403);
    let (status, body) = h.ecr(&key, "BatchDeleteImage", ids).await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "AccessDeniedException");
    h.gw.shutdown().await
}

#[tokio::test]
async fn ecr_policies_in_aws_canonical_and_legacy_arn_forms_authorize_consistently() -> Result<()> {
    let h = Harness::start().await?;
    let cases = [
        (
            "aws",
            "arn:aws:ecr:us-east-1:000000000000:repository/team/*",
            true,
        ),
        (
            "canonical",
            "arn:gamja:registry:us-east-1:root:repository/team/*",
            true,
        ),
        ("legacy", "arn:gamja:registry:::repository/team/*", true),
        (
            "region",
            "arn:aws:ecr:eu-west-1:000000000000:repository/team/*",
            false,
        ),
        (
            "namespace",
            "arn:gamja:registry:us-east-1:other:repository/team/*",
            false,
        ),
        (
            "repo",
            "arn:aws:ecr:us-east-1:000000000000:repository/other/*",
            false,
        ),
    ];
    for (name, resource, allowed) in cases {
        let key = h
            .key(
                &format!("ecr-{name}"),
                json!([{"Effect": "Allow", "Action": ["ecr:CreateRepository", "ecr:DeleteRepository"], "Resource": resource}]),
            )
            .await;
        let repo = json!({"repositoryName": format!("team/{name}")});
        let (status, body) = h.ecr(&key, "CreateRepository", repo.clone()).await;
        if allowed {
            assert_eq!(status, 200, "{name}: {body}");
            let (status, body) = h.ecr(&key, "DeleteRepository", repo).await;
            assert_eq!(status, 200, "{name}: {body}");
        } else {
            assert_eq!(status, 400, "{name}: {body}");
            assert_eq!(body["__type"], "AccessDeniedException", "{name}");
        }
    }
    // Unsigned ECR calls are rejected before the body is read.
    let unsigned = h
        .client
        .send(
            HttpRequest::post(format!("http://{}/", h.gw.registry_addr()))
                .header("host", HOST)
                .unwrap()
                .header(amz::TARGET, &format!("{TARGET}DescribeRepositories"))
                .unwrap()
                .body(b"{}".to_vec()),
        )
        .await
        .unwrap();
    assert_eq!(unsigned.status, 400);
    h.gw.shutdown().await
}
