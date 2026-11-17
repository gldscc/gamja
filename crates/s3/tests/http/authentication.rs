use super::*;
use std::sync::atomic::AtomicBool;

const TOKEN: &str = "issued+/=session-token";
const RENEWED: &str = "renewed-access";
const RENEWED_SECRET: &str = "renewed-secret";
const RENEWED_TOKEN: &str = "renewed-token";

#[derive(Default)]
struct Provider {
    expired: AtomicBool,
    revoked: AtomicBool,
    denied_action: Mutex<Option<String>>,
}
#[async_trait::async_trait]
impl s3::CredentialProvider for Provider {
    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        if self.revoked.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let (secret, token) = match access {
            ACCESS => (SECRET, TOKEN),
            RENEWED => (RENEWED_SECRET, RENEWED_TOKEN),
            _ => return Ok(None),
        };
        Ok(Some(s3::SigningCredential {
            secret_key: secret.to_owned(),
            session_token: Some(token.to_owned()),
            expires_at: Some(if self.expired.load(Ordering::SeqCst) {
                1
            } else {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 60
            }),
            principal: "oidc:stable-test-principal".to_owned(),
        }))
    }
    async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let expected = match access {
            ACCESS => TOKEN,
            RENEWED => RENEWED_TOKEN,
            _ => return Ok(false),
        };
        if token != Some(expected)
            || self.revoked.load(Ordering::SeqCst)
            || self.expired.load(Ordering::SeqCst)
        {
            return Ok(false);
        }
        if self.denied_action.lock().unwrap().as_deref() == Some(action) {
            return Ok(false);
        }
        Ok((action == "s3:ListAllMyBuckets" && resource == "*")
            || ((resource == "arn:aws:s3:::test-bucket"
                || resource.starts_with("arn:aws:s3:::test-bucket/"))
                && !(action == "s3:GetObject"
                    && resource.starts_with("arn:aws:s3:::test-bucket/private/"))))
    }
}

async fn start(
    store: Arc<dyn ObjectService>,
    path: &std::path::Path,
    provider: Arc<Provider>,
    persistent: Option<s3::PersistentState>,
) -> Running {
    let mut config = Config::new(path.to_owned());
    config
        .buckets
        .insert("test-bucket".to_owned(), DatasetId(1));
    config
        .buckets
        .insert("hidden-bucket".to_owned(), DatasetId(2));
    config.credential_provider = Some(provider);
    config.persistent_state = persistent;
    config.max_object_bytes = 8 * 1024 * 1024;
    config.max_spool_bytes = 64 * 1024 * 1024;
    config.request_timeout = Duration::from_secs(10);
    assert!(config.credentials.is_empty());
    let gateway = Gateway::new(store, config).unwrap();
    let handle = gateway.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        gateway
            .serve(listener, async {
                let _ = rx.await;
            })
            .await
    });
    Running {
        gateway: handle,
        address,
        stop,
        task,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporary_credentials_require_exact_current_token_and_policy() {
    let temp = tempfile::tempdir().unwrap();
    let provider = Arc::new(Provider::default());
    let server = start(
        Arc::new(MemoryStore::default()),
        temp.path(),
        provider.clone(),
        None,
    )
    .await;
    let address = server.address;
    let token = [("x-amz-security-token", TOKEN)];
    let put = request(
        address,
        "PUT",
        "/test-bucket/public",
        b"data".to_vec(),
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    let get = request(
        address,
        "GET",
        "/test-bucket/public",
        vec![],
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(get.status, 200, "{}", get.text());
    assert_eq!(get.body, b"data");
    for headers in [&[][..], &[("x-amz-security-token", "bad")][..]] {
        let response = request(
            address,
            "GET",
            "/test-bucket/public",
            vec![],
            headers,
            Some(SECRET),
        )
        .await;
        assert_eq!(response.status, 400, "{}", response.text());
    }
    let unknown = request_using(
        address,
        "GET",
        "/test-bucket/public",
        vec![],
        &token,
        ("AWS-unknown-key", Some(SECRET)),
    )
    .await;
    assert_eq!(unknown.status, 403, "{}", unknown.text());
    let mismatch = request(
        address,
        "GET",
        "/test-bucket/public?X-Amz-Security-Token=other",
        vec![],
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(mismatch.status, 400, "{}", mismatch.text());
    let combined = format!("{TOKEN},{TOKEN}");
    let mut duplicate = signed_headers(
        address,
        "GET",
        "/test-bucket/public",
        &[],
        &[("x-amz-security-token", &combined)],
        (ACCESS, Some(SECRET)),
    );
    duplicate.remove("x-amz-security-token");
    let mut duplicate = duplicate.into_iter().collect::<Vec<_>>();
    duplicate.push(("x-amz-security-token".to_owned(), TOKEN.to_owned()));
    duplicate.push(("x-amz-security-token".to_owned(), TOKEN.to_owned()));
    let duplicate = send(address, "GET", "/test-bucket/public", vec![], duplicate).await;
    assert_eq!(duplicate.status, 400, "{}", duplicate.text());
    assert!(duplicate.text().contains("InvalidToken"));
    provider.expired.store(true, Ordering::SeqCst);
    let expired = request(
        address,
        "GET",
        "/test-bucket/public",
        vec![],
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(expired.status, 400, "{}", expired.text());
    assert!(expired.text().contains("ExpiredToken"));
    provider.expired.store(false, Ordering::SeqCst);
    provider.revoked.store(true, Ordering::SeqCst);
    let revoked = request(
        address,
        "GET",
        "/test-bucket/public",
        vec![],
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(revoked.status, 403, "{}", revoked.text());
    provider.revoked.store(false, Ordering::SeqCst);
    let private = request(
        address,
        "PUT",
        "/test-bucket/private/key",
        b"secret".to_vec(),
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(private.status, 200, "{}", private.text());
    for method in ["HEAD", "GET"] {
        let denied = request(
            address,
            method,
            "/test-bucket/private/key",
            vec![],
            &token,
            Some(SECRET),
        )
        .await;
        assert_eq!(denied.status, 403, "{}", denied.text());
    }
    let copy = request(
        address,
        "PUT",
        "/test-bucket/copy",
        vec![],
        &[
            ("x-amz-security-token", TOKEN),
            ("x-amz-copy-source", "/test-bucket/private/key"),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(copy.status, 403, "{}", copy.text());
    let buckets = request(address, "GET", "/", vec![], &token, Some(SECRET)).await;
    assert_eq!(buckets.status, 200, "{}", buckets.text());
    assert!(buckets.text().contains("test-bucket"));
    assert!(!buckets.text().contains("hidden-bucket"));
    for (method, path, action) in [
        ("PUT", "/test-bucket/key", "s3:PutObject"),
        ("GET", "/test-bucket/public", "s3:GetObject"),
        ("HEAD", "/test-bucket/public", "s3:GetObject"),
        ("DELETE", "/test-bucket/key", "s3:DeleteObject"),
        ("GET", "/test-bucket?list-type=2", "s3:ListBucket"),
        ("HEAD", "/test-bucket", "s3:ListBucket"),
        ("GET", "/test-bucket?location", "s3:GetBucketLocation"),
        ("POST", "/test-bucket/key?uploads", "s3:PutObject"),
        (
            "PUT",
            "/test-bucket/key?partNumber=1&uploadId=missing",
            "s3:PutObject",
        ),
        ("POST", "/test-bucket/key?uploadId=missing", "s3:PutObject"),
        (
            "GET",
            "/test-bucket/key?uploadId=missing",
            "s3:ListMultipartUploadParts",
        ),
        (
            "GET",
            "/test-bucket?uploads",
            "s3:ListBucketMultipartUploads",
        ),
        (
            "DELETE",
            "/test-bucket/key?uploadId=missing",
            "s3:AbortMultipartUpload",
        ),
        ("GET", "/", "s3:ListAllMyBuckets"),
    ] {
        *provider.denied_action.lock().unwrap() = Some(action.to_owned());
        let denied = request(address, method, path, vec![], &token, Some(SECRET)).await;
        assert_eq!(denied.status, 403, "{action}: {}", denied.text());
    }
    *provider.denied_action.lock().unwrap() = None;
    let copy = request(
        address,
        "PUT",
        "/test-bucket/copy",
        vec![],
        &[
            ("x-amz-security-token", TOKEN),
            ("x-amz-copy-source", "/test-bucket/public"),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(copy.status, 200, "{}", copy.text());
    let delete = request(
        address,
        "DELETE",
        "/test-bucket/copy",
        vec![],
        &token,
        Some(SECRET),
    )
    .await;
    assert_eq!(delete.status, 204, "{}", delete.text());
    server.stop().await;
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}
fn presigned(address: SocketAddr, token: Option<&str>) -> String {
    let mut timestamp = Vec::new();
    s3s::dto::Timestamp::from(std::time::SystemTime::now())
        .format(s3s::dto::TimestampFormat::DateTime, &mut timestamp)
        .unwrap();
    let timestamp = String::from_utf8(timestamp).unwrap();
    let date = timestamp[..19].replace(['-', ':'], "") + "Z";
    let short_date = &date[..8];
    let scope = format!("{short_date}/us-east-1/s3/aws4_request");
    let mut parameters = BTreeMap::from([
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", format!("{ACCESS}/{scope}")),
        ("X-Amz-Date", date.clone()),
        ("X-Amz-Expires", "60".to_owned()),
        ("X-Amz-SignedHeaders", "host".to_owned()),
    ]);
    if let Some(token) = token {
        parameters.insert("X-Amz-Security-Token", token.to_owned());
    }
    let query = parameters
        .into_iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(&value)))
        .collect::<Vec<_>>()
        .join("&");
    let canonical =
        format!("GET\n/test-bucket/public\n{query}\nhost:{address}\n\nhost\nUNSIGNED-PAYLOAD");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let key = hmac(format!("AWS4{SECRET}").as_bytes(), short_date);
    let key = hmac(&key, "us-east-1");
    let key = hmac(&key, "s3");
    let key = hmac(&key, "aws4_request");
    format!(
        "/test-bucket/public?{query}&X-Amz-Signature={}",
        hex::encode(hmac(&key, &to_sign))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporary_presigned_url_requires_signed_session_token() {
    let temp = tempfile::tempdir().unwrap();
    let server = start(
        Arc::new(MemoryStore::default()),
        temp.path(),
        Arc::new(Provider::default()),
        None,
    )
    .await;
    let put = request(
        server.address,
        "PUT",
        "/test-bucket/public",
        b"presigned".to_vec(),
        &[("x-amz-security-token", TOKEN)],
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    for (token, expected) in [(Some(TOKEN), 200), (None, 400), (Some("bad"), 400)] {
        let response = send(
            server.address,
            "GET",
            &presigned(server.address, token),
            vec![],
            vec![("host".to_owned(), server.address.to_string())],
        )
        .await;
        assert_eq!(response.status, expected, "{}", response.text());
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_multipart_owner_survives_temporary_access_key_renewal() {
    let temp = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        temp.path().join("raw.img"),
        128 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let persistent = native_state(&pool);
    let server = start(
        pool.user_objects().clone(),
        &temp.path().join("transient"),
        Arc::new(Provider::default()),
        Some(persistent),
    )
    .await;
    let create = request(
        server.address,
        "POST",
        "/test-bucket/joined?uploads",
        vec![],
        &[("x-amz-security-token", TOKEN)],
        Some(SECRET),
    )
    .await;
    assert_eq!(create.status, 200, "{}", create.text());
    let id = create.tag("UploadId");
    let path = format!("/test-bucket/joined?partNumber=1&uploadId={id}");
    let renewed = [("x-amz-security-token", RENEWED_TOKEN)];
    let part = request_using(
        server.address,
        "PUT",
        &path,
        b"renewed".to_vec(),
        &renewed,
        (RENEWED, Some(RENEWED_SECRET)),
    )
    .await;
    assert_eq!(part.status, 200, "{}", part.text());
    let parts = request_using(
        server.address,
        "GET",
        &format!("/test-bucket/joined?uploadId={id}"),
        vec![],
        &renewed,
        (RENEWED, Some(RENEWED_SECRET)),
    )
    .await;
    assert_eq!(parts.status, 200, "{}", parts.text());
    let uploads = request_using(
        server.address,
        "GET",
        "/test-bucket?uploads",
        vec![],
        &renewed,
        (RENEWED, Some(RENEWED_SECRET)),
    )
    .await;
    assert_eq!(uploads.status, 200, "{}", uploads.text());
    assert!(uploads.text().contains(&id));
    let etag = part.headers["etag"].to_str().unwrap();
    let body = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let complete = request_using(
        server.address,
        "POST",
        &format!("/test-bucket/joined?uploadId={id}"),
        body.into_bytes(),
        &renewed,
        (RENEWED, Some(RENEWED_SECRET)),
    )
    .await;
    assert_eq!(complete.status, 200, "{}", complete.text());
    let get = request(
        server.address,
        "GET",
        "/test-bucket/joined",
        vec![],
        &[("x-amz-security-token", TOKEN)],
        Some(SECRET),
    )
    .await;
    assert_eq!(get.status, 200, "{}", get.text());
    assert_eq!(get.body, b"renewed");
    server.stop().await;
}

#[tokio::test]
async fn dynamic_bucket_http_create_list_resolve_delete_follow_current_authorization() {
    use contracts::containers::{Container, Create, Directory, Kind};
    struct Buckets {
        bindings: Mutex<Vec<Container>>,
        store: Arc<MemoryStore>,
        next: AtomicU64,
    }
    impl Directory for Buckets {
        fn containers(&self, _: Kind) -> Result<Vec<Container>> {
            Ok(self.bindings.lock().unwrap().clone())
        }
        fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
        fn create(&self, r: Create) -> Result<Container> {
            let mut bindings = self.bindings.lock().unwrap();
            if bindings.iter().any(|c| c.name == r.name) {
                return Err(Error::Conflict("exists".into()));
            }
            let dataset = self.next.fetch_add(1, Ordering::SeqCst) + 1;
            let c = Container {
                kind: Kind::Bucket,
                id: r.name.clone(),
                name: r.name,
                dataset,
                revision: dataset,
                slot: 0,
                read_only: false,
            };
            bindings.push(c.clone());
            Ok(c)
        }
        fn delete(&self, _: Kind, name: &str, revision: u64) -> Result<()> {
            let mut b = self.bindings.lock().unwrap();
            let c = b
                .iter()
                .find(|c| c.name == name && c.revision == revision)
                .ok_or(Error::NotFound)?;
            if !self
                .store
                .list_objects(DatasetId(c.dataset), "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict("not empty".into()));
            }
            b.retain(|c| c.name != name);
            Ok(())
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let provider = Arc::new(Provider::default());
    let mut config = Config::new(temp.path().into());
    config.credential_provider = Some(provider.clone());
    config.bucket_directory = Some(Arc::new(Buckets {
        bindings: Mutex::new(Vec::new()),
        store: store.clone(),
        next: AtomicU64::new(0),
    }));
    let gateway = Gateway::new(store, config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, rx) = tokio::sync::oneshot::channel();
    let serving = gateway.clone();
    let task = tokio::spawn(async move {
        serving
            .serve(listener, async {
                let _ = rx.await;
            })
            .await
    });
    let token = [("x-amz-security-token", TOKEN)];
    *provider.denied_action.lock().unwrap() = Some("s3:CreateBucket".into());
    assert_eq!(
        request(address, "PUT", "/test-bucket", vec![], &token, Some(SECRET))
            .await
            .status,
        403
    );
    *provider.denied_action.lock().unwrap() = None;
    assert_eq!(
        request(address, "PUT", "/test-bucket", vec![], &token, Some(SECRET))
            .await
            .status,
        200
    );
    assert!(
        request(address, "GET", "/", vec![], &token, Some(SECRET))
            .await
            .text()
            .contains("test-bucket")
    );
    assert_eq!(
        request(
            address,
            "HEAD",
            "/test-bucket",
            vec![],
            &token,
            Some(SECRET)
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            address,
            "PUT",
            "/test-bucket/key",
            b"data".to_vec(),
            &token,
            Some(SECRET)
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/test-bucket",
            vec![],
            &token,
            Some(SECRET)
        )
        .await
        .status,
        409
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/test-bucket/key",
            vec![],
            &token,
            Some(SECRET)
        )
        .await
        .status,
        204
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/test-bucket",
            vec![],
            &token,
            Some(SECRET)
        )
        .await
        .status,
        204
    );
    assert_eq!(
        request(
            address,
            "HEAD",
            "/test-bucket",
            vec![],
            &token,
            Some(SECRET)
        )
        .await
        .status,
        404
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    gateway.quiesce(Duration::from_secs(5)).await.unwrap();
}
