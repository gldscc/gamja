use super::*;
use crate::{
    ops_proxy::OpsProxyService,
    provider::ClusterProvider,
    router::user::UserHttpAuth,
    shared::tests::TestStateStore,
    user_ops::{UserApiError, UserEndpointsResponse, UserOpsParams, UserOpsService},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
};
use auth::Authority;
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory, Kind},
};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::TcpListener;
use transport::{AgentEndpoint, AgentPool, AgentPoolConfig};

#[derive(Default)]
struct MemObjects(Mutex<BTreeMap<(DatasetId, String), Vec<u8>>>);

fn test_object_info(ds: DatasetId, key: String, bytes: &[u8]) -> ObjectInfo {
    ObjectInfo::from_file(
        ds,
        key,
        FileReference {
            export_id: [0; 16],
            inode: 1,
            generation: 1,
            change: 1,
        },
        bytes.len() as u64,
        Some(ChunkId::from_bytes(bytes)),
        Vec::new(),
        None,
    )
    .unwrap()
}

impl ObjectService for MemObjects {
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        let g = self.0.lock();
        let bytes = g.get(&(ds, key.to_owned())).ok_or(Error::NotFound)?;
        Ok(test_object_info(ds, key.to_owned(), bytes))
    }
    fn put_object(
        &self,
        ds: DatasetId,
        key: &str,
        body: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        body.read_to_end(&mut buf)?;
        let info = test_object_info(ds, key.to_owned(), &buf);
        self.0.lock().insert((ds, key.to_owned()), buf);
        Ok(info)
    }
    fn get_range(
        &self,
        info: &ObjectInfo,
        offset: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        let g = self.0.lock();
        let bytes = g
            .get(&(info.dataset_id, info.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = (offset as usize).min(bytes.len());
        let end = start.saturating_add(len as usize).min(bytes.len());
        out.write_all(&bytes[start..end])?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, key: &str, _: ObjectCondition) -> Result<()> {
        self.0
            .lock()
            .remove(&(ds, key.to_owned()))
            .ok_or(Error::NotFound)?;
        Ok(())
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
}

struct StaticBuckets;
impl Directory for StaticBuckets {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        if kind != Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(vec![
            Container {
                kind: Kind::Bucket,
                id: "bucket-a".into(),
                name: "bucket-a".into(),
                dataset: 11,
                revision: 1,
                slot: 0,
                read_only: false,
            },
            Container {
                kind: Kind::Bucket,
                id: "bucket-b".into(),
                name: "bucket-b".into(),
                dataset: 22,
                revision: 1,
                slot: 0,
                read_only: false,
            },
        ])
    }
    fn create(&self, _: Create) -> Result<Container> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn delete(&self, _: Kind, _: &str, _: u64) -> Result<()> {
        Ok(())
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

struct AuthorityS3Provider(Arc<Authority>);
#[async_trait::async_trait]
impl s3::CredentialProvider for AuthorityS3Provider {
    async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .0
            .lookup(access_key)
            .await?
            .map(|c| s3::SigningCredential {
                secret_key: c.secret_key,
                session_token: c.session_token,
                expires_at: c.expires_at,
                principal: c.principal,
            }))
    }
    async fn authorize(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        self.0
            .authorize(access_key, session_token, action, resource)
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn presign_object_issues_sts_sigv4_urls_verified_natively_by_s3_gateway() {
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    let authority = Authority::new(Arc::new(TestStateStore::mem()), auth_cfg)
        .await
        .unwrap();
    crate::shared::auth_gate::ensure_root_admin_role(&authority)
        .await
        .unwrap();
    let admin_sess = authority
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
        )
        .await
        .unwrap();
    let user_auth = UserHttpAuth {
        principal: admin_sess.principal.clone(),
        public_origin: "http://127.0.0.1:8080".into(),
        cookie: admin_sess.cookie.clone(),
        csrf_token: admin_sess.csrf_token.clone(),
        signing_access_key: None,
        signing_credential: None,
        authz_principal: None,
    };

    // Start a live S3 gateway using Authority as its credential provider.
    let tmp = tempfile::tempdir().unwrap();
    let objects = Arc::new(MemObjects::default());
    let mut s3_cfg = s3::Config::new(
        tmp.path().to_owned(),
        s3::PersistentState {
            records: Arc::new(TestStateStore::mem()),
            parts: objects.clone(),
        },
    );
    s3_cfg
        .security
        .buckets
        .insert("bucket-a".into(), DatasetId(11));
    s3_cfg
        .security
        .buckets
        .insert("bucket-b".into(), DatasetId(22));
    s3_cfg.security.credential_provider =
        Some(Arc::new(AuthorityS3Provider(Arc::clone(&authority))));
    let gw = s3::Gateway::new(objects.clone(), s3_cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_handle = tokio::spawn({
        let gw = gw.clone();
        async move {
            let _ = gw
                .serve(listener, async {
                    let _ = stop_rx.await;
                })
                .await;
        }
    });

    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
    let pool =
        AgentPool::direct(AgentEndpoint::direct(lo), AgentPoolConfig::loopback("tok")).unwrap();
    let p2 = pool.clone();
    let dir: Arc<dyn Directory> = Arc::new(StaticBuckets);
    let svc = UserOpsService::new(UserOpsParams {
        authority: Arc::clone(&authority),
        ops: Arc::new(
            OpsProxyService::new(
                Arc::new(ClusterProvider::new(pool.clone(), None, false)),
                None,
                true,
            )
            .unwrap(),
        ),
        bucket_storage: Arc::new(RemoteBucketStorage::new(Arc::clone(&dir), objects.clone())),
        file_share_storage: Arc::new(RemoteFileShareStorage::new(
            dir,
            Arc::new(move |ds| Arc::new(p2.pooled_files(Some(ds)))),
            "127.0.0.1".into(),
            2049,
        )),
        public_origin: "http://127.0.0.1:8080".into(),
        endpoints: UserEndpointsResponse {
            s3: Some(format!("http://{s3_addr}")),
            table: None,
            dynamodb: None,
            registry: None,
            webdav: None,
            nfs: None,
        },
    })
    .unwrap();

    let key = "dir/my file+100%.txt";
    let put_presigned = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: key.into(),
                method: "PUT".into(),
                expires_secs: 300,
            },
        )
        .await
        .unwrap();
    assert_eq!(put_presigned.method, "PUT");
    assert_eq!(put_presigned.expires_secs, 300);
    assert!(
        put_presigned
            .url
            .contains("X-Amz-Algorithm=AWS4-HMAC-SHA256")
    );
    assert!(put_presigned.url.contains("X-Amz-Credential=GJAS"));
    assert!(put_presigned.url.contains("X-Amz-Security-Token="));
    assert!(put_presigned.url.contains("X-Amz-SignedHeaders=host"));
    assert!(put_presigned.url.contains("X-Amz-Signature="));

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let put_resp = client
        .send(
            transport::http_client::HttpRequest::put(&put_presigned.url)
                .body("hello standard sigv4!"),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status.as_u16(), 200);

    let get_presigned = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: key.into(),
                method: "GET".into(),
                expires_secs: 300,
            },
        )
        .await
        .unwrap();
    let get_resp = client
        .send(transport::http_client::HttpRequest::get(&get_presigned.url))
        .await
        .unwrap();
    assert_eq!(get_resp.status.as_u16(), 200);
    assert_eq!(get_resp.text().unwrap(), "hello standard sigv4!");

    // Tampered signature is rejected by live S3 gateway.
    let flipped = if get_presigned.url.ends_with('0') {
        '1'
    } else {
        '0'
    };
    let tampered = format!(
        "{}{flipped}",
        &get_presigned.url[..get_presigned.url.len() - 1]
    );
    let bad_resp = client
        .send(transport::http_client::HttpRequest::get(&tampered))
        .await
        .unwrap();
    assert_eq!(bad_resp.status.as_u16(), 403);

    // Revoking the issued GJAS STS credential immediately invalidates the presigned URL.
    let parsed = url::Url::parse(&get_presigned.url).unwrap();
    let cred_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "X-Amz-Credential")
        .unwrap()
        .1
        .into_owned();
    let access_key = cred_param.split('/').next().unwrap();
    assert!(access_key.starts_with("GJAS"));
    authority
        .revoke(&admin_sess.cookie, &admin_sess.csrf_token, access_key)
        .await
        .unwrap();
    let revoked_resp = client
        .send(transport::http_client::HttpRequest::get(&get_presigned.url))
        .await
        .unwrap();
    assert_eq!(revoked_resp.status.as_u16(), 403);

    // Missing bucket returns NotFound before issuing STS credentials.
    let missing = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-missing".into(),
                key: "secret.txt".into(),
                method: "GET".into(),
                expires_secs: 300,
            },
        )
        .await;
    assert!(matches!(missing, Err(UserApiError::Core(Error::NotFound))));

    // Invalid method or TTL rejected cleanly.
    let bad_method = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: "hello.txt".into(),
                method: "DELETE".into(),
                expires_secs: 300,
            },
        )
        .await;
    assert!(matches!(
        bad_method,
        Err(UserApiError::Core(Error::InvalidArgument(_)))
    ));

    // Requested TTL above STS ceiling is bounded to the actual STS token lifetime (<= 3600s).
    let capped = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: key.into(),
                method: "GET".into(),
                expires_secs: 7_200,
            },
        )
        .await
        .unwrap();
    assert!(capped.expires_secs <= 3_600);
    assert!(
        capped
            .url
            .contains(&format!("X-Amz-Expires={}", capped.expires_secs))
    );

    let _ = stop_tx.send(());
    let _ = gw_handle.await;
}
