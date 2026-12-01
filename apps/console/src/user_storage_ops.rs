#![forbid(unsafe_code)]
//! User Space Buckets, File Shares, and OCI Registry operations for `gamja-console` (Wave 2.5).

use crate::{
    http_router::user_routes::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService, now_secs, validate_segment},
    user_tables_ops::eval_effective_rules,
};
use auth::{
    sigv4::{SigV4Credentials, SigV4PresignRequest, format_amz_date, presign_v4},
    sts::{IssueUserStsRequest, UserStsScope},
    user::storage::{Storage, validate_path},
};
use contracts::ops::IlmAction;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyObjectRequest {
    pub source_bucket: String,
    pub source_key: String,
    pub dest_bucket: String,
    pub dest_key: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresignObjectRequest {
    pub bucket: String,
    pub key: String,
    pub method: String,
    pub expires_secs: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PresignObjectResponse {
    pub url: String,
    pub method: String,
    pub expires_at: u64,
    pub expires_secs: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct BucketIlmRuleSummary {
    pub id: String,
    pub prefix: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_days: Option<u32>,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct BucketQuotaIlmSummary {
    pub bucket: String,
    pub soft_bytes: Option<u64>,
    pub hard_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub object_count: Option<u64>,
    pub ilm_rules: Vec<BucketIlmRuleSummary>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameFileRequest {
    pub share: String,
    pub path: String,
    pub target: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRepositoryRequest {
    pub repository: String,
}

impl UserOpsService {
    pub async fn copy_object(
        &self,
        auth: &UserHttpAuth,
        req: CopyObjectRequest,
    ) -> ApiResult<Value> {
        validate_bucket_name(&req.source_bucket)?;
        validate_bucket_name(&req.dest_bucket)?;
        validate_object_key(&req.source_key)?;
        validate_object_key(&req.dest_key)?;

        let get_ok = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:GetObject",
                &format!("arn:aws:s3:::{}/{}", req.source_bucket, req.source_key),
            )
            .await?;
        let put_ok = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:PutObject",
                &format!("arn:aws:s3:::{}/{}", req.dest_bucket, req.dest_key),
            )
            .await?;
        if !get_ok || !put_ok {
            return Err(UserApiError::Forbidden("object copy denied by RBAC"));
        }

        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let buckets = Arc::clone(&self.bucket_storage);
                let src_b = req.source_bucket.clone();
                let src_k = req.source_key.clone();
                tokio::task::spawn_blocking(move || buckets.stat(&src_b, &src_k))
                    .await
                    .map_err(|_| Error::ResourceExhausted("bucket stat failed".into()))??
                    .version
            }
        };

        let payload = serde_json::json!({
            "operation": "copy",
            "share": req.source_bucket,
            "path": req.source_key,
            "version": version,
            "target_share": req.dest_bucket,
            "target": req.dest_key,
        });
        self.delegate_authority_post(auth, "/console/api/user/objects/command", &payload)
            .await
    }

    pub async fn presign_object(
        &self,
        auth: &UserHttpAuth,
        req: PresignObjectRequest,
    ) -> ApiResult<PresignObjectResponse> {
        validate_bucket_name(&req.bucket)?;
        validate_object_key(&req.key)?;
        if !(60..=604_800).contains(&req.expires_secs) {
            return Err(Error::InvalidArgument("expires_secs must be within 60..=604800").into());
        }
        let method = req.method.trim().to_ascii_uppercase();
        let s3_action = match method.as_str() {
            "GET" => "s3:GetObject",
            "PUT" => "s3:PutObject",
            _ => return Err(Error::InvalidArgument("presign method must be GET or PUT").into()),
        };
        let allowed = self
            .authority
            .authorize_session(
                &auth.cookie,
                s3_action,
                &format!("arn:aws:s3:::{}/{}", req.bucket, req.key),
            )
            .await?;
        if !allowed {
            return Err(UserApiError::Forbidden("presign denied for bucket or key"));
        }
        let buckets = Arc::clone(&self.bucket_storage);
        let bucket_name = req.bucket.clone();
        let exists = tokio::task::spawn_blocking(move || {
            Ok::<_, Error>(
                buckets
                    .shares()
                    .into_iter()
                    .any(|s| s.id == bucket_name || s.name == bucket_name),
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket lookup failed".into()))??;
        if !exists {
            return Err(Error::NotFound.into());
        }

        let sts_duration = req.expires_secs.clamp(900, 3_600);
        let issued = self
            .authority
            .issue_user_sts(IssueUserStsRequest {
                cookie: &auth.cookie,
                csrf: &auth.csrf_token,
                duration_seconds: sts_duration,
                scope: UserStsScope::S3,
                role_session_name: Some("console-presign"),
            })
            .await?;

        let now = now_secs();
        let sts_remaining = issued.credentials.expiration.saturating_sub(now);
        if sts_remaining == 0 {
            return Err(Error::Unauthorized.into());
        }
        let effective_expires_secs = req.expires_secs.min(sts_remaining);
        let expires_at = now.saturating_add(effective_expires_secs);
        let amz_date = format_amz_date(now);
        let endpoint = self.endpoints.s3.as_deref().unwrap_or(&self.public_origin);
        let path = format!("/{}/{}", req.bucket, req.key);
        let url = presign_v4(SigV4PresignRequest {
            credentials: SigV4Credentials {
                access_key: &issued.credentials.access_key_id,
                secret_key: &issued.credentials.secret_access_key,
                region: "us-east-1",
                service: "s3",
            },
            session_token: Some(issued.credentials.session_token.as_str()),
            method: &method,
            endpoint,
            path: &path,
            extra_query: &[],
            extra_headers: &[],
            amz_date: &amz_date,
            expires_secs: effective_expires_secs,
        })?;
        Ok(PresignObjectResponse {
            url,
            method,
            expires_at,
            expires_secs: effective_expires_secs,
        })
    }

    pub async fn bucket_summary(
        &self,
        auth: &UserHttpAuth,
        bucket: &str,
    ) -> ApiResult<BucketQuotaIlmSummary> {
        validate_bucket_name(bucket)?;
        let allowed = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:ListBucket",
                &format!("arn:aws:s3:::{bucket}"),
            )
            .await?;
        if !allowed {
            return Err(UserApiError::Forbidden("bucket summary access denied"));
        }
        let buckets = Arc::clone(&self.bucket_storage);
        let b_name = bucket.to_owned();
        let (spaces, _) = tokio::task::spawn_blocking(move || {
            let exists = buckets
                .shares()
                .into_iter()
                .any(|s| s.id == b_name || s.name == b_name);
            if !exists {
                return Err(Error::NotFound);
            }
            buckets.collect_usage(Some(&[b_name]), 2048)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket summary failed".into()))??;

        let full_read = has_full_bucket_access(auth, bucket);
        let space = spaces.into_iter().next();
        let (used_bytes, object_count) = if full_read {
            (
                space.as_ref().and_then(|s| s.logical_bytes),
                space.as_ref().and_then(|s| s.item_count),
            )
        } else {
            (None, None)
        };

        let ops = Arc::clone(&self.ops);
        let bucket_owned = bucket.to_owned();
        let principal = auth.principal.clone();
        let (soft_bytes, hard_bytes, ilm_rules) = tokio::task::spawn_blocking(move || {
            let quotas = ops.list_quotas().unwrap_or_default();
            let matched_quota = quotas
                .iter()
                .find(|q| q.tenant_id == bucket_owned)
                .or_else(|| quotas.iter().find(|q| q.tenant_id == principal));
            let policies = ops.list_ilm().unwrap_or_default();
            let mut rules = Vec::new();
            let prefixed = format!("bucket:{bucket_owned}");
            for p in policies {
                if p.dataset == bucket_owned || p.dataset == prefixed || p.dataset == "*" {
                    for r in p.rules {
                        let (action, days) = match r.action {
                            IlmAction::TransitionCold { after_days } => {
                                ("transition_cold".to_owned(), Some(after_days))
                            }
                            IlmAction::Expire { after_days } => {
                                ("expire".to_owned(), Some(after_days))
                            }
                        };
                        rules.push(BucketIlmRuleSummary {
                            id: r.id,
                            prefix: r.prefix,
                            action,
                            after_days: days,
                            enabled: r.enabled,
                        });
                    }
                }
            }
            Ok::<_, Error>((
                matched_quota.map(|q| q.soft_bytes),
                matched_quota.map(|q| q.hard_bytes),
                rules,
            ))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("quota/ilm lookup failed".into()))??;

        Ok(BucketQuotaIlmSummary {
            bucket: bucket.to_owned(),
            soft_bytes,
            hard_bytes,
            used_bytes,
            object_count,
            ilm_rules,
        })
    }

    pub async fn rename_file(
        &self,
        auth: &UserHttpAuth,
        req: RenameFileRequest,
    ) -> ApiResult<Value> {
        validate_segment(&req.share, "invalid share identifier")?;
        validate_path(&req.path)?;
        validate_path(&req.target)?;
        if req.path.is_empty() || req.target.is_empty() || req.path == req.target {
            return Err(Error::InvalidArgument(
                "source and target paths must be non-empty and distinct",
            )
            .into());
        }
        let rbac_configured = self.is_rbac_configured().await?;
        if rbac_configured && !auth.is_admin {
            let rules = auth.effective_rules();
            let share_ok = eval_effective_rules(rules, "shares", "get", &req.share);
            let del_ok = eval_effective_rules(
                rules,
                "files",
                "delete",
                &format!("{}/{}", req.share, req.path),
            );
            let put_ok = eval_effective_rules(
                rules,
                "files",
                "put",
                &format!("{}/{}", req.share, req.target),
            );
            if !share_ok || !del_ok || !put_ok {
                return Err(UserApiError::Forbidden("file rename denied by RBAC"));
            }
        }
        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let files = Arc::clone(&self.file_share_storage);
                let share = req.share.clone();
                let path = req.path.clone();
                tokio::task::spawn_blocking(move || files.stat(&share, &path))
                    .await
                    .map_err(|_| Error::ResourceExhausted("file stat failed".into()))??
                    .version
            }
        };
        let payload = serde_json::json!({
            "operation": "move",
            "share": req.share,
            "path": req.path,
            "version": version,
            "target": req.target,
        });
        self.delegate_authority_post(auth, "/console/api/user/files/command", &payload)
            .await
    }

    pub async fn create_repository(
        &self,
        auth: &UserHttpAuth,
        req: CreateRepositoryRequest,
    ) -> ApiResult<Value> {
        validate_repo_name(&req.repository)?;
        if let Some(range) = &auth.viewer_range {
            if !range.spaces.registry.configured {
                return Err(Error::NotFound.into());
            }
            if !range.spaces.registry.can_push
                || (self.is_rbac_configured().await?
                    && !auth.is_admin
                    && !eval_effective_rules(
                        auth.effective_rules(),
                        "registry",
                        "push",
                        &req.repository,
                    ))
            {
                return Err(UserApiError::Forbidden("registry push denied"));
            }
        }
        let payload = serde_json::json!({
            "operation": "create",
            "repository": req.repository,
        });
        self.delegate_authority_post(auth, "/console/api/user/registry/command", &payload)
            .await
    }
}

fn has_full_bucket_access(auth: &UserHttpAuth, bucket: &str) -> bool {
    let Some(range) = &auth.viewer_range else {
        return auth.is_admin;
    };
    let Some(target) = range
        .spaces
        .buckets
        .targets
        .iter()
        .find(|t| t.name == bucket || t.id == bucket)
    else {
        return auth.is_admin;
    };
    target.deny_patterns.is_empty()
        && target
            .allow_patterns
            .iter()
            .any(|p| p == "*" || p.ends_with(":*") || p.ends_with(&format!("{bucket}/*")))
}

fn validate_bucket_name(bucket: &str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > 63
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(Error::InvalidArgument("invalid bucket name"));
    }
    Ok(())
}

fn validate_object_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 4096
        || key.contains('\0')
        || key.split('/').any(|seg| seg == "..")
    {
        return Err(Error::InvalidArgument("invalid object key"));
    }
    Ok(())
}

fn validate_repo_name(repo: &str) -> Result<()> {
    if repo.is_empty()
        || repo.len() > 255
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains("//")
        || repo
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || !repo.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(Error::InvalidArgument("invalid OCI repository name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ops_proxy::OpsProxyService,
        provider::ClusterProvider,
        shared::tests::TestStateStore,
        user_ops::{UserEndpointsResponse, UserOpsParams},
        user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    };
    use auth::Authority;
    use contracts::{
        ObjectService,
        containers::{Container, Create, Directory, Kind},
    };
    use model::{ChunkId, DatasetId, FileReference, ObjectCondition, ObjectInfo, ObjectPage};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Mutex,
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
            let g = self.0.lock().unwrap();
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
            self.0.lock().unwrap().insert((ds, key.to_owned()), buf);
            Ok(info)
        }
        fn get_range(
            &self,
            info: &ObjectInfo,
            offset: u64,
            len: u64,
            out: &mut dyn Write,
        ) -> Result<()> {
            let g = self.0.lock().unwrap();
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
                .unwrap()
                .remove(&(ds, key.to_owned()))
                .ok_or(Error::NotFound)?;
            Ok(())
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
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
            Err(Error::InvalidArgument("unused"))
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
        auth_cfg.allow_insecure_loopback = true;
        auth_cfg.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let authority = Authority::new(Arc::new(TestStateStore::mem()), auth_cfg)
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
            is_admin: admin_sess.is_admin,
            cookie: admin_sess.cookie.clone(),
            csrf_token: admin_sess.csrf_token.clone(),
            viewer_range: None,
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
        s3_cfg.buckets.insert("bucket-a".into(), DatasetId(11));
        s3_cfg.buckets.insert("bucket-b".into(), DatasetId(22));
        s3_cfg.credential_provider = Some(Arc::new(AuthorityS3Provider(Arc::clone(&authority))));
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
            authority_addr: lo,
            ops: Arc::new(
                OpsProxyService::new(
                    Arc::new(ClusterProvider::new(pool.clone(), None, false)),
                    None,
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

        let client = reqwest::Client::new();
        let put_resp = client
            .put(&put_presigned.url)
            .body("hello standard sigv4!")
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status().as_u16(), 200);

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
        let get_resp = client.get(&get_presigned.url).send().await.unwrap();
        assert_eq!(get_resp.status().as_u16(), 200);
        assert_eq!(get_resp.text().await.unwrap(), "hello standard sigv4!");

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
        let bad_resp = client.get(&tampered).send().await.unwrap();
        assert_eq!(bad_resp.status().as_u16(), 403);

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
        let revoked_resp = client.get(&get_presigned.url).send().await.unwrap();
        assert_eq!(revoked_resp.status().as_u16(), 403);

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
}
