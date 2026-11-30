//! SigV4 signing lookup and current per-request authorization. No credential fallback in provider mode.
pub mod policy;
pub mod provider;
mod token;

use crate::server::State;
use model::DatasetId;
use s3s::{
    S3Request, S3Result,
    access::{S3Access, S3AccessContext},
    auth::Credentials,
};
use std::{borrow::Cow, sync::Arc};

#[derive(Clone)]
struct Identity {
    _lease: Option<Arc<dyn Send + Sync>>,
    bucket: Option<String>,
    dataset: Option<DatasetId>,
    access_key: String,
    principal: String,
    session_token: Option<String>,
}

pub(crate) struct Access(pub Arc<State>);

#[async_trait::async_trait]
impl S3Access for Access {
    async fn check(&self, context: &mut S3AccessContext<'_>) -> S3Result<()> {
        let credentials = context
            .credentials()
            .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
        let access_key = credentials.access_key.clone();
        let session_token = token::extract(context.headers(), context.uri())?;
        let bucket = context.s3_path().get_bucket_name();
        let key = context.s3_path().as_object().map(|(_, key)| key);
        let op = context.s3_op().name();
        let action = action(op);
        let resource = resource(bucket, key);
        let mut identity = if let Some(provider) = &self.0.config.credential_provider {
            let (credential, policy) = match provider::take_request_credential(&access_key) {
                Some(session) => (session.credential, Some(session.policy)),
                None => (
                    provider::lookup(provider.as_ref(), &access_key).await?,
                    None,
                ),
            };
            if credential
                .expires_at
                .is_some_and(|expiry| expiry <= crate::object::now())
            {
                return Err(s3s::s3_error!(ExpiredToken));
            }
            match (
                credential.session_token.as_deref(),
                session_token.as_deref(),
            ) {
                (Some(expected), Some(supplied))
                    if constant_time_eq::constant_time_eq(
                        expected.as_bytes(),
                        supplied.as_bytes(),
                    ) => {}
                (None, None) => {}
                _ => return Err(s3s::s3_error!(InvalidToken)),
            }
            let allowed = if let Some(policy) = policy {
                policy(&action, &resource)
            } else {
                provider
                    .authorize(&access_key, session_token.as_deref(), &action, &resource)
                    .await
            }
            .map_err(provider_error)?;
            if !allowed {
                return Err(s3s::s3_error!(AccessDenied));
            }
            Identity {
                _lease: None,
                bucket: None,
                dataset: None,
                access_key: access_key.clone(),
                principal: credential.principal,
                session_token,
            }
        } else {
            if session_token.is_some() {
                return Err(s3s::s3_error!(InvalidToken));
            }
            if let Some(bucket) = bucket {
                check_static_grant(&self.0, credentials, bucket, is_write(op))?;
            } else if !self
                .0
                .config
                .credentials
                .iter()
                .any(|grant| grant.access_key == access_key && grant.read)
            {
                return Err(s3s::s3_error!(AccessDenied));
            }
            Identity {
                _lease: None,
                bucket: None,
                dataset: None,
                access_key: access_key.clone(),
                principal: access_key,
                session_token: None,
            }
        };
        check_policy(&self.0, credentials, &action, bucket, key)?;
        if let Some(bucket) = bucket {
            let (dataset, lease) = resolve_and_enter_bucket(&self.0, bucket, op).await?;
            identity._lease = lease;
            identity.bucket = dataset.map(|_| bucket.to_owned());
            identity.dataset = dataset;
        }
        context.extensions_mut().insert(identity);
        Ok(())
    }
}

async fn resolve_and_enter_bucket(
    state: &State,
    bucket: &str,
    op: &str,
) -> S3Result<(Option<DatasetId>, Option<Arc<dyn Send + Sync>>)> {
    let is_static = state.config.credential_provider.is_none();
    let is_lifecycle = op == "CreateBucket" || op == "DeleteBucket";
    if let Some(directory) = &state.config.bucket_directory {
        if !is_lifecycle {
            let directory = Arc::clone(directory);
            let bucket_name = bucket.to_owned();
            let (dataset, lease) = tokio::task::spawn_blocking(move || {
                enter_bucket_directory(directory.as_ref(), &bucket_name, is_static)
            })
            .await
            .map_err(|_| s3s::s3_error!(ServiceUnavailable))??;
            return Ok((Some(dataset), Some(lease)));
        }
        if is_static {
            let directory = Arc::clone(directory);
            let bucket_name = bucket.to_owned();
            let dataset = tokio::task::spawn_blocking(move || {
                directory.bucket(&bucket_name).map_err(|err| match err {
                    model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
                    other => crate::object::storage_error(other),
                })
            })
            .await
            .map_err(|_| s3s::s3_error!(ServiceUnavailable))??;
            return Ok((Some(dataset), None));
        }
        return Ok((None, None));
    }
    if is_static {
        let dataset = resolve_bucket(state, bucket)?;
        return Ok((Some(dataset), None));
    }
    Ok((None, None))
}

fn enter_bucket_directory(
    directory: &dyn contracts::containers::Directory,
    bucket: &str,
    map_not_found_to_bucket: bool,
) -> S3Result<(DatasetId, Arc<dyn Send + Sync>)> {
    let dataset = directory.bucket(bucket).map_err(|err| {
        if map_not_found_to_bucket && matches!(err, model::Error::NotFound) {
            s3s::s3_error!(NoSuchBucket)
        } else {
            crate::object::storage_error(err)
        }
    })?;
    let lease = directory
        .enter(dataset)
        .map_err(crate::object::storage_error)?;
    if directory
        .bucket(bucket)
        .map_err(crate::object::storage_error)?
        != dataset
    {
        return Err(s3s::s3_error!(OperationAborted));
    }
    Ok((dataset, Arc::from(lease)))
}

fn is_write(operation: &str) -> bool {
    !matches!(
        operation,
        "GetObject"
            | "HeadObject"
            | "HeadBucket"
            | "ListObjects"
            | "ListObjectsV2"
            | "ListParts"
            | "ListMultipartUploads"
            | "GetBucketLocation"
    )
}
fn action(operation: &str) -> Cow<'static, str> {
    match operation {
        "ListObjects" | "ListObjectsV2" | "HeadBucket" => Cow::Borrowed("s3:ListBucket"),
        "HeadObject" | "GetObject" => Cow::Borrowed("s3:GetObject"),
        "PutObject"
        | "CreateMultipartUpload"
        | "UploadPart"
        | "CompleteMultipartUpload"
        | "CopyObject"
        | "UploadPartCopy" => Cow::Borrowed("s3:PutObject"),
        "DeleteObject" => Cow::Borrowed("s3:DeleteObject"),
        "DeleteObjects" => Cow::Borrowed("s3:DeleteObjects"),
        "CreateBucket" => Cow::Borrowed("s3:CreateBucket"),
        "DeleteBucket" => Cow::Borrowed("s3:DeleteBucket"),
        "GetBucketLocation" => Cow::Borrowed("s3:GetBucketLocation"),
        "AbortMultipartUpload" => Cow::Borrowed("s3:AbortMultipartUpload"),
        "ListParts" => Cow::Borrowed("s3:ListMultipartUploadParts"),
        "ListMultipartUploads" => Cow::Borrowed("s3:ListBucketMultipartUploads"),
        "ListBuckets" => Cow::Borrowed("s3:ListAllMyBuckets"),
        "GetBucketPolicy" => Cow::Borrowed("s3:GetBucketPolicy"),
        "PutBucketPolicy" => Cow::Borrowed("s3:PutBucketPolicy"),
        "DeleteBucketPolicy" => Cow::Borrowed("s3:DeleteBucketPolicy"),
        "GetObjectTagging" => Cow::Borrowed("s3:GetObjectTagging"),
        "PutObjectTagging" => Cow::Borrowed("s3:PutObjectTagging"),
        "DeleteObjectTagging" => Cow::Borrowed("s3:DeleteObjectTagging"),
        "GetObjectAttributes" => Cow::Borrowed("s3:GetObjectAttributes"),
        operation => Cow::Owned(format!("s3:{operation}")),
    }
}
fn resource(bucket: Option<&str>, key: Option<&str>) -> String {
    match (bucket, key) {
        (Some(bucket), Some(key)) => format!("arn:aws:s3:::{bucket}/{key}"),
        (Some(bucket), None) => format!("arn:aws:s3:::{bucket}"),
        _ => "*".to_owned(),
    }
}

pub(crate) fn check_policy(
    state: &State,
    credentials: &Credentials,
    action: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> S3Result<()> {
    if let Some(policy) = state.config.policies.get(&credentials.access_key)
        && !policy.allows(action, &resource(bucket, key))
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(())
}

pub(crate) fn authorize<T>(
    state: &State,
    request: &S3Request<T>,
    bucket: &str,
    write: bool,
) -> S3Result<DatasetId> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        if web.target.namespace != bucket {
            return Err(s3s::s3_error!(AccessDenied));
        }
        return Ok(DatasetId(web.target.dataset));
    }
    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if state.config.credential_provider.is_some() {
        let identity = validated_identity(request)?;
        if identity.bucket.as_deref() == Some(bucket)
            && let Some(dataset) = identity.dataset
        {
            return Ok(dataset);
        }
        resolve_bucket(state, bucket)
    } else {
        static_authorize_request(state, request, credentials, bucket, write)
    }
}

fn check_static_grant(
    state: &State,
    credentials: &Credentials,
    bucket: &str,
    write: bool,
) -> S3Result<()> {
    let grant = state
        .config
        .credentials
        .iter()
        .find(|grant| grant.access_key == credentials.access_key)
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if !grant.buckets.iter().any(|allowed| allowed == bucket)
        || if write { !grant.write } else { !grant.read }
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(())
}

fn static_authorize_request<T>(
    state: &State,
    request: &S3Request<T>,
    credentials: &Credentials,
    bucket: &str,
    write: bool,
) -> S3Result<DatasetId> {
    check_static_grant(state, credentials, bucket, write)?;
    if let Some(identity) = request.extensions.get::<Identity>()
        && identity.access_key == credentials.access_key
        && identity.bucket.as_deref() == Some(bucket)
        && let Some(dataset) = identity.dataset
    {
        return Ok(dataset);
    }
    resolve_bucket(state, bucket)
}
fn validated_identity<T>(request: &S3Request<T>) -> S3Result<&Identity> {
    let identity = request
        .extensions
        .get::<Identity>()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if request
        .credentials
        .as_ref()
        .is_none_or(|credentials| credentials.access_key != identity.access_key)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(identity)
}
pub(crate) fn owner<T>(state: &State, request: &S3Request<T>) -> S3Result<String> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        return Ok(web.target.owner.clone());
    }
    if state.config.credential_provider.is_some() {
        Ok(validated_identity(request)?.principal.clone())
    } else {
        Ok(request
            .credentials
            .as_ref()
            .ok_or_else(|| s3s::s3_error!(AccessDenied))?
            .access_key
            .clone())
    }
}

pub(crate) async fn allowed<T>(
    state: &State,
    request: &S3Request<T>,
    action: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> S3Result<bool> {
    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if let Some(provider) = &state.config.credential_provider {
        let identity = validated_identity(request)?;
        if !provider
            .authorize(
                &identity.access_key,
                identity.session_token.as_deref(),
                action,
                &resource(bucket, key),
            )
            .await
            .map_err(provider_error)?
        {
            return Ok(false);
        }
    } else if let Some(bucket) = bucket
        && static_authorize_request(
            state,
            request,
            credentials,
            bucket,
            action != "s3:GetObject" && action != "s3:ListBucket",
        )
        .is_err()
    {
        return Ok(false);
    }
    Ok(check_policy(state, credentials, action, bucket, key).is_ok())
}
pub(crate) fn provider_error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::NotFound => s3s::s3_error!(InvalidAccessKeyId),
        model::Error::ResourceExhausted(_) => s3s::s3_error!(SlowDown),
        _ => s3s::s3_error!(ServiceUnavailable),
    }
}

pub(crate) fn resolve_bucket(state: &State, bucket: &str) -> S3Result<DatasetId> {
    if let Some(directory) = &state.config.bucket_directory {
        directory.bucket(bucket).map_err(|e| match e {
            model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
            e => crate::object::storage_error(e),
        })
    } else {
        state
            .config
            .buckets
            .get(bucket)
            .copied()
            .ok_or_else(|| s3s::s3_error!(NoSuchBucket))
    }
}
pub(crate) fn lease<T>(request: &S3Request<T>) -> Option<Arc<dyn Send + Sync>> {
    request
        .extensions
        .get::<Identity>()
        .and_then(|i| i._lease.clone())
        .or_else(|| {
            request
                .extensions
                .get::<crate::multipart::web::Identity>()
                .and_then(|i| i.target.lease.clone())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_s3_actions_use_static_borrowed_strings_without_allocation() {
        let cases = [
            ("ListObjects", "s3:ListBucket"),
            ("ListObjectsV2", "s3:ListBucket"),
            ("HeadBucket", "s3:ListBucket"),
            ("HeadObject", "s3:GetObject"),
            ("GetObject", "s3:GetObject"),
            ("PutObject", "s3:PutObject"),
            ("CreateMultipartUpload", "s3:PutObject"),
            ("UploadPart", "s3:PutObject"),
            ("CompleteMultipartUpload", "s3:PutObject"),
            ("CopyObject", "s3:PutObject"),
            ("UploadPartCopy", "s3:PutObject"),
            ("DeleteObject", "s3:DeleteObject"),
            ("DeleteObjects", "s3:DeleteObjects"),
            ("CreateBucket", "s3:CreateBucket"),
            ("DeleteBucket", "s3:DeleteBucket"),
            ("GetBucketLocation", "s3:GetBucketLocation"),
            ("AbortMultipartUpload", "s3:AbortMultipartUpload"),
            ("ListParts", "s3:ListMultipartUploadParts"),
            ("ListMultipartUploads", "s3:ListBucketMultipartUploads"),
            ("ListBuckets", "s3:ListAllMyBuckets"),
            ("GetBucketPolicy", "s3:GetBucketPolicy"),
            ("PutBucketPolicy", "s3:PutBucketPolicy"),
            ("DeleteBucketPolicy", "s3:DeleteBucketPolicy"),
            ("GetObjectTagging", "s3:GetObjectTagging"),
            ("PutObjectTagging", "s3:PutObjectTagging"),
            ("DeleteObjectTagging", "s3:DeleteObjectTagging"),
            ("GetObjectAttributes", "s3:GetObjectAttributes"),
        ];
        for (op, expected) in cases {
            let resolved = action(op);
            assert!(
                matches!(resolved, Cow::Borrowed(_)),
                "expected static borrowed action for {op}"
            );
            assert_eq!(resolved.as_ref(), expected);
        }

        let custom = action("CustomOperation");
        assert!(matches!(custom, Cow::Owned(_)));
        assert_eq!(custom.as_ref(), "s3:CustomOperation");
    }

    use contracts::containers::{Container, Create, Directory, Kind};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct TestDirectory {
        bucket_calls: AtomicUsize,
        enter_calls: AtomicUsize,
        next_dataset: Mutex<Option<DatasetId>>,
        flip_after_enter: AtomicBool,
        blocker: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl TestDirectory {
        fn new() -> Self {
            Self {
                bucket_calls: AtomicUsize::new(0),
                enter_calls: AtomicUsize::new(0),
                next_dataset: Mutex::new(None),
                flip_after_enter: AtomicBool::new(false),
                blocker: Mutex::new(None),
            }
        }
    }

    use std::sync::Mutex;

    impl Directory for TestDirectory {
        fn containers(&self, _: Kind) -> model::Result<Vec<Container>> {
            Ok(Vec::new())
        }

        fn create(&self, _: Create) -> model::Result<Container> {
            Err(model::Error::InvalidArgument("unused"))
        }

        fn delete(&self, _: Kind, _: &str, _: u64) -> model::Result<()> {
            Ok(())
        }

        fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            self.enter_calls.fetch_add(1, Ordering::SeqCst);
            if self.flip_after_enter.load(Ordering::SeqCst) {
                *self.next_dataset.lock().unwrap() = Some(DatasetId(99));
            }
            Ok(Box::new(()))
        }

        fn bucket(&self, name: &str) -> model::Result<DatasetId> {
            self.bucket_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.blocker.lock().unwrap().take() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            }
            if let Some(ds) = *self.next_dataset.lock().unwrap() {
                return Ok(ds);
            }
            match name {
                "bucket-a" => Ok(DatasetId(11)),
                "bucket-b" => Ok(DatasetId(22)),
                _ => Err(model::Error::NotFound),
            }
        }
    }

    struct DummyProvider;

    #[async_trait::async_trait]
    impl crate::CredentialProvider for DummyProvider {
        async fn lookup(
            &self,
            access_key: &str,
        ) -> model::Result<Option<crate::SigningCredential>> {
            Ok(Some(crate::SigningCredential {
                secret_key: "secret".into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{access_key}"),
            }))
        }

        async fn authorize(
            &self,
            _: &str,
            _: Option<&str>,
            _: &str,
            _: &str,
        ) -> model::Result<bool> {
            Ok(true)
        }
    }

    struct DummyObjectService;

    impl contracts::ObjectService for DummyObjectService {
        fn head_object(&self, _: DatasetId, _: &str) -> model::Result<model::ObjectInfo> {
            Err(model::Error::NotFound)
        }

        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn std::io::Read,
            _: model::ObjectCondition,
            _: &[u8],
        ) -> model::Result<model::ObjectInfo> {
            Err(model::Error::InvalidArgument("unused"))
        }

        fn get_range(
            &self,
            _: &model::ObjectInfo,
            _: u64,
            _: u64,
            _: &mut dyn std::io::Write,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }

        fn delete_object(
            &self,
            _: DatasetId,
            _: &str,
            _: model::ObjectCondition,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }

        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> model::Result<model::ObjectPage> {
            Ok(model::ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }

        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
    }

    fn make_test_state(
        dir: Arc<TestDirectory>,
        use_provider: bool,
    ) -> (tempfile::TempDir, Arc<State>) {
        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::Config::new(temp.path().to_owned());
        config.bucket_directory = Some(dir);
        if use_provider {
            config.credential_provider = Some(Arc::new(DummyProvider));
        } else {
            config.buckets.insert("bucket-a".into(), DatasetId(11));
            config.buckets.insert("bucket-b".into(), DatasetId(22));
            config.credentials.push(crate::Credential {
                access_key: "ak".into(),
                secret_key: "sk".into(),
                buckets: vec!["bucket-a".into(), "bucket-b".into()],
                read: true,
                write: true,
            });
        }
        let gateway = crate::Gateway::new(Arc::new(DummyObjectService), config).expect("gateway");
        (temp, gateway.state.clone())
    }

    fn dummy_request(access_key: &str, identity: Identity) -> S3Request<()> {
        let mut req = S3Request {
            input: (),
            method: http::Method::GET,
            uri: http::Uri::from_static("/bucket-a/key"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(Credentials {
                access_key: access_key.into(),
                secret_key: "sk".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        req.extensions.insert(identity);
        req
    }

    #[tokio::test]
    async fn authorize_uses_cached_identity_dataset_without_duplicate_directory_calls() {
        for use_provider in [true, false] {
            let dir = Arc::new(TestDirectory::new());
            let (_temp, state) = make_test_state(dir.clone(), use_provider);

            let (dataset, lease) = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
                .await
                .unwrap();
            assert_eq!(dataset, Some(DatasetId(11)));
            assert!(lease.is_some());
            assert_eq!(dir.bucket_calls.load(Ordering::SeqCst), 2);
            assert_eq!(dir.enter_calls.load(Ordering::SeqCst), 1);

            let req = dummy_request(
                "ak",
                Identity {
                    _lease: lease,
                    bucket: Some("bucket-a".into()),
                    dataset,
                    access_key: "ak".into(),
                    principal: "user:ak".into(),
                    session_token: None,
                },
            );

            // Same bucket hits Identity.dataset with 0 additional directory.bucket() calls.
            let resolved = authorize(&state, &req, "bucket-a", false).unwrap();
            assert_eq!(resolved, DatasetId(11));
            assert_eq!(dir.bucket_calls.load(Ordering::SeqCst), 2);

            // Different bucket (e.g. CopyObject source) still resolves against directory.
            let other = authorize(&state, &req, "bucket-b", false).unwrap();
            assert_eq!(other, DatasetId(22));
            assert_eq!(dir.bucket_calls.load(Ordering::SeqCst), 3);
        }
    }

    #[tokio::test]
    async fn resolve_and_enter_preserves_operation_aborted_and_delete_bucket_invariants() {
        let dir = Arc::new(TestDirectory::new());
        dir.flip_after_enter.store(true, Ordering::SeqCst);
        let (_temp, state) = make_test_state(dir.clone(), true);

        let err = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
            .await
            .err()
            .expect("expected OperationAborted");
        assert_eq!(*err.code(), s3s::S3ErrorCode::OperationAborted);
        assert_eq!(dir.enter_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dir.bucket_calls.load(Ordering::SeqCst), 2);

        // DeleteBucket in provider mode skips enter() and bucket() in pre-check.
        let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "DeleteBucket")
            .await
            .unwrap();
        assert!(ds.is_none());
        assert!(lease.is_none());
        assert_eq!(dir.enter_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn cold_directory_check_does_not_block_current_thread_tokio_reactor() {
        let dir = Arc::new(TestDirectory::new());
        let (tx, rx) = std::sync::mpsc::channel();
        *dir.blocker.lock().unwrap() = Some(rx);
        let (_temp, state) = make_test_state(dir.clone(), true);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let state_c = Arc::clone(&state);
            let check_task = tokio::spawn(async move {
                resolve_and_enter_bucket(&state_c, "bucket-a", "GetObject").await
            });

            // Wait on the same current_thread runtime until the blocking pool enters bucket().
            while dir.bucket_calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            // If resolve_and_enter_bucket ran directory.bucket() on the reactor thread,
            // this task on the same single-threaded runtime would never run to send tx.
            tx.send(()).unwrap();

            let (dataset, lease) = check_task.await.unwrap().unwrap();
            assert_eq!(dataset, Some(DatasetId(11)));
            assert!(lease.is_some());
        });
    }
}
