//! SigV4 signing lookup and current per-request authorization. No credential fallback in provider mode.
mod context;
pub mod provider;
mod token;

use crate::{
    authentication::provider::{S3AuthContext, S3LazyTagLoader},
    server::{ClientTransportMeta, State},
};
use auth::authz::ActorAuthority;
use context::{
    action, check_static_authorizer, extract_list_params, load_object_tags_lazy, resource,
    run_blocking_sync,
};
use contracts::{authz::ContextNeeds, iam_actions::s3 as s3_act};
use model::DatasetId;
use s3s::{
    S3Request, S3Result,
    access::{S3Access, S3AccessContext},
    auth::Credentials,
};
use std::sync::Arc;

#[derive(Clone)]
struct Identity {
    _lease: Option<Arc<dyn Send + Sync>>,
    bucket: Option<String>,
    dataset: Option<DatasetId>,
    access_key: String,
    principal: String,
    session_token: Option<String>,
    is_anonymous: bool,
}

pub(crate) struct Access(pub Arc<State>);

#[async_trait::async_trait]
impl S3Access for Access {
    async fn check(&self, context: &mut S3AccessContext<'_>) -> S3Result<()> {
        let transport = context
            .extensions_mut()
            .get::<ClientTransportMeta>()
            .copied()
            .unwrap_or_default();
        let bucket = context.s3_path().get_bucket_name();
        let key = context.s3_path().as_object().map(|(_, key)| key);
        let op = context.s3_op().name();
        let action = action(op);
        let resource = resource(bucket, key);
        let (s3_prefix, s3_delimiter, s3_max_keys) = extract_list_params(op, context.uri().query());

        let loader_state = self.0.clone();
        let loader_bucket = bucket.map(str::to_owned);
        let loader_key = key.map(str::to_owned);
        let loader =
            move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
                load_object_tags_lazy(
                    &loader_state,
                    loader_bucket.as_deref(),
                    loader_key.as_deref(),
                    needs,
                )
            };
        let auth_ctx = S3AuthContext {
            action: &action,
            resource: &resource,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            s3_prefix: s3_prefix.as_deref(),
            s3_delimiter: s3_delimiter.as_deref(),
            s3_max_keys,
            tag_loader: Some(&loader as S3LazyTagLoader<'_>),
        };

        let mut identity = match context.credentials() {
            Some(credentials) => {
                let access_key = credentials.access_key.clone();
                let session_token = token::extract(context.headers(), context.uri())?;
                if let Some(provider) = &self.0.config.security.credential_provider {
                    let (credential, policy) = match provider::take_request_credential(&access_key)
                    {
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
                            if model::crypto::ct_eq(expected.as_bytes(), supplied.as_bytes()) => {}
                        (None, None) => {}
                        _ => return Err(s3s::s3_error!(InvalidToken)),
                    }
                    let allowed = if let Some(policy) = policy {
                        run_blocking_sync(|| policy(&auth_ctx))
                    } else {
                        provider
                            .authorize_context(&access_key, session_token.as_deref(), &auth_ctx)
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
                        is_anonymous: false,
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
                        .security
                        .credentials
                        .iter()
                        .any(|grant| grant.access_key == access_key && grant.read)
                    {
                        return Err(s3s::s3_error!(AccessDenied));
                    }
                    if let Some(authorizer) = &self.0.config.security.authorizer
                        && !check_static_authorizer(authorizer, bucket, &auth_ctx, false)
                            .map_err(provider_error)?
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
                        is_anonymous: false,
                    }
                }
            }
            None => {
                let authorizer = self
                    .0
                    .config
                    .security
                    .authorizer
                    .as_ref()
                    .filter(|_| bucket.is_some())
                    .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
                if !check_static_authorizer(authorizer, bucket, &auth_ctx, true)
                    .map_err(provider_error)?
                {
                    return Err(s3s::s3_error!(AccessDenied));
                }
                Identity {
                    _lease: None,
                    bucket: None,
                    dataset: None,
                    access_key: String::new(),
                    principal: "anonymous".to_owned(),
                    session_token: None,
                    is_anonymous: true,
                }
            }
        };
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
    let is_static = state.config.security.credential_provider.is_none();
    let is_lifecycle = op == "CreateBucket" || op == "DeleteBucket";
    if let Some(directory) = &state.config.security.bucket_directory {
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
            | "GetBucketPolicy"
    )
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
    if let Some(identity) = request.extensions.get::<Identity>()
        && identity.is_anonymous
    {
        if identity.bucket.as_deref() == Some(bucket)
            && let Some(dataset) = identity.dataset
        {
            return Ok(dataset);
        }
        return resolve_bucket(state, bucket);
    }
    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if state.config.security.credential_provider.is_some() {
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
        .security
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

async fn static_authorize_request_async<T>(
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
    resolve_bucket_async(state, bucket).await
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
    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        return Ok("anonymous".to_owned());
    }
    if state.config.security.credential_provider.is_some() {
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

pub(crate) async fn resolve_actor_authority<T>(
    state: &State,
    request: &S3Request<T>,
) -> S3Result<ActorAuthority> {
    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    if let Some(provider) = &state.config.security.credential_provider {
        let identity = validated_identity(request)?;
        if let Some(principal) = provider
            .resolve_principal(&identity.access_key, identity.session_token.as_deref())
            .await
            .map_err(provider_error)?
        {
            return Ok(ActorAuthority::from_principal(&principal));
        }
    }
    Ok(ActorAuthority::root())
}

pub(crate) async fn allowed<T>(
    state: &State,
    request: &S3Request<T>,
    action: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> S3Result<bool> {
    let transport = request
        .extensions
        .get::<ClientTransportMeta>()
        .copied()
        .unwrap_or_default();
    let res = resource(bucket, key);
    let loader_state = state;
    let loader_bucket = bucket.map(str::to_owned);
    let loader_key = key.map(str::to_owned);
    let loader = move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
        load_object_tags_lazy(
            loader_state,
            loader_bucket.as_deref(),
            loader_key.as_deref(),
            needs,
        )
    };
    let auth_ctx = S3AuthContext {
        action,
        resource: &res,
        source_ip: transport.source_ip,
        secure_transport: transport.secure_transport,
        s3_prefix: None,
        s3_delimiter: None,
        s3_max_keys: None,
        tag_loader: Some(&loader as S3LazyTagLoader<'_>),
    };

    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        let Some(authorizer) = &state.config.security.authorizer else {
            return Ok(false);
        };
        return check_static_authorizer(authorizer, bucket, &auth_ctx, true)
            .map_err(provider_error);
    }

    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if let Some(provider) = &state.config.security.credential_provider {
        let identity = validated_identity(request)?;
        if !provider
            .authorize_context(
                &identity.access_key,
                identity.session_token.as_deref(),
                &auth_ctx,
            )
            .await
            .map_err(provider_error)?
        {
            return Ok(false);
        }
        return Ok(true);
    }
    if let Some(bucket) = bucket
        && static_authorize_request_async(
            state,
            request,
            credentials,
            bucket,
            action != s3_act::GET_OBJECT && action != s3_act::LIST_BUCKET,
        )
        .await
        .is_err()
    {
        return Ok(false);
    }
    if let Some(authorizer) = &state.config.security.authorizer {
        return check_static_authorizer(authorizer, bucket, &auth_ctx, false)
            .map_err(provider_error);
    }
    Ok(true)
}
/// Credential-provider failure: an unknown key is `InvalidAccessKeyId`, and a
/// provider fault or a concurrent provider update is `ServiceUnavailable` (the
/// request did not supply a failed precondition and may succeed on retry);
/// every other kind follows [`crate::object::storage_error`].
pub(crate) fn provider_error(error: model::Error) -> s3s::S3Error {
    use model::ErrorKind as K;
    match error.kind() {
        K::NotFound => s3s::s3_error!(InvalidAccessKeyId),
        K::Conflict | K::Corruption | K::Io | K::Backend => {
            s3s::s3_error!(error, ServiceUnavailable)
        }
        _ => crate::object::storage_error(error),
    }
}

async fn resolve_bucket_async(state: &State, bucket: &str) -> S3Result<DatasetId> {
    if let Some(directory) = &state.config.security.bucket_directory {
        let directory = Arc::clone(directory);
        let bucket_name = bucket.to_owned();
        tokio::task::spawn_blocking(move || {
            directory.bucket(&bucket_name).map_err(|e| match e {
                model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
                e => crate::object::storage_error(e),
            })
        })
        .await
        .map_err(|_| s3s::s3_error!(ServiceUnavailable))?
    } else {
        state
            .config
            .security
            .buckets
            .get(bucket)
            .copied()
            .ok_or_else(|| s3s::s3_error!(NoSuchBucket))
    }
}

pub(crate) fn resolve_bucket(state: &State, bucket: &str) -> S3Result<DatasetId> {
    if let Some(directory) = &state.config.security.bucket_directory {
        let lookup = || {
            directory.bucket(bucket).map_err(|e| match e {
                model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
                e => crate::object::storage_error(e),
            })
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(lookup)
            }
            _ => lookup(),
        }
    } else {
        state
            .config
            .security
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
pub(crate) fn insert_test_identity<T>(
    request: &mut S3Request<T>,
    access_key: &str,
    principal: &str,
) {
    request.extensions.insert(Identity {
        _lease: None,
        bucket: None,
        dataset: None,
        access_key: access_key.to_owned(),
        principal: principal.to_owned(),
        session_token: None,
        is_anonymous: false,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::{Container, Create, Directory, Kind};
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct TestDir {
        buckets: AtomicUsize,
        enters: AtomicUsize,
        next_ds: Mutex<Option<DatasetId>>,
        flip: AtomicBool,
        blocker: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl Directory for TestDir {
        fn containers(&self, _: Kind) -> model::Result<Vec<Container>> {
            Ok(Vec::new())
        }
        fn create(&self, _: Create) -> model::Result<Container> {
            Err(model::Error::InvalidArgument("unused".into()))
        }
        fn delete(&self, _: Kind, _: &str, _: u64) -> model::Result<()> {
            Ok(())
        }
        fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            self.enters.fetch_add(1, Ordering::SeqCst);
            if self.flip.load(Ordering::SeqCst) {
                *self.next_ds.lock() = Some(DatasetId(99));
            }
            Ok(Box::new(()))
        }
        fn bucket(&self, name: &str) -> model::Result<DatasetId> {
            self.buckets.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.blocker.lock().take() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            }
            if let Some(ds) = *self.next_ds.lock() {
                return Ok(ds);
            }
            match name {
                "bucket-a" => Ok(DatasetId(11)),
                "bucket-b" => Ok(DatasetId(22)),
                _ => Err(model::Error::NotFound),
            }
        }
    }

    struct DummyProv;
    #[async_trait::async_trait]
    impl crate::CredentialProvider for DummyProv {
        async fn lookup(&self, ak: &str) -> model::Result<Option<crate::SigningCredential>> {
            Ok(Some(crate::SigningCredential {
                secret_key: "secret".into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{ak}"),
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

    struct DummyObj;
    impl contracts::ObjectService for DummyObj {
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
            Err(model::Error::NotFound)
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

    fn make_state(dir: Arc<TestDir>, prov: bool) -> (tempfile::TempDir, Arc<State>) {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = crate::Config::new(
            tmp.path().to_owned(),
            crate::test_support::in_memory_persistent_state(),
        );
        cfg.security.bucket_directory = Some(dir);
        if prov {
            cfg.security.credential_provider = Some(Arc::new(DummyProv));
        } else {
            cfg.security.buckets.extend([
                ("bucket-a".into(), DatasetId(11)),
                ("bucket-b".into(), DatasetId(22)),
            ]);
            cfg.security.credentials.push(crate::Credential {
                access_key: "ak".into(),
                secret_key: "sk".into(),
                buckets: vec!["bucket-a".into(), "bucket-b".into()],
                read: true,
                write: true,
            });
        }
        (
            tmp,
            crate::Gateway::new(Arc::new(DummyObj), cfg)
                .unwrap()
                .state
                .clone(),
        )
    }

    #[tokio::test]
    async fn actions_cached_identity_resolve_race_and_nonblocking_directory() {
        for (op, want) in [
            ("ListObjectsV2", "s3:ListBucket"),
            ("GetObject", "s3:GetObject"),
            ("PutObject", "s3:PutObject"),
            ("UploadPartCopy", "s3:PutObject"),
            ("DeleteObjects", "s3:DeleteObjects"),
            ("ListParts", "s3:ListMultipartUploadParts"),
            ("ListBuckets", "s3:ListAllMyBuckets"),
            ("GetObjectAttributes", "s3:GetObjectAttributes"),
        ] {
            let r = action(op);
            assert!(
                matches!(r, std::borrow::Cow::Borrowed(_)) && r.as_ref() == want,
                "{op}"
            );
        }
        let custom = action("CustomOperation");
        assert!(
            matches!(custom, std::borrow::Cow::Owned(_)) && custom.as_ref() == "s3:CustomOperation"
        );

        for prov in [true, false] {
            let dir = Arc::new(TestDir::default());
            let (_tmp, state) = make_state(dir.clone(), prov);
            let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
                .await
                .unwrap();
            assert_eq!(
                (
                    ds,
                    lease.is_some(),
                    dir.buckets.load(Ordering::SeqCst),
                    dir.enters.load(Ordering::SeqCst)
                ),
                (Some(DatasetId(11)), true, 2, 1)
            );
            let mut req = S3Request {
                input: (),
                method: http::Method::GET,
                uri: http::Uri::from_static("/bucket-a/key"),
                headers: http::HeaderMap::new(),
                extensions: http::Extensions::new(),
                credentials: Some(Credentials {
                    access_key: "ak".into(),
                    secret_key: "sk".into(),
                }),
                region: None,
                service: None,
                trailing_headers: None,
            };
            req.extensions.insert(Identity {
                _lease: lease,
                bucket: Some("bucket-a".into()),
                dataset: ds,
                access_key: "ak".into(),
                principal: "user:ak".into(),
                session_token: None,
                is_anonymous: false,
            });
            assert_eq!(
                (
                    authorize(&state, &req, "bucket-a", false).unwrap(),
                    dir.buckets.load(Ordering::SeqCst)
                ),
                (DatasetId(11), 2)
            );
            assert_eq!(
                (
                    authorize(&state, &req, "bucket-b", false).unwrap(),
                    dir.buckets.load(Ordering::SeqCst)
                ),
                (DatasetId(22), 3)
            );
        }

        let dir = Arc::new(TestDir::default());
        dir.flip.store(true, Ordering::SeqCst);
        let (_tmp, state) = make_state(dir.clone(), true);
        let err = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
            .await
            .err()
            .unwrap();
        assert_eq!(
            (err.code(), dir.enters.load(Ordering::SeqCst)),
            (&s3s::S3ErrorCode::OperationAborted, 1)
        );
        let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "DeleteBucket")
            .await
            .unwrap();
        assert!(ds.is_none() && lease.is_none() && dir.enters.load(Ordering::SeqCst) == 1);
    }

    #[test]
    fn cold_directory_check_does_not_block_current_thread_tokio_reactor() {
        let dir = Arc::new(TestDir::default());
        let (tx, rx) = std::sync::mpsc::channel();
        *dir.blocker.lock() = Some(rx);
        let (_tmp, state) = make_state(dir.clone(), true);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let task = tokio::spawn(async move {
                    resolve_and_enter_bucket(&state, "bucket-a", "GetObject").await
                });
                while dir.buckets.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                tx.send(()).unwrap();
                let (ds, lease) = task.await.unwrap().unwrap();
                assert_eq!((ds, lease.is_some()), (Some(DatasetId(11)), true));
            });
    }

    #[test]
    fn static_allowed_bucket_lookup_does_not_block_current_thread_tokio_reactor() {
        let dir = Arc::new(TestDir::default());
        let (tx, rx) = std::sync::mpsc::channel();
        *dir.blocker.lock() = Some(rx);
        let (_tmp, state) = make_state(dir.clone(), false);
        let req = S3Request {
            input: (),
            method: http::Method::GET,
            uri: http::Uri::from_static("/bucket-a/key"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(Credentials {
                access_key: "ak".into(),
                secret_key: "sk".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let task = tokio::spawn(async move {
                    allowed(&state, &req, "s3:GetObject", Some("bucket-b"), Some("key")).await
                });
                while dir.buckets.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                tx.send(()).unwrap();
                assert!(task.await.unwrap().unwrap());
            });
    }
}
