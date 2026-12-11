//! Outbox subscriber delivery adapters: signed `gw-function` HTTP invoker and lazy read-only
//! IAM authority handle for service-invocation signing and bucket-owner generation verification.

use arc_swap::ArcSwapOption;
use auth::{
    Authority,
    authz::{ServiceInvocationClaims, sign_service_invocation_headers},
};
use bytes::Bytes;
use contracts::table::{PlatformTableClient, platform_specs::auth_sessions_spec};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method,
    header::{CONTENT_TYPE, HOST},
};
use model::{Error, Result, encoding::uri_encode, time::now_secs};
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use transport::http_client::{HttpRequest, ParsedUrl, parse_http_url};

const S3_SERVICE_PRINCIPAL: &str = "s3.amazonaws.com";
const X_AMZ_INVOCATION_TYPE: &str = "x-amz-invocation-type";
const DEFAULT_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Single S3 -> Function asynchronous invocation request built from a committed outbox event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionInvocation {
    pub function_arn: String,
    source_bucket_arn: String,
    source_namespace: String,
    pub payload_json: String,
}

impl FunctionInvocation {
    pub(super) fn from_verified(
        function_arn: String,
        owner: &VerifiedBucketOwner,
        payload_json: String,
    ) -> Self {
        Self {
            function_arn,
            source_bucket_arn: contracts::authz::Arn::s3_bucket(&owner.bucket).to_gamja_arn(),
            source_namespace: owner.owner_namespace.clone(),
            payload_json,
        }
    }

    pub fn source_bucket_arn(&self) -> &str {
        &self.source_bucket_arn
    }
}

/// Verified live bucket ownership and generation binding for S3 -> Function trigger dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VerifiedBucketOwner {
    bucket: String,
    pub owner_namespace: String,
    pub bucket_generation: String,
}

/// Port for delivering a durable S3 outbox event to a target V8 Function (`gw-function`).
pub trait FunctionEventInvoker: Send + Sync {
    /// Deliver `invocation` synchronously; returning `Ok(())` acknowledges the event so the
    /// per-shard durable cursor may advance, while `Err` keeps the cursor unadvanced for retry.
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()>;
}

/// Lazily initialized read-only [`auth::Authority`] backed by local [`PlatformTableClient`].
///
/// Never writes `_gamja.auth.sessions`: returns `Ok(None)` when the cluster has not initialized
/// auth tables (standalone non-IAM agent deployments/tests), and fails closed if auth tables exist
/// yet cannot be opened cleanly.
pub struct LazyReadonlyAuthority {
    tables: PlatformTableClient,
    tokio_rt: ArcSwapOption<tokio::runtime::Handle>,
    cached: ArcSwapOption<Authority>,
    init_lock: Mutex<()>,
}

impl LazyReadonlyAuthority {
    pub fn new(tables: PlatformTableClient) -> Self {
        Self {
            tables,
            tokio_rt: ArcSwapOption::empty(),
            cached: ArcSwapOption::empty(),
            init_lock: Mutex::new(()),
        }
    }

    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        self.tokio_rt.store(Some(Arc::new(handle)));
    }

    /// Return the cached read-only `Authority`, opening it once `_gamja.auth.sessions` exists.
    fn get_if_initialized(&self) -> Result<Option<Arc<Authority>>> {
        if let Some(auth) = self.cached.load_full() {
            return Ok(Some(auth));
        }
        let auth_table = auth_sessions_spec().name;
        if self.tables.resolve_readonly(&auth_table)?.is_none() {
            return Ok(None);
        }
        let _guard = self.init_lock.lock();
        if let Some(auth) = self.cached.load_full() {
            return Ok(Some(auth));
        }
        let handle = self
            .tokio_rt
            .load_full()
            .map(|h| (*h).clone())
            .or_else(|| tokio::runtime::Handle::try_current().ok())
            .ok_or_else(|| {
                Error::Conflict("agent Tokio runtime handle not attached for auth authority".into())
            })?;
        let tables = self.tables.clone();
        let cfg = auth::Config::new("https://agent.gamja.internal")?;
        let opened = handle.block_on(Authority::open_readonly(tables, cfg))?;
        self.cached.store(Some(Arc::clone(&opened)));
        Ok(Some(opened))
    }

    /// Resolve verified bucket owner namespace and generation binding matching `crates/s3` semantics.
    pub(super) fn resolve_verified_bucket(
        &self,
        bucket: &str,
        live_id: &str,
    ) -> Result<VerifiedBucketOwner> {
        let authority = self.get_if_initialized()?.ok_or(Error::Unauthorized)?;
        let rec = authority
            .authorizer()
            .store()
            .get_bucket_owner(bucket)?
            .ok_or(Error::Unauthorized)?;
        if rec.bucket_id.as_deref() != Some(live_id) {
            return Err(Error::Unauthorized);
        }
        Ok(VerifiedBucketOwner {
            bucket: bucket.to_owned(),
            owner_namespace: rec.owner_namespace,
            bucket_generation: format!("{live_id}:{}", rec.generation),
        })
    }
}

/// Production HTTP adapter delivering committed outbox events to `gw-function` with
/// `X-Amz-Invocation-Type: Event` and HMAC service-invocation headers signed as `s3.amazonaws.com`.
pub struct HttpFunctionEventInvoker {
    endpoint: ParsedUrl,
    client: ClusterHttpClient,
    authority: Arc<LazyReadonlyAuthority>,
    tokio_rt: ArcSwapOption<tokio::runtime::Handle>,
    timeout: Duration,
}

impl HttpFunctionEventInvoker {
    pub fn new(
        endpoint_url: &str,
        authority: Arc<LazyReadonlyAuthority>,
        tls: Option<ClusterTlsSlot>,
    ) -> Result<Self> {
        let trimmed = endpoint_url.trim().trim_end_matches('/');
        let endpoint = parse_http_url(trimmed).map_err(|e| {
            Error::InvalidArgument(format!("invalid s3_function_endpoint: {e}").into())
        })?;
        let client = ClusterHttpClient::new(tls, ClusterHttpClientConfig::default());
        let probe: http::Uri = format!("{}/", endpoint.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid s3_function_endpoint".into()))?;
        client.check_endpoint(&probe)?;
        Ok(Self {
            endpoint,
            client,
            authority,
            tokio_rt: ArcSwapOption::empty(),
            timeout: DEFAULT_DISPATCH_TIMEOUT,
        })
    }

    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        self.tokio_rt.store(Some(Arc::new(handle)));
    }

    fn build_request(&self, inv: &FunctionInvocation) -> Result<HttpRequest> {
        let authority = self
            .authority
            .get_if_initialized()?
            .ok_or(Error::Unauthorized)?;
        let encoded_arn = uri_encode(inv.function_arn.as_bytes());
        let path = format!("/2015-03-31/functions/{encoded_arn}/invocations");
        let url = format!("{}{}", self.endpoint.origin, path);
        let body = Bytes::from(inv.payload_json.clone());
        let claims = ServiceInvocationClaims {
            service_principal: S3_SERVICE_PRINCIPAL.to_owned(),
            source_arn: inv.source_bucket_arn.clone(),
            source_account: inv.source_namespace.clone(),
        };
        let signed = sign_service_invocation_headers(
            &authority,
            "POST",
            &path,
            "Event",
            &claims,
            &body,
            now_secs(),
        )?;

        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(&self.endpoint.authority)
                .map_err(|e| Error::InvalidArgument(e.to_string().into()))?,
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(X_AMZ_INVOCATION_TYPE),
            HeaderValue::from_static("Event"),
        );
        for (name, val) in signed {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(&val)
                    .map_err(|e| Error::InvalidArgument(e.to_string().into()))?,
            );
        }
        Ok(HttpRequest {
            method: Method::POST,
            url,
            headers,
            body,
            timeout: Some(self.timeout),
            max_response_bytes: Some(MAX_RESPONSE_BYTES),
        })
    }
}

impl FunctionEventInvoker for HttpFunctionEventInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        let req = self.build_request(&invocation)?;
        let handle = self
            .tokio_rt
            .load_full()
            .map(|h| (*h).clone())
            .or_else(|| tokio::runtime::Handle::try_current().ok())
            .ok_or_else(|| {
                Error::Conflict("agent Tokio runtime handle not attached for HTTP dispatch".into())
            })?;
        let resp = handle.block_on(self.client.send_signed(req))?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(Error::Backend(
                format!(
                    "gw-function rejected S3 event invocation with HTTP {}",
                    resp.status.as_u16()
                )
                .into(),
            ))
        }
    }
}
