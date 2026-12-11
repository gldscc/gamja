//! Per-namespace Kubernetes TokenRequest + Gamja STS Web-Identity credentials.
//!
//! There is no operator-wide Gamja role. Each namespace's permissions are bounded by
//! the IAM role trust condition `gamja:sub = system:serviceaccount:<ns>:gamja-stack`.

use contracts::SecretString;
use k8s_openapi::api::{
    authentication::v1::{TokenRequest, TokenRequestSpec},
    core::v1::ServiceAccount,
};
use kube::{Api, Client, api::PostParams};
use model::time::{Clock, SystemClock};
use parking_lot::Mutex;
use std::{collections::BTreeMap, fmt, sync::Arc};
use transport::{
    http_client::HttpClient,
    public_client::{
        AwsErrorCode, PublicApiError,
        credentials::{
            CachingProvider, CredentialError, CredentialProvider, Credentials, TokenCallback,
            TokenSource, WebIdentityProvider,
        },
    },
};

/// ServiceAccount name minted per tenant namespace for `TokenRequest`.
pub const OPERATOR_SERVICE_ACCOUNT: &str = "gamja-stack";
/// Short-lived projected token expiry (15 minutes).
pub const TOKEN_EXPIRATION_SECONDS: i64 = 900;
/// Idle eviction threshold for cached per-`(namespace, role_arn)` providers (1 hour).
pub const IDLE_EVICTION_SECS: u64 = 3600;

const MAX_CACHED_PROVIDERS: usize = 1024;

/// Typed identity acquisition failures mapped to `Degraded` conditions by downstream reconcilers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    MissingServiceAccount {
        namespace: String,
        service_account: String,
    },
    NamespaceNotEnrolled {
        namespace: String,
    },
    TokenRequestFailed {
        namespace: String,
        message: String,
    },
    Denied {
        namespace: String,
        role_arn: String,
        detail: String,
    },
    StsError {
        namespace: String,
        role_arn: String,
        detail: String,
    },
    InvalidConfig(&'static str),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingServiceAccount {
                namespace,
                service_account,
            } => write!(
                f,
                "service account {service_account:?} not found in namespace {namespace:?}"
            ),
            Self::NamespaceNotEnrolled { namespace } => write!(
                f,
                "namespace {namespace:?} is not enrolled for gamja-operator TokenRequest RBAC"
            ),
            Self::TokenRequestFailed { namespace, message } => {
                write!(
                    f,
                    "TokenRequest failed in namespace {namespace:?}: {message}"
                )
            }
            Self::Denied {
                namespace,
                role_arn,
                detail,
            } => write!(
                f,
                "STS denied web-identity exchange for namespace {namespace:?} role {role_arn:?}: {detail}"
            ),
            Self::StsError {
                namespace,
                role_arn,
                detail,
            } => write!(
                f,
                "STS error for namespace {namespace:?} role {role_arn:?}: {detail}"
            ),
            Self::InvalidConfig(msg) => write!(f, "invalid identity configuration: {msg}"),
        }
    }
}

impl std::error::Error for IdentityError {}

type LastTokenError = Arc<Mutex<Option<IdentityError>>>;

struct CachedEntry {
    provider: Arc<CachingProvider>,
    last_token_error: LastTokenError,
    last_used_secs: u64,
}

/// Per-namespace credential factory and bounded 1-hour idle-evicting cache.
pub struct NamespaceCredentials {
    kube_client: Client,
    http_client: HttpClient,
    gamja_endpoint: String,
    sts_audience: String,
    clock: Arc<dyn Clock>,
    cache: Mutex<BTreeMap<(String, String), CachedEntry>>,
}

impl NamespaceCredentials {
    pub fn new(
        kube_client: Client,
        http_client: HttpClient,
        gamja_endpoint: impl Into<String>,
        sts_audience: impl Into<String>,
    ) -> Self {
        Self::with_clock(
            kube_client,
            http_client,
            gamja_endpoint,
            sts_audience,
            Arc::new(SystemClock),
        )
    }

    pub fn with_clock(
        kube_client: Client,
        http_client: HttpClient,
        gamja_endpoint: impl Into<String>,
        sts_audience: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            kube_client,
            http_client,
            gamja_endpoint: gamja_endpoint.into(),
            sts_audience: sts_audience.into(),
            clock,
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    /// Return (or build and cache) a [`CachingProvider`] scoped to `(ns, role_arn)`.
    pub fn for_namespace(
        &self,
        ns: &str,
        role_arn: &str,
    ) -> Result<Arc<CachingProvider>, IdentityError> {
        let (provider, _) = self.entry_for_namespace(ns, role_arn)?;
        Ok(provider)
    }

    /// Resolve session credentials for `(ns, role_arn)`, mapping missing SA, RBAC, and STS
    /// trust denials into typed [`IdentityError`] values.
    pub async fn credentials_for(
        &self,
        ns: &str,
        role_arn: &str,
    ) -> Result<Credentials, IdentityError> {
        let (provider, last_token_error) = self.entry_for_namespace(ns, role_arn)?;
        provider.credentials().await.map_err(|err| {
            let token_err = last_token_error.lock().take();
            classify_credential_error(ns, role_arn, err, token_err)
        })
    }

    /// Evict cached providers that have been idle for at least [`IDLE_EVICTION_SECS`] (1 hour).
    pub fn evict_idle(&self) -> usize {
        let now = self.clock.now_secs();
        let mut cache = self.cache.lock();
        evict_idle_locked(&mut cache, now)
    }

    /// Current number of cached `(namespace, role_arn)` providers.
    pub fn cached_len(&self) -> usize {
        self.cache.lock().len()
    }

    fn entry_for_namespace(
        &self,
        ns: &str,
        role_arn: &str,
    ) -> Result<(Arc<CachingProvider>, LastTokenError), IdentityError> {
        let ns = ns.trim();
        let role_arn = role_arn.trim();
        if ns.is_empty() {
            return Err(IdentityError::InvalidConfig("namespace must not be empty"));
        }
        if role_arn.is_empty() {
            return Err(IdentityError::InvalidConfig("role_arn must not be empty"));
        }

        let now = self.clock.now_secs();
        let key = (ns.to_owned(), role_arn.to_owned());
        let mut cache = self.cache.lock();
        evict_idle_locked(&mut cache, now);

        if let Some(entry) = cache.get_mut(&key) {
            entry.last_used_secs = now;
            return Ok((entry.provider.clone(), entry.last_token_error.clone()));
        }

        let last_token_error = Arc::new(Mutex::new(None));
        let callback = build_token_callback(
            self.kube_client.clone(),
            ns.to_owned(),
            self.sts_audience.clone(),
            last_token_error.clone(),
        );
        let session_name = sanitize_session_name(ns);
        let web_identity = WebIdentityProvider::new(
            self.http_client.clone(),
            &self.gamja_endpoint,
            TokenSource::Callback(callback),
            role_arn,
            session_name,
        )
        .map_err(|err| match err {
            CredentialError::Configuration(msg) => IdentityError::InvalidConfig(msg),
            other => IdentityError::StsError {
                namespace: ns.to_owned(),
                role_arn: role_arn.to_owned(),
                detail: other.to_string(),
            },
        })?;
        let provider = Arc::new(CachingProvider::with_clock(
            Arc::new(web_identity),
            self.clock.clone(),
        ));

        if cache.len() >= MAX_CACHED_PROVIDERS
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_secs)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
        cache.insert(
            key,
            CachedEntry {
                provider: provider.clone(),
                last_token_error: last_token_error.clone(),
                last_used_secs: now,
            },
        );
        Ok((provider, last_token_error))
    }
}

fn evict_idle_locked(cache: &mut BTreeMap<(String, String), CachedEntry>, now_secs: u64) -> usize {
    let before = cache.len();
    cache.retain(|_, entry| now_secs.saturating_sub(entry.last_used_secs) < IDLE_EVICTION_SECS);
    before.saturating_sub(cache.len())
}

fn build_token_callback(
    kube_client: Client,
    namespace: String,
    audience: String,
    last_token_error: Arc<Mutex<Option<IdentityError>>>,
) -> TokenCallback {
    Arc::new(move || {
        let client = kube_client.clone();
        let ns = namespace.clone();
        let aud = audience.clone();
        let last_err = last_token_error.clone();
        Box::pin(async move {
            match request_service_account_token(client, &ns, &aud).await {
                Ok(token) => {
                    *last_err.lock() = None;
                    Ok(token)
                }
                Err(identity_err) => {
                    *last_err.lock() = Some(identity_err);
                    Err(CredentialError::TokenUnavailable)
                }
            }
        })
    })
}

async fn request_service_account_token(
    client: Client,
    namespace: &str,
    audience: &str,
) -> Result<SecretString, IdentityError> {
    let sa_api: Api<ServiceAccount> = Api::namespaced(client, namespace);
    let token_req = TokenRequest {
        spec: TokenRequestSpec {
            audiences: vec![audience.to_owned()],
            expiration_seconds: Some(TOKEN_EXPIRATION_SECONDS),
            bound_object_ref: None,
        },
        ..TokenRequest::default()
    };
    let response: TokenRequest = sa_api
        .create_subresource(
            "token",
            OPERATOR_SERVICE_ACCOUNT,
            &PostParams::default(),
            &token_req,
        )
        .await
        .map_err(|err| map_kube_token_error(namespace, err))?;
    let token = response
        .status
        .map(|status| status.token)
        .filter(|tok| !tok.trim().is_empty())
        .ok_or_else(|| IdentityError::TokenRequestFailed {
            namespace: namespace.to_owned(),
            message: "Kubernetes TokenRequest response contained an empty token".to_owned(),
        })?;
    Ok(SecretString::new(token))
}

fn map_kube_token_error(namespace: &str, err: kube::Error) -> IdentityError {
    match err {
        kube::Error::Api(resp) if resp.code == 404 => IdentityError::MissingServiceAccount {
            namespace: namespace.to_owned(),
            service_account: OPERATOR_SERVICE_ACCOUNT.to_owned(),
        },
        kube::Error::Api(resp) if resp.code == 403 => IdentityError::NamespaceNotEnrolled {
            namespace: namespace.to_owned(),
        },
        other => IdentityError::TokenRequestFailed {
            namespace: namespace.to_owned(),
            message: other.to_string(),
        },
    }
}

fn classify_credential_error(
    ns: &str,
    role_arn: &str,
    err: CredentialError,
    token_err: Option<IdentityError>,
) -> IdentityError {
    match err {
        CredentialError::TokenUnavailable => {
            token_err.unwrap_or_else(|| IdentityError::TokenRequestFailed {
                namespace: ns.to_owned(),
                message: "web identity token unavailable".to_owned(),
            })
        }
        CredentialError::Configuration(msg) => IdentityError::InvalidConfig(msg),
        CredentialError::Sts(PublicApiError::Response { status, code })
            if status.as_u16() == 401
                || status.as_u16() == 403
                || matches!(
                    code,
                    AwsErrorCode::AccessDenied
                        | AwsErrorCode::InvalidIdentityToken
                        | AwsErrorCode::ExpiredToken
                ) =>
        {
            IdentityError::Denied {
                namespace: ns.to_owned(),
                role_arn: role_arn.to_owned(),
                detail: format!("HTTP {} ({code:?})", status.as_u16()),
            }
        }
        other => IdentityError::StsError {
            namespace: ns.to_owned(),
            role_arn: role_arn.to_owned(),
            detail: other.to_string(),
        },
    }
}

fn sanitize_session_name(ns: &str) -> String {
    let mut out = String::from("gamja-operator-");
    for ch in ns.chars().take(48) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '=' | ',' | '.' | '@' | '-') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}
