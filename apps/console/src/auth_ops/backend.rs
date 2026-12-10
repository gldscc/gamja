//! External Auth persistence strategies (`ControllerAuthConfigBackend`,
//! `UnavailableAuthConfigBackend`) and bounded live secret cache (`AuthSecretCache`).

use crate::shared::{controller_unavailable, proxy_transport::ProxyTransport};
use contracts::ops::ExternalAuthRuntimeConfig;
#[cfg(feature = "admin")]
use contracts::ops::{ControllerExternalAuthUpsertReq, ExternalAuthConfig, ScimRotateTokenResp};
use model::{Result, cache::ShardedCache};
use std::{future::Future, pin::Pin};
use transport::ControllerClient;
use zeroize::Zeroizing;

pub type AuthConfigFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Domain port abstracting Controller Raft persistence vs fail-closed unavailable backend.
pub trait AuthConfigBackend: Send + Sync {
    #[cfg(feature = "admin")]
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig>;
    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig>;
    #[cfg(feature = "admin")]
    fn upsert_config(
        &self,
        req: ControllerExternalAuthUpsertReq,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig>;
    #[cfg(feature = "admin")]
    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp>;
}

/// Controller-backed External Auth persistence strategy.
pub struct ControllerAuthConfigBackend {
    controller: ControllerClient,
}

impl ControllerAuthConfigBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }
}

impl AuthConfigBackend for ControllerAuthConfigBackend {
    #[cfg(feature = "admin")]
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("auth config worker failed", move || {
                ctrl.get_external_auth()
            })
            .await
        })
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("auth runtime config worker failed", move || {
                ctrl.get_external_auth_runtime()
            })
            .await
        })
    }

    #[cfg(feature = "admin")]
    fn upsert_config(
        &self,
        req: ControllerExternalAuthUpsertReq,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("auth upsert worker failed", move || {
                ctrl.upsert_external_auth(&req)
            })
            .await
        })
    }

    #[cfg(feature = "admin")]
    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("scim rotate worker failed", move || {
                ctrl.rotate_scim_token()
            })
            .await
        })
    }
}

/// Fail-closed External Auth backend used when no cluster controller is configured.
#[derive(Default)]
pub struct UnavailableAuthConfigBackend;

impl AuthConfigBackend for UnavailableAuthConfigBackend {
    #[cfg(feature = "admin")]
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    #[cfg(feature = "admin")]
    fn upsert_config(
        &self,
        _req: ControllerExternalAuthUpsertReq,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    #[cfg(feature = "admin")]
    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        Box::pin(async { Err(controller_unavailable()) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AuthSecretKey {
    OidcClientSecret,
    ScimBearerToken,
}

/// Bounded read-concurrent cache for live external-auth secrets, backed by
/// [`model::cache::ShardedCache`].
pub(super) struct AuthSecretCache {
    cache: ShardedCache<AuthSecretKey, Zeroizing<String>>,
}

impl AuthSecretCache {
    pub(super) fn new(
        oidc_secret: Option<Zeroizing<String>>,
        scim_token: Option<Zeroizing<String>>,
    ) -> Self {
        let this = Self {
            cache: ShardedCache::new(2),
        };
        this.set_oidc_secret(oidc_secret);
        this.set_scim_token(scim_token);
        this
    }

    #[cfg(feature = "admin")]
    pub(super) fn oidc_secret(&self) -> Option<Zeroizing<String>> {
        self.cache.get(&AuthSecretKey::OidcClientSecret)
    }

    #[cfg(feature = "admin")]
    pub(super) fn scim_token(&self) -> Option<Zeroizing<String>> {
        self.cache.get(&AuthSecretKey::ScimBearerToken)
    }

    pub(super) fn set_oidc_secret(&self, secret: Option<Zeroizing<String>>) {
        match secret {
            Some(val) => {
                self.cache.insert(AuthSecretKey::OidcClientSecret, val);
            }
            None => {
                self.cache.remove(&AuthSecretKey::OidcClientSecret);
            }
        }
    }

    pub(super) fn set_scim_token(&self, token: Option<Zeroizing<String>>) {
        match token {
            Some(val) => {
                self.cache.insert(AuthSecretKey::ScimBearerToken, val);
            }
            None => {
                self.cache.remove(&AuthSecretKey::ScimBearerToken);
            }
        }
    }
}
