//! Primary interactive OIDC (authorization code + PKCE) provider configuration and validation.

use jsonwebtoken::Algorithm;
use model::{Error, Result};
use std::time::Duration;
use zeroize::Zeroizing;

use super::{validate_cache_and_origins, validate_issuer_url};

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub client_secret_post: bool,
    pub scopes: Vec<String>,
    pub allowed_algorithms: Vec<Algorithm>,
    pub approved_endpoint_origins: Vec<String>,
    pub cache_ttl: Duration,
    pub refresh_cooldown: Duration,
}

impl OidcConfig {
    pub fn new(issuer: &str, client_id: &str) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: None,
            client_secret_post: false,
            scopes: vec!["openid".into()],
            allowed_algorithms: vec![Algorithm::RS256],
            approved_endpoint_origins: Vec::new(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(30),
        }
    }

    pub(crate) fn validate(&self, allow_http: bool) -> Result<()> {
        validate_issuer_url(&self.issuer, allow_http, "invalid OIDC issuer")?;
        contracts::ssrf::validate_external_url(&self.issuer, allow_http)
            .map_err(|_| Error::InvalidArgument("invalid OIDC issuer".into()))?;
        if self.client_id.is_empty()
            || self.client_id.len() > 256
            || self.client_secret.as_ref().is_some_and(|s| s.len() > 1024)
            || self.scopes.is_empty()
            || self.scopes.len() > 16
            || !self.scopes.iter().any(|s| s == "openid")
            || self
                .scopes
                .iter()
                .any(|s| s.is_empty() || s.len() > 64 || s.chars().any(char::is_whitespace))
            || self.allowed_algorithms.is_empty()
            || self.allowed_algorithms.len() > 3
            || self
                .allowed_algorithms
                .iter()
                .any(|a| !matches!(a, Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA))
        {
            return Err(Error::InvalidArgument(
                "invalid OIDC limits or algorithm allowlist".into(),
            ));
        }
        validate_cache_and_origins(
            self.cache_ttl,
            self.refresh_cooldown,
            &self.approved_endpoint_origins,
            allow_http,
        )
    }
}

pub(crate) fn parse_oidc_algorithm(raw: &str) -> Result<Algorithm> {
    match raw {
        "RS256" => Ok(Algorithm::RS256),
        "ES256" => Ok(Algorithm::ES256),
        "EdDSA" => Ok(Algorithm::EdDSA),
        _ => Err(Error::InvalidArgument("unsupported OIDC algorithm".into())),
    }
}
