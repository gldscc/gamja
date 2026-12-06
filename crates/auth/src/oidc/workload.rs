//! Federated Workload OIDC / Kubernetes ServiceAccount issuer configuration and validation.

use contracts::ops::{MAX_WORKLOAD_OIDC_ISSUERS, WorkloadOidcIssuerConfig};
use jsonwebtoken::Algorithm;
use model::{Error, Result};
use std::{collections::HashSet, time::Duration};

use super::{validate_cache_and_origins, validate_issuer_url};

const MAX_WORKLOAD_OIDC_AUDIENCES: usize = 16;

/// Federated Workload OIDC / Kubernetes ServiceAccount issuer configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadOidcConfig {
    pub name: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub allowed_algorithms: Vec<Algorithm>,
    pub jwks_uri_override: Option<String>,
    pub approved_endpoint_origins: Vec<String>,
    pub cache_ttl: Duration,
    pub refresh_cooldown: Duration,
    pub enabled: bool,
}

impl WorkloadOidcConfig {
    /// Default asymmetric JWT signature algorithms accepted for workload OIDC tokens.
    pub fn default_algorithms() -> Vec<Algorithm> {
        vec![Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA]
    }

    /// Build an enabled workload OIDC configuration with default RS256/ES256/EdDSA algorithms.
    pub fn new(name: impl Into<String>, issuer: impl Into<String>, audiences: Vec<String>) -> Self {
        Self {
            name: name.into(),
            issuer: issuer.into(),
            audiences,
            allowed_algorithms: Self::default_algorithms(),
            jwks_uri_override: None,
            approved_endpoint_origins: Vec::new(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(30),
            enabled: true,
        }
    }

    /// Convert back to the canonical `contracts::ops::WorkloadOidcIssuerConfig` DTO.
    pub fn to_contract(&self) -> WorkloadOidcIssuerConfig {
        let Self {
            name,
            issuer,
            audiences,
            allowed_algorithms,
            jwks_uri_override,
            approved_endpoint_origins: _,
            cache_ttl: _,
            refresh_cooldown: _,
            enabled,
        } = self;
        WorkloadOidcIssuerConfig {
            name: name.clone(),
            issuer_url: issuer.clone(),
            audiences: audiences.clone(),
            allowed_algorithms: allowed_algorithms
                .iter()
                .filter_map(|alg| algorithm_name(*alg).map(str::to_owned))
                .collect(),
            jwks_uri_override: jwks_uri_override.clone(),
            enabled: *enabled,
        }
    }

    pub(crate) fn validate(&self, allow_http: bool) -> Result<()> {
        let trimmed_name = self.name.trim();
        if trimmed_name.is_empty()
            || trimmed_name.len() > 64
            || self.name.len() > 128
            || self.name.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer name".into(),
            ));
        }
        validate_issuer_url(&self.issuer, allow_http, "invalid workload OIDC issuer")?;
        if self.audiences.len() > MAX_WORKLOAD_OIDC_AUDIENCES
            || (self.enabled && self.audiences.is_empty())
            || self.audiences.iter().any(|aud| {
                let trimmed = aud.trim();
                trimmed.is_empty()
                    || trimmed != aud
                    || aud.len() > 256
                    || aud.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer audiences".into(),
            ));
        }
        if self.allowed_algorithms.is_empty()
            || self.allowed_algorithms.len() > 6
            || self
                .allowed_algorithms
                .iter()
                .any(|alg| !is_supported_workload_algorithm(*alg))
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC allowed_algorithms".into(),
            ));
        }
        if let Some(uri) = &self.jwks_uri_override {
            let parsed = url::Url::parse(uri).map_err(|_| {
                Error::InvalidArgument("invalid workload OIDC jwks_uri_override".into())
            })?;
            if uri.is_empty()
                || uri.len() > 2048
                || uri.chars().any(|c| c.is_whitespace() || c.is_control())
                || !crate::secure_url(&parsed, allow_http)
                || parsed.username() != ""
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC jwks_uri_override".into(),
                ));
            }
        }
        validate_cache_and_origins(
            self.cache_ttl,
            self.refresh_cooldown,
            &self.approved_endpoint_origins,
            allow_http,
        )
    }

    pub(crate) fn validate_workload_list(configs: &[Self], allow_http: bool) -> Result<()> {
        if configs.len() > MAX_WORKLOAD_OIDC_ISSUERS {
            return Err(Error::InvalidArgument(
                "workload OIDC issuers exceed maximum count".into(),
            ));
        }
        let mut seen_names = HashSet::with_capacity(configs.len());
        let mut seen_issuers = HashSet::with_capacity(configs.len());
        for config in configs {
            config.validate(allow_http)?;
            if !seen_names.insert(config.name.trim().to_lowercase()) {
                return Err(Error::InvalidArgument(
                    "duplicate workload OIDC issuer name".into(),
                ));
            }
            if !seen_issuers.insert(config.issuer.trim().to_owned()) {
                return Err(Error::InvalidArgument(
                    "duplicate workload OIDC issuer URL".into(),
                ));
            }
        }
        Ok(())
    }
}

impl TryFrom<&WorkloadOidcIssuerConfig> for WorkloadOidcConfig {
    type Error = Error;

    fn try_from(value: &WorkloadOidcIssuerConfig) -> Result<Self> {
        let norm = value.normalized();
        let allowed_algorithms = if norm.allowed_algorithms.is_empty() {
            Self::default_algorithms()
        } else {
            let mut algs = Vec::with_capacity(norm.allowed_algorithms.len().min(6));
            for raw in &norm.allowed_algorithms {
                let alg = parse_workload_algorithm(raw)?;
                if !algs.contains(&alg) {
                    algs.push(alg);
                }
            }
            algs
        };
        Ok(Self {
            name: norm.name,
            issuer: norm.issuer_url,
            audiences: norm.audiences,
            allowed_algorithms,
            jwks_uri_override: norm.jwks_uri_override,
            approved_endpoint_origins: Vec::new(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(30),
            enabled: norm.enabled,
        })
    }
}

fn parse_workload_algorithm(raw: &str) -> Result<Algorithm> {
    match raw {
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "EdDSA" => Ok(Algorithm::EdDSA),
        _ => Err(Error::InvalidArgument(
            "unsupported workload OIDC algorithm".into(),
        )),
    }
}

fn is_supported_workload_algorithm(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

pub(crate) fn algorithm_name(alg: Algorithm) -> Option<&'static str> {
    match alg {
        Algorithm::RS256 => Some("RS256"),
        Algorithm::RS384 => Some("RS384"),
        Algorithm::RS512 => Some("RS512"),
        Algorithm::ES256 => Some("ES256"),
        Algorithm::ES384 => Some("ES384"),
        Algorithm::EdDSA => Some("EdDSA"),
        _ => None,
    }
}
