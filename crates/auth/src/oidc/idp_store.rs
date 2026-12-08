//! Canonical `_gamja.idp.oidc` platform-table store for federated Workload OIDC issuers.
//!
//! Single Source of Truth shared by Console `/console/api/admin/auth/config`,
//! `gamja-id` STS `AssumeRoleWithWebIdentity`, and `auth::Authority` JWT verification.

use super::validate_issuer_url;
use arc_swap::ArcSwapOption;
use contracts::{
    ops::{MAX_WORKLOAD_OIDC_ISSUERS, WorkloadOidcIssuerConfig},
    table::{
        AttributeValue, DeleteItemReq, EnsurePlatformTableSpec, KeyCondition, KeyScalar,
        MAX_PLATFORM_ITEM_BYTES, PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableKey,
        platform_specs::idp_oidc_spec,
    },
};
use jsonwebtoken::Algorithm;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

pub(crate) const PK_WORKLOAD_OIDC: &str = "WORKLOAD_OIDC";
pub(crate) const WORKLOAD_OIDC_CACHE_TTL: Duration = Duration::from_secs(300);
pub(crate) const WORKLOAD_OIDC_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_WORKLOAD_OIDC_AUDIENCES: usize = 16;

/// Default asymmetric JWT signature algorithms accepted for workload OIDC tokens.
pub(crate) fn default_workload_algorithms() -> Vec<Algorithm> {
    vec![Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA]
}

pub(crate) fn parse_workload_algorithm(raw: &str) -> Result<Algorithm> {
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

pub(crate) fn parse_workload_algorithms(raw: &[String]) -> Result<Vec<Algorithm>> {
    if raw.is_empty() {
        return Ok(default_workload_algorithms());
    }
    if raw.len() > 6 {
        return Err(Error::InvalidArgument(
            "invalid workload OIDC allowed_algorithms".into(),
        ));
    }
    let mut algs = Vec::with_capacity(raw.len());
    for name in raw {
        let alg = parse_workload_algorithm(name)?;
        if !algs.contains(&alg) {
            algs.push(alg);
        }
    }
    Ok(algs)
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

/// Validate and normalize a list of [`WorkloadOidcIssuerConfig`] entries against transport security rules.
pub fn validate_workload_issuer_list(
    issuers: &[WorkloadOidcIssuerConfig],
    allow_http: bool,
) -> Result<Vec<WorkloadOidcIssuerConfig>> {
    if issuers.len() > MAX_WORKLOAD_OIDC_ISSUERS {
        return Err(Error::InvalidArgument(
            "workload OIDC issuers exceed maximum count".into(),
        ));
    }
    let mut seen_names = HashSet::with_capacity(issuers.len());
    let mut seen_issuers = HashSet::with_capacity(issuers.len());
    let mut normalized = Vec::with_capacity(issuers.len());

    for raw in issuers {
        if raw.name.len() > 128 || raw.name.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer name".into(),
            ));
        }
        let norm = raw.normalized();
        if norm.name.is_empty() || norm.name.len() > 64 {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer name".into(),
            ));
        }
        validate_issuer_url(&norm.issuer_url, allow_http, "invalid workload OIDC issuer")?;
        if norm.audiences.len() > MAX_WORKLOAD_OIDC_AUDIENCES
            || (norm.enabled && norm.audiences.is_empty())
            || norm
                .audiences
                .iter()
                .any(|aud| aud.is_empty() || aud.len() > 256 || aud.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer audiences".into(),
            ));
        }
        let _ = parse_workload_algorithms(&norm.allowed_algorithms)?;
        if let Some(uri) = &norm.jwks_uri_override {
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
        if !seen_names.insert(norm.name.to_lowercase()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer name".into(),
            ));
        }
        if !seen_issuers.insert(norm.issuer_url.clone()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer URL".into(),
            ));
        }
        normalized.push(norm);
    }
    Ok(normalized)
}

/// Platform-table backed store for `_gamja.idp.oidc` with wait-free `ArcSwapOption` read cache.
pub(crate) struct IdpOidcStore {
    client: PlatformTableClient,
    spec: EnsurePlatformTableSpec,
    cache: ArcSwapOption<Vec<WorkloadOidcIssuerConfig>>,
}

impl IdpOidcStore {
    pub(crate) fn new(client: PlatformTableClient) -> Self {
        Self {
            client,
            spec: idp_oidc_spec(),
            cache: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn invalidate(&self) {
        self.cache.store(None);
    }

    pub(crate) fn cached_or_load(&self) -> Result<Arc<Vec<WorkloadOidcIssuerConfig>>> {
        if let Some(cached) = self.cache.load_full() {
            return Ok(cached);
        }
        let fresh = Arc::new(self.load_from_table()?);
        self.cache.store(Some(Arc::clone(&fresh)));
        Ok(fresh)
    }

    pub(crate) fn load_from_table(&self) -> Result<Vec<WorkloadOidcIssuerConfig>> {
        let Some(table_id) = self.client.ensure_or_resolve(&self.spec)? else {
            return Ok(Vec::new());
        };
        let items = self.query_raw_items(table_id)?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(AttributeValue::S(raw)) = item.get("payload") else {
                return Err(Error::corruption(
                    "missing string payload in _gamja.idp.oidc item",
                ));
            };
            let cfg: WorkloadOidcIssuerConfig = serde_json::from_str(raw)
                .map_err(|_| Error::corruption("corrupt JSON payload in _gamja.idp.oidc item"))?;
            out.push(cfg);
        }
        Ok(out)
    }

    pub(crate) fn replace_all(
        &self,
        issuers: &[WorkloadOidcIssuerConfig],
        allow_http: bool,
    ) -> Result<Vec<WorkloadOidcIssuerConfig>> {
        let normalized = validate_workload_issuer_list(issuers, allow_http)?;
        let table_id = self.client.ensure_table(&self.spec)?;
        let existing_items = self.query_raw_items(table_id)?;
        let mut existing_sks = HashSet::with_capacity(existing_items.len());
        for item in existing_items {
            if let Some(AttributeValue::S(sk)) = item.get("sk") {
                existing_sks.insert(sk.clone());
            }
        }

        let mut desired_sks = HashSet::with_capacity(normalized.len());
        for (idx, cfg) in normalized.iter().enumerate() {
            let sk = format!("{idx:02}#{}", cfg.name.to_lowercase());
            desired_sks.insert(sk.clone());
            let json = serde_json::to_string(cfg).map_err(Error::backend)?;
            let item = BTreeMap::from([
                (
                    "pk".to_owned(),
                    AttributeValue::S(PK_WORKLOAD_OIDC.to_owned()),
                ),
                ("sk".to_owned(), AttributeValue::S(sk)),
                ("payload".to_owned(), AttributeValue::S(json)),
            ]);
            let req = PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            };
            req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
            self.client.tables().put_item(&req)?;
        }

        for old_sk in existing_sks {
            if !desired_sks.contains(&old_sk) {
                self.client.tables().delete_item(&DeleteItemReq {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(PK_WORKLOAD_OIDC.to_owned()),
                        sk: Some(KeyScalar::String(old_sk)),
                    },
                    condition: None,
                    return_values: ReturnValues::None,
                })?;
            }
        }

        self.cache.store(Some(Arc::new(normalized.clone())));
        Ok(normalized)
    }

    pub(crate) fn seed_if_empty(
        &self,
        issuers: &[WorkloadOidcIssuerConfig],
        allow_http: bool,
    ) -> Result<()> {
        if issuers.is_empty() {
            return Ok(());
        }
        let existing = self.load_from_table()?;
        if existing.is_empty() {
            let _ = self.replace_all(issuers, allow_http)?;
        } else {
            self.cache.store(Some(Arc::new(existing)));
        }
        Ok(())
    }

    fn query_raw_items(
        &self,
        table_id: contracts::table::TableId,
    ) -> Result<Vec<contracts::table::Item>> {
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":pk".to_owned(),
                    AttributeValue::S(PK_WORKLOAD_OIDC.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: (MAX_WORKLOAD_OIDC_ISSUERS * 2).max(32),
            exclusive_start_key: None,
        })?;
        Ok(resp.items)
    }
}
