//! Canonical `_gamja.idp.oidc` platform-table store for federated Workload OIDC issuers.
//!
//! Single Source of Truth shared by Console `/console/api/admin/auth/config`,
//! `gamja-id` STS `AssumeRoleWithWebIdentity`, and `auth::Authority` JWT verification.

use super::validate_issuer_url;
use arc_swap::ArcSwapOption;
use contracts::{
    ops::{
        MAX_WORKLOAD_OIDC_ALGORITHMS, MAX_WORKLOAD_OIDC_ISSUERS, WorkloadOidcAlgorithm,
        WorkloadOidcIssuerConfig, validate_workload_oidc_issuers,
    },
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

/// Default asymmetric JWT signature algorithms accepted for workload OIDC tokens.
pub(crate) fn default_workload_algorithms() -> Vec<Algorithm> {
    vec![Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA]
}

fn workload_algorithm_to_jwt(alg: WorkloadOidcAlgorithm) -> Algorithm {
    match alg {
        WorkloadOidcAlgorithm::RS256 => Algorithm::RS256,
        WorkloadOidcAlgorithm::RS384 => Algorithm::RS384,
        WorkloadOidcAlgorithm::RS512 => Algorithm::RS512,
        WorkloadOidcAlgorithm::ES256 => Algorithm::ES256,
        WorkloadOidcAlgorithm::ES384 => Algorithm::ES384,
        WorkloadOidcAlgorithm::EdDSA => Algorithm::EdDSA,
    }
}

fn jwt_to_workload_algorithm(alg: Algorithm) -> Option<WorkloadOidcAlgorithm> {
    match alg {
        Algorithm::RS256 => Some(WorkloadOidcAlgorithm::RS256),
        Algorithm::RS384 => Some(WorkloadOidcAlgorithm::RS384),
        Algorithm::RS512 => Some(WorkloadOidcAlgorithm::RS512),
        Algorithm::ES256 => Some(WorkloadOidcAlgorithm::ES256),
        Algorithm::ES384 => Some(WorkloadOidcAlgorithm::ES384),
        Algorithm::EdDSA => Some(WorkloadOidcAlgorithm::EdDSA),
        _ => None,
    }
}

pub(crate) fn parse_workload_algorithm(raw: &str) -> Result<Algorithm> {
    Ok(workload_algorithm_to_jwt(WorkloadOidcAlgorithm::parse(
        raw,
    )?))
}

pub(crate) fn parse_workload_algorithms(raw: &[String]) -> Result<Vec<Algorithm>> {
    if raw.is_empty() {
        return Ok(default_workload_algorithms());
    }
    if raw.len() > MAX_WORKLOAD_OIDC_ALGORITHMS {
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
    jwt_to_workload_algorithm(alg).map(WorkloadOidcAlgorithm::as_str)
}

/// Validate and normalize a list of [`WorkloadOidcIssuerConfig`] entries against transport security rules.
pub fn validate_workload_issuer_list(
    issuers: &[WorkloadOidcIssuerConfig],
    allow_http: bool,
) -> Result<Vec<WorkloadOidcIssuerConfig>> {
    let normalized = validate_workload_oidc_issuers(issuers)?;
    for norm in &normalized {
        validate_issuer_url(&norm.issuer_url, allow_http, "invalid workload OIDC issuer")?;
        if let Some(uri) = &norm.jwks_uri_override {
            let parsed = url::Url::parse(uri).map_err(|_| {
                Error::InvalidArgument("invalid workload OIDC jwks_uri_override".into())
            })?;
            if !crate::secure_url(&parsed, allow_http)
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC jwks_uri_override".into(),
                ));
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_issuer(name: &str, url: &str) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            name: name.into(),
            issuer_url: url.into(),
            audiences: vec!["  sts.gamja.internal  ".into()],
            allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
            jwks_uri_override: Some("   ".into()),
            enabled: true,
        }
    }

    #[test]
    fn workload_oidc_validators_are_equivalent_and_enforce_canonical_algorithm_cap() {
        let input = vec![sample_issuer(
            "  github-actions  ",
            "  https://token.actions.githubusercontent.com  ",
        )];
        let from_contracts = validate_workload_oidc_issuers(&input).expect("contracts valid");
        let from_auth = validate_workload_issuer_list(&input, false).expect("auth valid");
        assert_eq!(from_contracts, from_auth);
        assert_eq!(from_auth[0].name, "github-actions");
        assert_eq!(
            from_auth[0].issuer_url,
            "https://token.actions.githubusercontent.com"
        );
        assert_eq!(from_auth[0].audiences, vec!["sts.gamja.internal"]);
        assert_eq!(from_auth[0].jwks_uri_override, None);

        // Exact canonical allowlist passes; every variant converts cleanly to a JWT algorithm and
        // round-trips back to its canonical wire name; 7 entries fail identically in both layers.
        let mut max_algs = sample_issuer("all-algs", "https://issuer.example.com");
        max_algs.allowed_algorithms = WorkloadOidcAlgorithm::ALL
            .iter()
            .map(|alg| alg.as_str().to_owned())
            .collect();
        assert_eq!(
            max_algs.allowed_algorithms.len(),
            MAX_WORKLOAD_OIDC_ALGORITHMS
        );
        assert!(validate_workload_oidc_issuers(std::slice::from_ref(&max_algs)).is_ok());
        assert!(validate_workload_issuer_list(std::slice::from_ref(&max_algs), false).is_ok());

        let parsed = parse_workload_algorithms(&max_algs.allowed_algorithms)
            .expect("all canonical workload OIDC algorithms must convert to JWT algorithms");
        assert_eq!(parsed.len(), WorkloadOidcAlgorithm::ALL.len());
        for (canonical, jwt_alg) in WorkloadOidcAlgorithm::ALL.iter().zip(parsed.iter()) {
            assert_eq!(
                parse_workload_algorithm(canonical.as_str()).unwrap(),
                *jwt_alg
            );
            assert_eq!(algorithm_name(*jwt_alg), Some(canonical.as_str()));
        }
        assert_eq!(algorithm_name(Algorithm::HS256), None);

        let mut too_many = max_algs;
        too_many.allowed_algorithms.push("RS256".into());
        assert!(validate_workload_oidc_issuers(std::slice::from_ref(&too_many)).is_err());
        assert!(validate_workload_issuer_list(std::slice::from_ref(&too_many), false).is_err());
        assert!(parse_workload_algorithms(&too_many.allowed_algorithms).is_err());

        // Duplicate issuer name (case-insensitive after trim) fails identically in both layers.
        let dup_names = vec![
            sample_issuer("Prod", "https://a.example.com"),
            sample_issuer("  prod ", "https://b.example.com"),
        ];
        assert!(validate_workload_oidc_issuers(&dup_names).is_err());
        assert!(validate_workload_issuer_list(&dup_names, false).is_err());
    }
}
