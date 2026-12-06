//! Local temporary credentials issued after external JWT or SigV4 STS verification.

pub mod assume;
mod cache;
mod token;
mod trust;
pub mod user;

pub(crate) use cache::{CachedServiceAccountInput, CachedSigningSession, StsSessionCache};
pub(crate) use token::key;
pub(super) use token::{Issued, validate_session_name};
pub use token::{SigningCredential, SigningSession, TemporaryCredentials};
pub use user::{IssueUserStsRequest, UserStsCredentials, UserStsScope};

use crate::{
    Authority,
    authz::{DEFAULT_SESSION_SECS, MAX_SESSION_SECS, MIN_SESSION_SECS, RoleRecord},
    policy::{Mapping, Policy},
    records,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::authz::{
    AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind, format_assumed_role_user_arn,
};
use model::{Error, Result};
use std::sync::Arc;
#[cfg(test)]
use std::time::Instant;

pub(super) const DEFAULT_ACCOUNT_ID: &str = "000000000000";
const PLACEHOLDER_EMPTY_POLICY_JSON: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::__authz_managed__/none"}]}"#;

/// Input parameters for [`Authority::assume_web_identity_params`].
#[derive(Clone, Copy, Debug, Default)]
pub struct AssumeWebIdentityParams<'a> {
    pub token: &'a str,
    pub role_arn: &'a str,
    pub session_name: &'a str,
    pub duration_seconds: Option<u64>,
    pub session_policy_json: Option<&'a str>,
    pub tags: &'a [(String, String)],
    pub transitive_tag_keys: &'a [String],
    pub source_identity: Option<&'a str>,
}

type LoadedSigningSession = (Issued, Policy, Option<Policy>);

enum StoredStsResolution {
    Legacy(LoadedSigningSession),
    NeedsAuthz(Issued),
}

fn resolve_stored_sts_session<B: AsRef<[u8]>>(
    lookup: &dyn Fn(&str) -> Result<Option<B>>,
    key: &str,
) -> Result<Option<StoredStsResolution>> {
    let Some(raw) = lookup(key)? else {
        return Ok(None);
    };
    let issued: Issued = records::decode(raw.as_ref())?;
    drop(raw);
    issued
        .identity
        .validate()
        .map_err(|_| Error::Corruption("invalid stored STS identity".into()))?;
    if issued.revoked || issued.expires <= crate::now()? {
        return Ok(None);
    }
    if !crate::policy::valid_role(&issued.role_arn) {
        return Err(Error::Unauthorized);
    }
    let policy = if let Some(inline_json) = issued.inline_policy_json.as_deref() {
        if issued.identity.provider == crate::identity::IdentityProvider::Local {
            let Some(admin_raw) = lookup("auth/v1/admin")? else {
                return Ok(None);
            };
            let admin: crate::local::Admin = records::decode(admin_raw.as_ref())?;
            if admin.disabled {
                return Ok(None);
            }
        }
        Policy::parse(inline_json)
            .map_err(|_| Error::Corruption("invalid stored STS inline policy".into()))?
    } else {
        let Some(raw) = lookup(&crate::session::mapping_key(&issued.role_arn))? else {
            return Ok(Some(StoredStsResolution::NeedsAuthz(issued)));
        };
        let mapping: Mapping = records::decode(raw.as_ref())?;
        let policy = mapping
            .validated_policy()
            .map_err(|_| Error::Corruption("invalid stored permission mapping".into()))?;
        if mapping.role_arn != issued.role_arn {
            return Err(Error::Corruption("permission mapping key mismatch".into()));
        }
        if !issued.authorized_by_mapping(&mapping) {
            return Ok(None);
        }
        policy
    };
    let session_policy = issued
        .session_policy_json
        .as_deref()
        .map(Policy::parse_session_policy)
        .transpose()
        .map_err(|_| Error::Corruption("invalid stored STS session policy".into()))?;
    Ok(Some(StoredStsResolution::Legacy((
        issued,
        policy,
        session_policy,
    ))))
}

impl Authority {
    pub async fn assume_role_with_web_identity(
        &self,
        token: &str,
        role: &str,
        session_name: &str,
        duration_seconds: u64,
    ) -> Result<TemporaryCredentials> {
        self.assume_web_identity_with_policy(token, role, session_name, duration_seconds, None)
            .await
    }

    pub async fn assume_web_identity_with_policy(
        &self,
        token: &str,
        role: &str,
        session_name: &str,
        duration_seconds: u64,
        session_policy_json: Option<&str>,
    ) -> Result<TemporaryCredentials> {
        self.assume_web_identity_params(AssumeWebIdentityParams {
            token,
            role_arn: role,
            session_name,
            duration_seconds: Some(duration_seconds),
            session_policy_json,
            ..Default::default()
        })
        .await
    }

    /// Assume a role via OIDC/Workload WebIdentity with optional explicit session tags,
    /// `TransitiveTagKeys`, `SourceIdentity`, dual AWS/Gamja `RoleArn`, and 300s..=43200s TTL.
    pub async fn assume_web_identity_params(
        &self,
        params: AssumeWebIdentityParams<'_>,
    ) -> Result<TemporaryCredentials> {
        let _permit = self.enter()?;
        validate_session_name(params.session_name)?;
        if let Some(policy_json) = params.session_policy_json {
            Policy::parse_session_policy(policy_json)?;
        }
        if let Some(role) = self.authz_store.resolve_role_by_arn(params.role_arn)? {
            return self.assume_web_identity_authz(params, role).await;
        }
        if !params.tags.is_empty()
            || !params.transitive_tag_keys.is_empty()
            || params.source_identity.is_some()
        {
            return Err(Error::Unauthorized);
        }
        let duration_seconds = params
            .duration_seconds
            .unwrap_or_else(|| self.config.limits.credential_max_ttl.as_secs().min(3600));
        if duration_seconds > self.config.limits.credential_max_ttl.as_secs()
            || !(900..=3600).contains(&duration_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }
        let (identity, token_exp) = self.verify_external(params.token, None).await?;
        if self
            .scim_enrichment(&identity)
            .await?
            .is_some_and(|s| !s.active)
        {
            return Err(Error::Unauthorized);
        }
        let mapping = self
            .mapping(params.role_arn)
            .await?
            .filter(|mapping| mapping.matches(&identity))
            .ok_or(Error::Unauthorized)?;
        let expires = (crate::now()?
            + duration_seconds.min(self.config.limits.credential_max_ttl.as_secs()))
        .min(token_exp);
        if expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        self.persist_issued_credentials(Issued {
            identity,
            role_arn: mapping.role_arn,
            session_name: params.session_name.into(),
            expires,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: params.session_policy_json.map(str::to_owned),
            chain_depth: 0,
            assumed_via_sts: false,
            caller_principals: Vec::new(),
            revocation_epoch: None,
        })
        .await
    }

    async fn assume_web_identity_authz(
        &self,
        params: AssumeWebIdentityParams<'_>,
        role: RoleRecord,
    ) -> Result<TemporaryCredentials> {
        if !role.enabled {
            return Err(Error::Unauthorized);
        }
        let requested = params
            .duration_seconds
            .unwrap_or_else(|| DEFAULT_SESSION_SECS.min(role.max_session_secs));
        if !(MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&requested) {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }
        let (mut identity, token_exp) = self.verify_external(params.token, None).await?;
        if self
            .scim_enrichment(&identity)
            .await?
            .is_some_and(|s| !s.active)
        {
            return Err(Error::Unauthorized);
        }
        let effective_duration = requested.min(role.max_session_secs);
        let now_secs = crate::now()?;
        let expires = (now_secs + effective_duration).min(token_exp);
        if expires <= now_secs {
            return Err(Error::Unauthorized);
        }
        let merged = trust::validate_and_merge_tags(
            &identity.tags,
            &identity.transitive_tag_keys,
            params.tags,
            params.transitive_tag_keys,
        )?;
        let final_source_identity = match (identity.source_identity.clone(), params.source_identity)
        {
            (Some(existing), Some(explicit)) if existing != explicit => {
                return Err(Error::Unauthorized);
            }
            (Some(existing), _) => Some(existing),
            (None, Some(explicit)) => Some(explicit.to_owned()),
            (None, None) => None,
        };
        identity.tags = merged.merged;
        identity.transitive_tag_keys = merged.transitive;
        identity.source_identity = final_source_identity;
        identity.validate()?;

        let trust_arn = format_assumed_role_user_arn(params.role_arn, params.session_name)?;
        let trust_principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: trust_arn,
            namespace: role.namespace.clone(),
            userid: identity.subject.clone(),
            role_name: Some(role.name.clone()),
            role_session_name: Some(params.session_name.to_owned()),
            source_identity: identity.source_identity.clone(),
            issuer: (!identity.issuer.is_empty()).then(|| identity.issuer.clone()),
            sub: (!identity.subject.is_empty()).then(|| identity.subject.clone()),
            aud: identity.aud.clone(),
            tags: identity.tags.clone(),
            transitive_tag_keys: identity.transitive_tag_keys.clone(),
            claims: identity.claims.clone(),
            auth_method: match identity.provider {
                crate::identity::IdentityProvider::Saml => AuthMethod::SamlCookie,
                _ => AuthMethod::OidcBearer,
            },
            expires_at: Some(expires),
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })?;
        let require_tag_session = !params.tags.is_empty() || !params.transitive_tag_keys.is_empty();
        trust::evaluate_role_trust(
            &self.authorizer,
            &role,
            &trust_principal,
            &trust::TrustEvalParams {
                action: contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                role_arn: params.role_arn,
                now_secs,
                request_tags: &merged.request,
                external_id: None,
                require_tag_session,
            },
        )?;
        self.persist_issued_credentials(Issued {
            identity,
            role_arn: params.role_arn.to_owned(),
            session_name: params.session_name.to_owned(),
            expires,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: params.session_policy_json.map(str::to_owned),
            chain_depth: 0,
            assumed_via_sts: false,
            caller_principals: Vec::new(),
            revocation_epoch: None,
        })
        .await
    }

    pub async fn signing_session(&self, access: &str) -> Result<Option<SigningSession>> {
        let _request = self.enter()?;
        self.signing_session_inner(access).await
    }

    pub(crate) async fn signing_session_inner(
        &self,
        access: &str,
    ) -> Result<Option<SigningSession>> {
        if access.is_empty() || access.len() > 128 {
            return Ok(None);
        }
        if let Some(cached) = self.sts_cache.get(access) {
            // SECURITY INVARIANT: verify live expiry on every cache hit; QuarantineSet
            // (ArcSwap) is bound live via `self.quarantine` inside `SigningSession`.
            let now = crate::now()?;
            if cached.expires_at.is_some_and(|exp| exp <= now) {
                self.sts_cache.invalidate_access(access);
                return Ok(None);
            }
            return Ok(Some(self.signing_session_from_cached(&cached)));
        }
        if crate::service_account::is_service_account_key(access) {
            return self.service_account_signing_session(access).await;
        }
        let key = match key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let cache_epoch = self.sts_cache.epoch();
        let Some((issued, policy, session_policy, authz_role)) =
            self.load_signing_session_record(key).await?
        else {
            return Ok(None);
        };
        if issued.identity.provider != crate::identity::IdentityProvider::Local
            && self
                .scim_enrichment(&issued.identity)
                .await?
                .is_some_and(|s| !s.active)
        {
            self.sts_cache.invalidate_access(access);
            return Ok(None);
        }
        let authz_principal = authz_role
            .as_ref()
            .map(|role| trust::build_sts_authz_principal(access, &issued, role, true))
            .transpose()?;
        let (account_id, _) = assume::parse_role_account_and_name(&issued.role_arn);
        let user_id = format!("{access}:{}", issued.session_name);
        let session_policy_json = issued.session_policy_json.clone();
        let cached = Arc::new(CachedSigningSession {
            secret_key: self.secret(access),
            session_token: Some(self.token(access)),
            expires_at: Some(issued.expires),
            principal: issued.identity.principal(&issued.role_arn),
            policy: Arc::new(policy),
            session_policy: session_policy.map(Arc::new),
            session_policy_json,
            chain_depth: issued.chain_depth,
            role_arn: issued.role_arn.clone(),
            account_id: account_id.unwrap_or(DEFAULT_ACCOUNT_ID).to_owned(),
            user_id,
            session_name: Some(issued.session_name.clone()),
            identity: Some(Arc::new(issued.identity)),
            authz_principal,
            #[cfg(test)]
            cached_at: Instant::now(),
        });
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        Ok(Some(self.signing_session_from_cached(&cached)))
    }

    async fn load_signing_session_record(
        &self,
        key: String,
    ) -> Result<Option<(Issued, Policy, Option<Policy>, Option<RoleRecord>)>> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let resolution = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut session = None;
            store.read_inline(&mut |lookup| {
                session = resolve_stored_sts_session(lookup, &key)?;
                Ok(())
            })?;
            Ok::<_, Error>(session)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??;

        let Some(res) = resolution else {
            return Ok(None);
        };
        match res {
            StoredStsResolution::Legacy((issued, policy, session_policy)) => {
                // Even if legacy store had no mapping, check if an AuthzStore role now owns it.
                Ok(Some((issued, policy, session_policy, None)))
            }
            StoredStsResolution::NeedsAuthz(issued) => {
                let Some(role) = self.authz_store.resolve_role_by_arn(&issued.role_arn)? else {
                    return Ok(None);
                };
                if !role.enabled {
                    return Ok(None);
                }
                let policy = Policy::parse(PLACEHOLDER_EMPTY_POLICY_JSON)?;
                let session_policy = issued
                    .session_policy_json
                    .as_deref()
                    .map(Policy::parse_session_policy)
                    .transpose()
                    .map_err(|_| Error::Corruption("invalid stored STS session policy".into()))?;
                Ok(Some((issued, policy, session_policy, Some(role))))
            }
        }
    }

    pub async fn lookup(&self, access: &str) -> Result<Option<SigningCredential>> {
        if crate::service_account::is_service_account_key(access) {
            return Ok(self.signing_session(access).await?.map(|s| s.credential));
        }
        let _permit = self.enter()?;
        Ok(self.issued(access).await?.map(|issued| SigningCredential {
            secret_key: contracts::SecretString::new(self.secret(access)),
            session_token: Some(self.token(access)),
            expires_at: Some(issued.expires),
            principal: issued.identity.principal(&issued.role_arn),
        }))
    }

    pub async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        if crate::service_account::is_service_account_key(access) {
            if token.is_some() {
                return Ok(false);
            }
            let Some(session) = self.signing_session(access).await? else {
                return Ok(false);
            };
            return session.allows(action, resource);
        }
        let _permit = self.enter()?;
        if action.len() > 128 || resource.len() > 4096 {
            return Ok(false);
        }
        let Some(issued) = self.issued(access).await? else {
            return Ok(false);
        };
        let Some(tag) = token
            .filter(|token| token.len() <= 64)
            .and_then(|token| URL_SAFE_NO_PAD.decode(token).ok())
        else {
            return Ok(false);
        };
        if !self.verify_signature("sts-token", access.as_bytes(), &tag) {
            return Ok(false);
        }
        let principal = issued.identity.principal(&issued.role_arn);
        if (self.quarantine.is_quarantined(&principal)
            || self.quarantine.is_quarantined(&issued.identity.subject))
            && (!contracts::iam_actions::is_read_only_s3_action(action)
                || self.quarantine.block_reads())
        {
            return Ok(false);
        }
        let base_policy = if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            Policy::parse(inline_json)?
        } else if let Some(role) = self.authz_store.resolve_role_by_arn(&issued.role_arn)? {
            if !role.enabled {
                return Ok(false);
            }
            let scim_active =
                if issued.identity.provider != crate::identity::IdentityProvider::Local {
                    self.scim_enrichment(&issued.identity)
                        .await?
                        .is_none_or(|s| s.active)
                } else {
                    true
                };
            let authz_p = trust::build_sts_authz_principal(access, &issued, &role, scim_active)?;
            let mut req = crate::authz::AuthzRequest::new(action, resource);
            if let Some(sp_json) = issued.session_policy_json.as_deref() {
                req = req.with_session_policy(sp_json);
            }
            return Ok(self.authorizer.authorize(&authz_p, &req)?.is_allow());
        } else {
            let mapping = self
                .mapping(&issued.role_arn)
                .await?
                .ok_or(Error::Unauthorized)?;
            if !issued.authorized_by_mapping(&mapping) {
                return Ok(false);
            }
            Policy::parse(&mapping.policy_json)?
        };
        let session_policy = issued
            .session_policy_json
            .as_deref()
            .map(Policy::parse_session_policy)
            .transpose()?;
        Ok(base_policy.allows(action, resource)
            && session_policy
                .as_ref()
                .is_none_or(|sp| sp.allows(action, resource))
            && self.with_rbac(|rbac| {
                rbac.is_none_or(|p| {
                    issued.identity.provider == crate::identity::IdentityProvider::Local
                        || p.bind(&issued.identity)
                            .service_action(action, resource, true)
                })
            }))
    }

    pub async fn revoke(&self, cookie: &str, csrf: &str, access: &str) -> Result<()> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "credentials", "delete", access)
            .await?;
        let key = key(access)?;
        let (mut issued, raw) = self
            .json::<Issued>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        issued.revoked = true;
        self.apply(vec![contracts::StateMutation {
            key,
            condition: contracts::StateCondition::Revision(model::ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&issued)?),
        }])
        .await?;
        self.bump_revocation_epoch_for_access(access).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, Mapping, OidcConfig,
        identity::Identity,
        session::Principal,
        test_support::{MemState, make_mapping},
    };
    use contracts::{StateStore, security_shield::QuarantinedPrincipal};
    use std::time::Duration;

    const ISS: &str = "https://idp.example.test";
    const ROLE: &str = "arn:aws:iam::123456789012:role/data-writer";

    fn role_mapping(allow_write: bool) -> Mapping {
        let act = if allow_write {
            r#"["s3:GetObject","s3:PutObject"]"#
        } else {
            r#""s3:GetObject""#
        };
        let mut m = make_mapping(
            ROLE,
            &format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":{act},"Resource":"arn:aws:s3:::finance/*"}}]}}"#
            ),
        );
        m.issuer = ISS.into();
        m.subjects_any = vec!["alice".into()];
        m.allow_any_authenticated = false;
        m
    }

    async fn test_auth(store: Arc<MemState>) -> Arc<Authority> {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.providers.oidc = Some(OidcConfig::new(ISS, "console"));
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        cfg.providers.initial_mappings = vec![role_mapping(true)];
        Authority::new(store, cfg).await.unwrap()
    }

    fn seed_issued(store: &MemState, idx: u8, sub: &str, expires: u64) -> String {
        let access = format!("GJAS{idx:032X}");
        let issued = Issued {
            identity: Identity {
                issuer: ISS.into(),
                subject: sub.into(),
                ..Default::default()
            },
            role_arn: ROLE.into(),
            session_name: "sess-1".into(),
            expires,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: None,
            chain_depth: 0,
            assumed_via_sts: false,
            caller_principals: Vec::new(),
            revocation_epoch: None,
        };
        store
            .save(&key(&access).unwrap(), &records::encode(&issued).unwrap())
            .unwrap();
        access
    }

    #[tokio::test]
    async fn signing_session_cache_hits_invalidation_quarantine_and_expiry() -> Result<()> {
        let store = Arc::new(MemState::default());
        let auth = test_auth(Arc::clone(&store)).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let ak = seed_issued(&store, 1, "alice", crate::now()? + 600);

        let s1 = auth.signing_session(&ak).await?.unwrap();
        let s2 = auth.signing_session(&ak).await?.unwrap();
        assert_eq!(store.inline_calls(), 1);
        assert_eq!(s1.credential.secret_key, s2.credential.secret_key);
        use contracts::iam_actions::s3 as s3_actions;
        assert!(s2.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?);

        // Live quarantine & block_reads enforced on cache hit without extra StateStore reads.
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "alice".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-1".into(),
            quarantined_at_ms: 1_000,
            quarantined_by: "test".into(),
        })?;
        let q = auth.signing_session(&ak).await?.unwrap();
        assert!(
            store.inline_calls() == 1
                && q.is_quarantined()
                && q.check_quarantine(s3_actions::PUT_OBJECT).is_err()
        );
        assert!(!q.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?);
        assert!(q.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?);
        auth.set_quarantine_block_reads(true);
        assert!(
            !auth
                .signing_session(&ak)
                .await?
                .unwrap()
                .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?
        );
        assert!(auth.unquarantine_principal("alice").is_some());
        assert!(
            auth.signing_session(&ak)
                .await?
                .unwrap()
                .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?
        );

        // Mapping update & revoke immediately invalidate cache; TTL expiry triggers refresh.
        auth.upsert_mapping(&admin.cookie, &admin.csrf_token, role_mapping(false))
            .await?;
        let s3 = auth.signing_session(&ak).await?.unwrap();
        assert!(
            store.inline_calls() == 2
                && s3.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?
                && !s3.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?
        );

        auth.sts_cache.set_ttl(Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(auth.signing_session(&ak).await?.is_some() && store.inline_calls() == 3);
        auth.sts_cache.set_ttl(Duration::from_secs(5));

        auth.revoke(&admin.cookie, &admin.csrf_token, &ak).await?;
        assert!(auth.signing_session(&ak).await?.is_none() && store.inline_calls() == 4);

        // Credential expiry rejects on cache hit even inside cache TTL.
        let short = seed_issued(&store, 4, "alice", crate::now()? + 1);
        assert!(auth.signing_session(&short).await?.is_some() && store.inline_calls() == 5);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(auth.signing_session(&short).await?.is_none() && store.inline_calls() == 5);

        for i in 10..90u8 {
            let a = seed_issued(&store, i, "alice", crate::now()? + 600);
            assert!(auth.signing_session(&a).await?.is_some());
        }
        assert!(auth.sts_cache.len() <= cache::MAX_STS_SESSION_CACHE_CAPACITY);
        Ok(())
    }
}
