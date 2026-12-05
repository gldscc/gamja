//! Local temporary credentials issued after external JWT or SigV4 STS verification.

pub mod assume;
mod cache;
mod token;
pub mod user;

pub(crate) use cache::{CachedServiceAccountInput, CachedSigningSession, StsSessionCache};
pub(crate) use token::key;
pub(super) use token::{Issued, validate_session_name};
pub use token::{SigningCredential, SigningSession, TemporaryCredentials};
pub use user::{IssueUserStsRequest, UserStsCredentials, UserStsScope};

use crate::{
    Authority,
    policy::{Mapping, Policy},
    records,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use std::sync::Arc;
#[cfg(test)]
use std::time::Instant;

pub(super) const DEFAULT_ACCOUNT_ID: &str = "000000000000";

type LoadedSigningSession = (Issued, Policy, Option<Policy>);

fn resolve_stored_sts_session<B: AsRef<[u8]>>(
    lookup: &dyn Fn(&str) -> Result<Option<B>>,
    key: &str,
) -> Result<Option<LoadedSigningSession>> {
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
            return Ok(None);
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
    Ok(Some((issued, policy, session_policy)))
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
        let _permit = self.enter()?;
        if duration_seconds > self.config.limits.credential_max_ttl.as_secs()
            || !(900..=3600).contains(&duration_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }
        validate_session_name(session_name)?;
        if let Some(policy_json) = session_policy_json {
            Policy::parse_session_policy(policy_json)?;
        }
        let (identity, token_exp) = self.verify_external(token, None).await?;
        if self
            .scim_enrichment(&identity)
            .await?
            .is_some_and(|s| !s.active)
        {
            return Err(Error::Unauthorized);
        }
        let mapping = self
            .mapping(role)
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
            session_name: session_name.into(),
            expires,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: session_policy_json.map(str::to_owned),
            chain_depth: 0,
            assumed_via_sts: false,
            caller_principals: Vec::new(),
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
        let Some((issued, policy, session_policy)) = self.load_signing_session_record(key).await?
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
        let (account_id, _) = assume::parse_role_account_and_name(&issued.role_arn);
        let user_id = format!("{access}:{}", issued.session_name);
        let cached = Arc::new(CachedSigningSession {
            secret_key: self.secret(access),
            session_token: Some(self.token(access)),
            expires_at: Some(issued.expires),
            principal: issued.identity.principal(&issued.role_arn),
            policy: Arc::new(policy),
            session_policy: session_policy.map(Arc::new),
            chain_depth: issued.chain_depth,
            role_arn: issued.role_arn.clone(),
            account_id: account_id.unwrap_or(DEFAULT_ACCOUNT_ID).to_owned(),
            user_id,
            session_name: Some(issued.session_name.clone()),
            identity: Some(Arc::new(issued.identity)),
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
    ) -> Result<Option<LoadedSigningSession>> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut session = None;
            store.read_inline(&mut |lookup| {
                session = resolve_stored_sts_session(lookup, &key)?;
                Ok(())
            })?;
            Ok::<_, Error>(session)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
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
