//! Local temporary credentials issued after external JWT or SigV4 STS verification.
pub mod assume;

use crate::{
    Authority,
    identity::Identity,
    policy::{Mapping, Policy},
    records::{self, Kind},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use model::{CachePadded, Error, Result, RwLockExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
#[derive(Serialize)]
pub struct TemporaryCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: u64,
    pub principal: String,
}
pub struct SigningCredential {
    pub secret_key: String,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}
/// Default TTL for cached verified STS signing sessions.
const STS_SESSION_CACHE_TTL: Duration = Duration::from_secs(5);
const STS_SESSION_CACHE_SHARDS: usize = 16;
const MIN_STS_SHARD_CAPACITY: usize = 4;
const MIN_STS_SESSION_CACHE_CAPACITY: usize = 64;
const MAX_STS_SESSION_CACHE_CAPACITY: usize = 4096;
const DEFAULT_ACCOUNT_ID: &str = "000000000000";

fn sts_shard_index(access: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in access.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 16)) as usize) & (STS_SESSION_CACHE_SHARDS - 1)
}

pub(crate) struct CachedServiceAccountInput {
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
    pub(crate) expires_at: Option<u64>,
    pub(crate) principal: String,
    pub(crate) role_arn: String,
    pub(crate) identity: Identity,
    pub(crate) policy: Arc<Policy>,
    pub(crate) session_policy: Option<Arc<Policy>>,
}

pub(crate) struct CachedSigningSession {
    pub(crate) secret_key: String,
    pub(crate) session_token: Option<String>,
    pub(crate) expires_at: Option<u64>,
    pub(crate) principal: String,
    pub(crate) policy: Arc<Policy>,
    pub(crate) session_policy: Option<Arc<Policy>>,
    pub(crate) identity: Option<Arc<Identity>>,
    pub(crate) chain_depth: u8,
    pub(crate) role_arn: String,
    pub(crate) account_id: String,
    pub(crate) user_id: String,
    pub(crate) session_name: Option<String>,
    pub(crate) cached_at: Instant,
}

impl CachedSigningSession {
    pub(crate) fn from_service_account(input: CachedServiceAccountInput) -> Self {
        let account_id = assume::parse_role_account_and_name(&input.role_arn)
            .0
            .unwrap_or(DEFAULT_ACCOUNT_ID)
            .to_owned();
        let user_id = input.access_key;
        Self {
            secret_key: input.secret_key,
            session_token: None,
            expires_at: input.expires_at,
            principal: input.principal,
            policy: input.policy,
            session_policy: input.session_policy,
            identity: Some(Arc::new(input.identity)),
            chain_depth: 0,
            role_arn: input.role_arn,
            account_id,
            user_id,
            session_name: None,
            cached_at: Instant::now(),
        }
    }
}

struct StsCacheEntry {
    session: Arc<CachedSigningSession>,
    seq: u64,
}

struct StsCacheShard {
    entries: HashMap<String, StsCacheEntry>,
    order: VecDeque<(String, u64)>,
    next_seq: u64,
    capacity: usize,
}

impl StsCacheShard {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
            capacity,
        }
    }

    fn insert(&mut self, access: &str, session: Arc<CachedSigningSession>, ttl: Duration) {
        if !self.entries.contains_key(access) && self.entries.len() >= self.capacity {
            self.entries
                .retain(|_, entry| entry.session.cached_at.elapsed() < ttl);
        }
        while !self.entries.contains_key(access) && self.entries.len() >= self.capacity {
            let Some((old_key, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_key)
                .is_some_and(|entry| entry.seq == old_seq)
            {
                self.entries.remove(&old_key);
            }
        }
        if self.order.len() > self.capacity.saturating_mul(2) {
            self.order
                .retain(|(k, seq)| self.entries.get(k).is_some_and(|entry| entry.seq == *seq));
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries
            .insert(access.to_owned(), StsCacheEntry { session, seq });
        self.order.push_back((access.to_owned(), seq));
    }

    fn remove(&mut self, access: &str) {
        self.entries.remove(access);
        if self.entries.is_empty() {
            self.order.clear();
        }
    }

    fn retain_other_roles(&mut self, role_arn: &str) {
        self.entries
            .retain(|_, entry| entry.session.role_arn != role_arn);
        if self.entries.is_empty() {
            self.order.clear();
        }
    }
}

/// Bounded 16-shard short-TTL cache of verified STS credentials and pre-compiled policies.
pub(crate) struct StsSessionCache {
    ttl_ms: AtomicU64,
    epoch: AtomicU64,
    shards: [CachePadded<RwLock<StsCacheShard>>; STS_SESSION_CACHE_SHARDS],
}

impl StsSessionCache {
    pub(crate) fn new(max_credentials: u64) -> Self {
        let total_capacity = (max_credentials as usize).clamp(
            MIN_STS_SESSION_CACHE_CAPACITY,
            MAX_STS_SESSION_CACHE_CAPACITY,
        );
        let base = total_capacity / STS_SESSION_CACHE_SHARDS;
        let rem = total_capacity % STS_SESSION_CACHE_SHARDS;
        Self {
            ttl_ms: AtomicU64::new(STS_SESSION_CACHE_TTL.as_millis() as u64),
            epoch: AtomicU64::new(0),
            shards: std::array::from_fn(|idx| {
                let shard_cap = (base + usize::from(idx < rem)).max(MIN_STS_SHARD_CAPACITY);
                CachePadded::new(RwLock::new(StsCacheShard::new(shard_cap)))
            }),
        }
    }

    fn shard(&self, access: &str) -> &CachePadded<RwLock<StsCacheShard>> {
        &self.shards[sts_shard_index(access)]
    }

    fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms.load(Ordering::Acquire))
    }

    #[cfg(test)]
    pub(crate) fn set_ttl(&self, ttl: Duration) {
        self.ttl_ms
            .store(ttl.as_millis().max(1) as u64, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read_or_recover().entries.len())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read_or_recover().capacity)
            .sum()
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(crate) fn get(&self, access: &str) -> Option<Arc<CachedSigningSession>> {
        let ttl = self.ttl();
        let shard_lock = self.shard(access);
        let expired = {
            let shard = shard_lock.read_or_recover();
            match shard.entries.get(access) {
                Some(entry) if entry.session.cached_at.elapsed() < ttl => {
                    return Some(Arc::clone(&entry.session));
                }
                Some(_) => true,
                None => false,
            }
        };
        if expired {
            let mut shard = shard_lock.write_or_recover();
            if let Some(entry) = shard.entries.get(access)
                && entry.session.cached_at.elapsed() >= ttl
            {
                shard.remove(access);
            }
        }
        None
    }

    pub(crate) fn insert_if_epoch(
        &self,
        access: &str,
        session: Arc<CachedSigningSession>,
        expected_epoch: u64,
    ) {
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let ttl = self.ttl();
        let mut shard = self.shard(access).write_or_recover();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        shard.insert(access, session, ttl);
    }

    pub(crate) fn invalidate_access(&self, access: &str) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.shard(access).write_or_recover().remove(access);
    }

    pub(crate) fn invalidate_role(&self, role_arn: &str) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for shard in &self.shards {
            shard.write_or_recover().retain_other_roles(role_arn);
        }
    }
}

/// A signing identity and policy evaluated against one published authority view.
pub struct SigningSession {
    pub credential: SigningCredential,
    policy: Arc<Policy>,
    session_policy: Option<Arc<Policy>>,
    identity: Option<Arc<Identity>>,
    rbac: Option<Arc<crate::rbac::Policy>>,
    quarantine: Arc<crate::quarantine::QuarantineSet>,
    pub(crate) chain_depth: u8,
    pub(crate) role_arn: String,
    pub(crate) account_id: String,
    pub(crate) user_id: String,
    pub(crate) session_name: Option<String>,
}
impl SigningSession {
    pub fn role_arn(&self) -> &str {
        &self.role_arn
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn chain_depth(&self) -> u8 {
        self.chain_depth
    }

    pub fn session_policy(&self) -> Option<&Policy> {
        self.session_policy.as_deref()
    }

    pub fn caller_arn(&self) -> String {
        assume::build_caller_identity_arn(
            &self.account_id,
            &self.role_arn,
            self.session_name.as_deref(),
            &self.user_id,
        )
    }

    /// Wait-free check whether this signing identity or its subject is quarantined.
    pub fn is_quarantined(&self) -> bool {
        self.quarantine.is_quarantined(&self.credential.principal)
            || self
                .identity
                .as_ref()
                .is_some_and(|id| self.quarantine.is_quarantined(&id.subject))
            || self.quarantine.is_quarantined(&self.user_id)
    }

    /// Enforce wait-free quarantine on a SigV4 action; returns canonical quarantine error on denial.
    pub fn check_quarantine(&self, action: &str) -> Result<()> {
        if self.is_quarantined()
            && (!crate::quarantine::is_read_only_s3_action(action) || self.quarantine.block_reads())
        {
            return Err(crate::quarantine::QuarantineSet::denied_error());
        }
        Ok(())
    }

    pub fn allows(&self, action: &str, resource: &str) -> Result<bool> {
        if self.check_quarantine(action).is_err() {
            return Ok(false);
        }
        let now = crate::now()?;
        if action.len() > 128
            || resource.len() > 4096
            || self.credential.expires_at.is_some_and(|exp| exp <= now)
            || !self.policy.allows(action, resource)
            || !self
                .session_policy
                .as_ref()
                .is_none_or(|sp| sp.allows(action, resource))
        {
            return Ok(false);
        }
        if let Some(rbac) = &self.rbac {
            let Some(identity) = &self.identity else {
                return Ok(false);
            };
            if identity.provider != crate::identity::IdentityProvider::Local {
                return Ok(rbac.bind(identity).service_action(action, resource, true));
            }
        }
        Ok(true)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Issued {
    pub(super) identity: Identity,
    pub(super) role_arn: String,
    pub(super) session_name: String,
    pub(super) expires: u64,
    pub(super) revoked: bool,
    #[serde(default)]
    pub(super) session_policy_json: Option<String>,
    #[serde(default)]
    pub(super) chain_depth: u8,
    #[serde(default)]
    pub(super) assumed_via_sts: bool,
    #[serde(default)]
    pub(super) caller_principals: Vec<String>,
}

impl Issued {
    fn authorized_by_mapping(&self, mapping: &Mapping) -> bool {
        if !mapping.enabled {
            return false;
        }
        if self.assumed_via_sts {
            let refs: Vec<&str> = self.caller_principals.iter().map(String::as_str).collect();
            mapping.trusts_principal(&refs)
        } else {
            mapping.matches(&self.identity)
        }
    }
}

fn key(access: &str) -> Result<String> {
    if access.len() != 36
        || !access.starts_with("GJAS")
        || !access[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
    {
        return Err(Error::Unauthorized);
    }
    Ok(format!("auth/v1/credential/{access}"))
}

pub(super) fn validate_session_name(session_name: &str) -> Result<()> {
    if !(2..=64).contains(&session_name.len())
        || !session_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
    {
        return Err(Error::InvalidArgument(
            "invalid STS duration or role session name",
        ));
    }
    Ok(())
}

impl Authority {
    pub async fn assume_role_with_web_identity(
        &self,
        token: &str,
        role: &str,
        session_name: &str,
        duration_seconds: u64,
    ) -> Result<TemporaryCredentials> {
        self.assume_role_with_web_identity_with_policy(
            token,
            role,
            session_name,
            duration_seconds,
            None,
        )
        .await
    }

    pub async fn assume_role_with_web_identity_with_policy(
        &self,
        token: &str,
        role: &str,
        session_name: &str,
        duration_seconds: u64,
        session_policy_json: Option<&str>,
    ) -> Result<TemporaryCredentials> {
        let _permit = self.enter()?;
        if duration_seconds > self.config.credential_max_ttl.as_secs()
            || !(900..=3600).contains(&duration_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name",
            ));
        }
        validate_session_name(session_name)?;
        if let Some(policy_json) = session_policy_json {
            Policy::parse_session_policy(policy_json)?;
        }
        let (identity, token_exp) = self.verify_external(token, None).await?;
        let mapping = self
            .mapping(role)
            .await?
            .filter(|mapping| mapping.matches(&identity))
            .ok_or(Error::Unauthorized)?;
        let expires = (crate::now()?
            + duration_seconds.min(self.config.credential_max_ttl.as_secs()))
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
            session_policy_json: session_policy_json.map(str::to_owned),
            chain_depth: 0,
            assumed_via_sts: false,
            caller_principals: Vec::new(),
        })
        .await
    }

    pub(super) async fn persist_issued_credentials(
        &self,
        issued: Issued,
    ) -> Result<TemporaryCredentials> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|e| Error::Backend(Box::new(e)))?;
        let access = format!(
            "GJAS{}",
            random
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        let principal = issued.identity.principal(&issued.role_arn);
        self.check_write_allowed(&principal, Some(&issued.identity.subject))?;
        let expires = issued.expires;
        self.create_counted(
            Kind::Credential,
            key(&access)?,
            &issued,
            self.config.max_credentials,
        )
        .await?;
        if expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        Ok(TemporaryCredentials {
            secret_access_key: self.secret(&access),
            session_token: self.token(&access),
            access_key_id: access,
            expiration: expires,
            principal,
        })
    }

    fn secret(&self, access: &str) -> String {
        STANDARD.encode(self.signature("sts-secret", access.as_bytes()))
    }
    fn token(&self, access: &str) -> String {
        URL_SAFE_NO_PAD.encode(self.signature("sts-token", access.as_bytes()))
    }
    async fn issued(&self, access: &str) -> Result<Option<Issued>> {
        let key = match key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some((issued, _)) = self.json::<Issued>(key).await? else {
            return Ok(None);
        };
        issued
            .identity
            .validate()
            .map_err(|_| Error::Corruption("invalid stored STS identity".into()))?;
        if issued.revoked || issued.expires <= crate::now()? {
            return Ok(None);
        }
        if self
            .mapping(&issued.role_arn)
            .await?
            .is_none_or(|mapping| !issued.authorized_by_mapping(&mapping))
        {
            return Ok(None);
        }
        Ok(Some(issued))
    }

    pub(crate) fn signing_session_from_cached(
        &self,
        cached: &CachedSigningSession,
    ) -> SigningSession {
        SigningSession {
            credential: SigningCredential {
                secret_key: cached.secret_key.clone(),
                session_token: cached.session_token.clone(),
                expires_at: cached.expires_at,
                principal: cached.principal.clone(),
            },
            policy: Arc::clone(&cached.policy),
            session_policy: cached.session_policy.as_ref().map(Arc::clone),
            identity: cached.identity.as_ref().map(Arc::clone),
            rbac: self.active_rbac(),
            quarantine: Arc::clone(&self.quarantine),
            chain_depth: cached.chain_depth,
            role_arn: cached.role_arn.clone(),
            account_id: cached.account_id.clone(),
            user_id: cached.user_id.clone(),
            session_name: cached.session_name.clone(),
        }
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
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let (issued, policy, session_policy) = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut session = None;
            store.read_inline(&mut |lookup| {
                let Some(raw) = lookup(&key)? else {
                    return Ok(());
                };
                let issued: Issued = records::decode(&raw)?;
                drop(raw);
                issued
                    .identity
                    .validate()
                    .map_err(|_| Error::Corruption("invalid stored STS identity".into()))?;
                if issued.revoked || issued.expires <= crate::now()? {
                    return Ok(());
                }
                if !crate::policy::valid_role(&issued.role_arn) {
                    return Err(Error::Unauthorized);
                }
                let Some(raw) = lookup(&crate::session::mapping_key(&issued.role_arn))? else {
                    return Ok(());
                };
                let mapping: Mapping = records::decode(&raw)?;
                let policy = mapping
                    .validated_policy()
                    .map_err(|_| Error::Corruption("invalid stored permission mapping".into()))?;
                if mapping.role_arn != issued.role_arn {
                    return Err(Error::Corruption("permission mapping key mismatch".into()));
                }
                if issued.authorized_by_mapping(&mapping) {
                    let session_policy = issued
                        .session_policy_json
                        .as_deref()
                        .map(Policy::parse_session_policy)
                        .transpose()
                        .map_err(|_| {
                            Error::Corruption("invalid stored STS session policy".into())
                        })?;
                    session = Some((issued, policy, session_policy));
                }
                Ok(())
            })?;
            Ok::<_, Error>(session)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??
        {
            Some(session) => session,
            None => return Ok(None),
        };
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
            cached_at: Instant::now(),
        });
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        Ok(Some(self.signing_session_from_cached(&cached)))
    }

    pub async fn lookup(&self, access: &str) -> Result<Option<SigningCredential>> {
        if crate::service_account::is_service_account_key(access) {
            return Ok(self.signing_session(access).await?.map(|s| s.credential));
        }
        let _permit = self.enter()?;
        Ok(self.issued(access).await?.map(|issued| SigningCredential {
            secret_key: self.secret(access),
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
            && (!crate::quarantine::is_read_only_s3_action(action) || self.quarantine.block_reads())
        {
            return Ok(false);
        }
        let mapping = self
            .mapping(&issued.role_arn)
            .await?
            .ok_or(Error::Unauthorized)?;
        let session_policy = issued
            .session_policy_json
            .as_deref()
            .map(Policy::parse_session_policy)
            .transpose()?;
        Ok(issued.authorized_by_mapping(&mapping)
            && Policy::parse(&mapping.policy_json)?.allows(action, resource)
            && session_policy
                .as_ref()
                .is_none_or(|sp| sp.allows(action, resource))
            && self.with_rbac(|rbac| {
                rbac.is_none_or(|p| {
                    p.bind(&issued.identity)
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
        self.sts_cache.invalidate_access(access);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Mapping, OidcConfig, session::Principal};
    use contracts::{
        StateCondition, StateMutation, StatePage, StateStore, StateValue,
        security_shield::QuarantinedPrincipal,
    };
    use model::{ChunkId, MutexExt};
    use std::{collections::BTreeMap, sync::Mutex};

    #[derive(Default)]
    struct CountingStore {
        data: Mutex<BTreeMap<String, Vec<u8>>>,
        read_inline_calls: AtomicU64,
    }

    impl StateStore for CountingStore {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self
                .data
                .lock_or_recover()
                .get(key)
                .cloned()
                .map(Into::into))
        }

        fn read_inline(&self, visit: &mut contracts::state::RecordVisit<'_>) -> Result<()> {
            self.read_inline_calls.fetch_add(1, Ordering::AcqRel);
            visit(&|k| self.load(k))
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.data
                .lock_or_recover()
                .insert(key.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.data.lock_or_recover().remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let data = self.data.lock_or_recover();
            let mut keys: Vec<_> = data
                .keys()
                .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .cloned()
                .collect();
            let next_cursor = if keys.len() > limit {
                keys.pop();
                keys.last().cloned()
            } else {
                None
            };
            Ok(StatePage { keys, next_cursor })
        }

        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut data = self.data.lock_or_recover();
            for change in changes {
                let current = data.get(&change.key);
                let ok = match change.condition {
                    StateCondition::Any => true,
                    StateCondition::Missing => current.is_none(),
                    StateCondition::Revision(rev) => {
                        current.is_some_and(|val| ChunkId::from_bytes(val) == rev)
                    }
                };
                if !ok {
                    return Err(Error::Conflict("CAS".into()));
                }
            }
            for change in changes {
                match &change.value {
                    Some(v) => {
                        data.insert(change.key.clone(), v.clone());
                    }
                    None => {
                        data.remove(&change.key);
                    }
                }
            }
            Ok(())
        }
    }

    const TEST_ISSUER: &str = "https://idp.example.test";
    const TEST_ROLE: &str = "arn:aws:iam::123456789012:role/data-writer";

    fn test_mapping(allow_write: bool, enabled: bool) -> Mapping {
        let policy_json = if allow_write {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::finance/*"}]}"#
        } else {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*"}]}"#
        };
        Mapping {
            role_arn: TEST_ROLE.to_owned(),
            issuer: TEST_ISSUER.to_owned(),
            subjects_any: vec!["alice".to_owned()],
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled,
            policy_json: policy_json.to_owned(),
            trusted_principals: Vec::new(),
            external_id: None,
        }
    }

    async fn test_authority(store: Arc<CountingStore>) -> Arc<Authority> {
        let mut config = Config::new("https://auth.example.test").unwrap();
        config.oidc = Some(OidcConfig::new(TEST_ISSUER, "console"));
        config.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".to_owned()));
        config.initial_mappings = vec![test_mapping(true, true)];
        Authority::new(store, config).await.unwrap()
    }

    fn seed_issued(store: &CountingStore, idx: u8, subject: &str, expires: u64) -> String {
        let access = format!("GJAS{:032X}", idx);
        let issued = Issued {
            identity: Identity {
                issuer: TEST_ISSUER.to_owned(),
                subject: subject.to_owned(),
                ..Identity::default()
            },
            role_arn: TEST_ROLE.to_owned(),
            session_name: "sess-1".to_owned(),
            expires,
            revoked: false,
            session_policy_json: None,
            chain_depth: 0,
            assumed_via_sts: false,
            caller_principals: Vec::new(),
        };
        let encoded = records::encode(&issued).unwrap();
        store.save(&key(&access).unwrap(), &encoded).unwrap();
        access
    }

    #[tokio::test]
    async fn signing_session_cache_hits_and_ttl_expiry() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let auth = test_authority(Arc::clone(&store)).await;
        let access = seed_issued(&store, 1, "alice", crate::now()? + 600);

        let s1 = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
        assert!(s1.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

        // Second lookup hits the in-memory cache with zero StateStore read_inline RPCs.
        let s2 = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
        assert_eq!(s2.credential.secret_key, s1.credential.secret_key);
        assert!(s2.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

        // Shorten TTL and wait for expiry -> next lookup re-reads from StateStore.
        auth.sts_cache.set_ttl(Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(35)).await;
        let _s3 = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 2);
        Ok(())
    }

    #[tokio::test]
    async fn signing_session_cache_invalidates_on_revoke_and_mapping_update() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let auth = test_authority(Arc::clone(&store)).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let access = seed_issued(&store, 2, "alice", crate::now()? + 600);

        // Populate cache.
        let s1 = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
        assert!(s1.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

        // Updating mapping immediately invalidates cached policy even within 5s TTL.
        auth.upsert_mapping(&admin.cookie, &admin.csrf_token, test_mapping(false, true))
            .await?;
        let s2 = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 2);
        assert!(s2.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);
        assert!(!s2.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

        // Revoking immediately invalidates cached credential even within 5s TTL.
        auth.revoke(&admin.cookie, &admin.csrf_token, &access)
            .await?;
        assert!(auth.signing_session(&access).await?.is_none());
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 3);
        Ok(())
    }

    #[tokio::test]
    async fn signing_session_cache_hit_enforces_live_quarantine_and_expiry() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let auth = test_authority(Arc::clone(&store)).await;
        let access = seed_issued(&store, 3, "alice", crate::now()? + 600);

        // Warm cache (1 read_inline).
        let s1 = auth.signing_session(&access).await?.unwrap();
        assert!(s1.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);

        // Quarantine subject while credential is still cached -> cache hit MUST enforce live quarantine.
        auth.quarantine_principal(QuarantinedPrincipal {
            principal_id: "alice".into(),
            reason: "ransomware".into(),
            incident_id: "inc-1".into(),
            worm_lock_id: None,
            quarantined_at_ms: 1_000,
            quarantined_by: "test".into(),
        })?;
        let cached_quarantined = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
        assert!(cached_quarantined.is_quarantined());
        assert!(cached_quarantined.check_quarantine("s3:PutObject").is_err());
        assert!(!cached_quarantined.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
        assert!(cached_quarantined.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);

        // Toggling block_reads immediately rejects reads on subsequent cache hits too.
        auth.set_quarantine_block_reads(true);
        let cached_read_blocked = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
        assert!(!cached_read_blocked.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);

        // Unquarantining restores access on subsequent cache hits.
        assert!(auth.unquarantine_principal("alice").is_some());
        let cached_restored = auth.signing_session(&access).await?.unwrap();
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
        assert!(!cached_restored.is_quarantined());
        assert!(cached_restored.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

        // Live credential expires_at MUST reject on cache hit even inside 5s cache TTL.
        let short_access = seed_issued(&store, 4, "alice", crate::now()? + 1);
        assert!(auth.signing_session(&short_access).await?.is_some());
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 2);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(auth.signing_session(&short_access).await?.is_none());
        assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 2);

        // Bounded capacity check: cache never grows past configured bound.
        for i in 10..90u8 {
            let ak = seed_issued(&store, i, "alice", crate::now()? + 600);
            assert!(auth.signing_session(&ak).await?.is_some());
        }
        assert!(auth.sts_cache.len() <= MAX_STS_SESSION_CACHE_CAPACITY);
        Ok(())
    }

    fn dummy_cached_session(access: &str, role_arn: &str) -> Arc<CachedSigningSession> {
        let policy = Arc::new(
            Policy::parse(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
            )
            .unwrap(),
        );
        Arc::new(CachedSigningSession {
            secret_key: format!("secret-{access}"),
            session_token: Some(format!("tok-{access}")),
            expires_at: None,
            principal: format!("p:{access}"),
            policy,
            session_policy: None,
            identity: None,
            chain_depth: 0,
            role_arn: role_arn.to_owned(),
            account_id: DEFAULT_ACCOUNT_ID.to_owned(),
            user_id: access.to_owned(),
            session_name: None,
            cached_at: Instant::now(),
        })
    }

    #[test]
    fn sharded_sts_cache_concurrent_hits_invalidation_epoch_and_padding() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<StsCacheShard>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(
            std::mem::size_of::<CachePadded<RwLock<StsCacheShard>>>() >= model::CACHE_LINE_ALIGN
        );

        let min_cache = StsSessionCache::new(1);
        assert_eq!(min_cache.capacity(), MIN_STS_SESSION_CACHE_CAPACITY);
        assert!(
            min_cache
                .shards
                .iter()
                .all(|s| s.read_or_recover().capacity >= MIN_STS_SHARD_CAPACITY)
        );

        let cache = Arc::new(StsSessionCache::new(100));
        assert_eq!(cache.capacity(), 100);

        let role_a = "arn:aws:iam::123456789012:role/a";
        let role_b = "arn:aws:iam::123456789012:role/b";
        let mut keys_a = Vec::new();
        let mut keys_b = Vec::new();
        let mut shard_hits = [false; STS_SESSION_CACHE_SHARDS];
        for i in 0..32u8 {
            let ak = format!("GJAS{i:032X}");
            shard_hits[sts_shard_index(&ak)] = true;
            let role = if i % 2 == 0 { role_a } else { role_b };
            let epoch = cache.epoch();
            cache.insert_if_epoch(&ak, dummy_cached_session(&ak, role), epoch);
            if i % 2 == 0 {
                keys_a.push(ak);
            } else {
                keys_b.push(ak);
            }
        }
        assert!(shard_hits.iter().filter(|&&hit| hit).count() >= 8);
        assert_eq!(cache.len(), 32);

        // Concurrent multi-thread hits across all 16 shards.
        std::thread::scope(|scope| {
            for t in 0..4 {
                let cache_ref = &cache;
                let ka = &keys_a;
                let kb = &keys_b;
                scope.spawn(move || {
                    for iter in 0..64 {
                        let ak = if (t + iter) % 2 == 0 {
                            &ka[iter % ka.len()]
                        } else {
                            &kb[iter % kb.len()]
                        };
                        let hit = cache_ref.get(ak).expect("cached STS session");
                        assert_eq!(hit.user_id, *ak);
                    }
                });
            }
        });

        // Epoch rollback guard: stale epoch insert after invalidate_access is ignored.
        let stale_epoch = cache.epoch();
        let target_ak = &keys_a[0];
        cache.invalidate_access(target_ak);
        assert!(cache.get(target_ak).is_none());
        cache.insert_if_epoch(
            target_ak,
            dummy_cached_session(target_ak, role_a),
            stale_epoch,
        );
        assert!(cache.get(target_ak).is_none());
        assert_eq!(cache.len(), 31);

        // Single-key invalidate_access leaves other entries untouched; invalidate_role clears only role_a.
        let survivor_b = &keys_b[0];
        assert!(cache.get(survivor_b).is_some());
        cache.invalidate_role(role_a);
        for ak in &keys_a {
            assert!(cache.get(ak).is_none());
        }
        for ak in &keys_b {
            assert!(cache.get(ak).is_some());
        }
        assert_eq!(cache.len(), keys_b.len());

        // Eviction respects per-shard and total capacity bounds.
        for i in 0..250u16 {
            let ak = format!("GJSA{i:032X}");
            let epoch = cache.epoch();
            cache.insert_if_epoch(&ak, dummy_cached_session(&ak, role_b), epoch);
        }
        assert!(cache.len() <= cache.capacity());
    }
}
