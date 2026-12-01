//! Local temporary credentials issued after external JWT or SigV4 STS verification.
pub mod assume;
pub mod user_sts;

pub use user_sts::{IssueUserStsRequest, UserStsCredentials, UserStsScope};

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
    pub(super) inline_policy_json: Option<String>,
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
            inline_policy_json: None,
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
        if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            if issued.identity.provider == crate::identity::IdentityProvider::Local
                && self
                    .admin_record()
                    .await?
                    .is_none_or(|admin| admin.disabled)
            {
                return Ok(None);
            }
            Policy::parse(inline_json)
                .map_err(|_| Error::Corruption("invalid stored STS inline policy".into()))?;
            return Ok(Some(issued));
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
                let policy = if let Some(inline_json) = issued.inline_policy_json.as_deref() {
                    if issued.identity.provider == crate::identity::IdentityProvider::Local {
                        let Some(admin_raw) = lookup("auth/v1/admin")? else {
                            return Ok(());
                        };
                        let admin: crate::local::Admin = records::decode(&admin_raw)?;
                        if admin.disabled {
                            return Ok(());
                        }
                    }
                    Policy::parse(inline_json)
                        .map_err(|_| Error::Corruption("invalid stored STS inline policy".into()))?
                } else {
                    let Some(raw) = lookup(&crate::session::mapping_key(&issued.role_arn))? else {
                        return Ok(());
                    };
                    let mapping: Mapping = records::decode(&raw)?;
                    let policy = mapping.validated_policy().map_err(|_| {
                        Error::Corruption("invalid stored permission mapping".into())
                    })?;
                    if mapping.role_arn != issued.role_arn {
                        return Err(Error::Corruption("permission mapping key mismatch".into()));
                    }
                    if !issued.authorized_by_mapping(&mapping) {
                        return Ok(());
                    }
                    policy
                };
                let session_policy = issued
                    .session_policy_json
                    .as_deref()
                    .map(Policy::parse_session_policy)
                    .transpose()
                    .map_err(|_| Error::Corruption("invalid stored STS session policy".into()))?;
                session = Some((issued, policy, session_policy));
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
        self.sts_cache.invalidate_access(access);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, Mapping, OidcConfig,
        session::Principal,
        test_support::{MemState, make_mapping},
    };
    use contracts::{StateStore, security_shield::QuarantinedPrincipal};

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
        cfg.oidc = Some(OidcConfig::new(ISS, "console"));
        cfg.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        cfg.initial_mappings = vec![role_mapping(true)];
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
        assert!(s2.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

        // Live quarantine & block_reads enforced on cache hit without extra StateStore reads.
        auth.quarantine_principal(QuarantinedPrincipal {
            principal_id: "alice".into(),
            reason: "ransomware".into(),
            incident_id: "inc-1".into(),
            worm_lock_id: None,
            quarantined_at_ms: 1_000,
            quarantined_by: "test".into(),
        })?;
        let q = auth.signing_session(&ak).await?.unwrap();
        assert!(
            store.inline_calls() == 1
                && q.is_quarantined()
                && q.check_quarantine("s3:PutObject").is_err()
        );
        assert!(!q.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
        assert!(q.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);
        auth.set_quarantine_block_reads(true);
        assert!(
            !auth
                .signing_session(&ak)
                .await?
                .unwrap()
                .allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?
        );
        assert!(auth.unquarantine_principal("alice").is_some());
        assert!(
            auth.signing_session(&ak)
                .await?
                .unwrap()
                .allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?
        );

        // Mapping update & revoke immediately invalidate cache; TTL expiry triggers refresh.
        auth.upsert_mapping(&admin.cookie, &admin.csrf_token, role_mapping(false))
            .await?;
        let s3 = auth.signing_session(&ak).await?.unwrap();
        assert!(
            store.inline_calls() == 2
                && s3.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?
                && !s3.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?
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
        assert!(auth.sts_cache.len() <= MAX_STS_SESSION_CACHE_CAPACITY);
        Ok(())
    }

    #[test]
    fn sharded_sts_cache_concurrent_hits_invalidation_epoch_and_padding() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<StsCacheShard>>>(),
            model::CACHE_LINE_ALIGN
        );
        let min = StsSessionCache::new(1);
        assert_eq!(min.capacity(), MIN_STS_SESSION_CACHE_CAPACITY);
        assert!(
            min.shards
                .iter()
                .all(|s| s.read_or_recover().capacity >= MIN_STS_SHARD_CAPACITY)
        );

        let pol = Arc::new(Policy::parse(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#).unwrap());
        let mk = |ak: &str, role: &str| {
            Arc::new(CachedSigningSession {
                secret_key: format!("s-{ak}"),
                session_token: Some(format!("t-{ak}")),
                expires_at: None,
                principal: format!("p:{ak}"),
                policy: Arc::clone(&pol),
                session_policy: None,
                identity: None,
                chain_depth: 0,
                role_arn: role.into(),
                account_id: DEFAULT_ACCOUNT_ID.into(),
                user_id: ak.into(),
                session_name: None,
                cached_at: Instant::now(),
            })
        };

        let cache = Arc::new(StsSessionCache::new(100));
        let (role_a, role_b) = (
            "arn:aws:iam::123456789012:role/a",
            "arn:aws:iam::123456789012:role/b",
        );
        let (mut ka, mut kb, mut hits) =
            (Vec::new(), Vec::new(), [false; STS_SESSION_CACHE_SHARDS]);
        for i in 0..32u8 {
            let ak = format!("GJAS{i:032X}");
            hits[sts_shard_index(&ak)] = true;
            let role = if i % 2 == 0 { role_a } else { role_b };
            cache.insert_if_epoch(&ak, mk(&ak, role), cache.epoch());
            if i % 2 == 0 {
                ka.push(ak);
            } else {
                kb.push(ak);
            }
        }
        assert!(hits.iter().filter(|&&h| h).count() >= 8 && cache.len() == 32);

        std::thread::scope(|s| {
            for t in 0..4 {
                let (c, a, b) = (&cache, &ka, &kb);
                s.spawn(move || {
                    for iter in 0..64 {
                        let ak = if (t + iter) % 2 == 0 {
                            &a[iter % a.len()]
                        } else {
                            &b[iter % b.len()]
                        };
                        assert_eq!(c.get(ak).unwrap().user_id, *ak);
                    }
                });
            }
        });

        let stale = cache.epoch();
        cache.invalidate_access(&ka[0]);
        cache.insert_if_epoch(&ka[0], mk(&ka[0], role_a), stale);
        assert!(cache.get(&ka[0]).is_none() && cache.len() == 31);

        cache.invalidate_role(role_a);
        assert!(
            ka.iter().all(|k| cache.get(k).is_none()) && kb.iter().all(|k| cache.get(k).is_some())
        );

        for i in 0..250u16 {
            let ak = format!("GJSA{i:032X}");
            cache.insert_if_epoch(&ak, mk(&ak, role_b), cache.epoch());
        }
        assert!(cache.len() <= cache.capacity());
    }
}
