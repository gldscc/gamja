use crate::{FunctionError, FunctionResult};
use async_trait::async_trait;
use auth::{
    Authority, TemporaryCredentials,
    sts::assume::{AssumeRoleRequest, AssumedRoleCredentials},
};
use model::{cache::ClockCache, time::now_secs};
use parking_lot::Mutex;
use std::{
    cell::Cell,
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
};

const SESSION_SECONDS: u64 = 3600;
/// A cached session must outlive the invocation by a minute, and never be closer to expiry than
/// the minimum. The maximum keeps the margin well below [`SESSION_SECONDS`].
const REFRESH_SLACK_SECONDS: u64 = 60;
const MIN_REFRESH_MARGIN_SECONDS: u64 = 300;
const MAX_REFRESH_MARGIN_SECONDS: u64 = 720;
const MAX_ENTRIES_PER_NAMESPACE: usize = 64;
const REFRESH_STRIPES: usize = 64;

#[async_trait]
pub trait RoleAssumer: Send + Sync + 'static {
    async fn assume_execution_role(
        &self,
        role_arn: &str,
        session_name: &str,
    ) -> FunctionResult<AssumedRoleCredentials>;

    async fn revoke_credentials(&self, _access_key_id: &str) {}
}

pub struct AuthorityRoleAssumer {
    authority: Arc<Authority>,
}

impl AuthorityRoleAssumer {
    pub fn new(authority: Arc<Authority>) -> Self {
        Self { authority }
    }
}

#[async_trait]
impl RoleAssumer for AuthorityRoleAssumer {
    async fn revoke_credentials(&self, access_key_id: &str) {
        if let Err(error) = self.authority.revoke_sts_credential(access_key_id).await {
            model::log::warn(
                "function",
                "could not revoke execution credential",
                &[model::log::Field::display("error", &error)],
            );
        }
    }

    async fn assume_execution_role(
        &self,
        role_arn: &str,
        session_name: &str,
    ) -> FunctionResult<AssumedRoleCredentials> {
        self.authority
            .assume_role_as_service(
                crate::aws::router::LAMBDA_SERVICE_PRINCIPAL,
                AssumeRoleRequest {
                    role_arn,
                    role_session_name: session_name,
                    duration_seconds: Some(SESSION_SECONDS),
                    ..Default::default()
                },
            )
            .await
            .map_err(FunctionError::from)
    }
}

/// Namespace, unqualified function name, role ARN: versions and aliases share one session.
type Key = (String, String, String);

struct CacheEntry {
    credentials: Arc<TemporaryCredentials>,
    last_used: Cell<u64>,
}

struct CacheState {
    entries: ClockCache<Key, CacheEntry>,
    generation: u64,
    access_count: u64,
}

pub struct ExecutionCredentialCache {
    assumer: Arc<dyn RoleAssumer>,
    state: Mutex<CacheState>,
    refresh: [tokio::sync::Mutex<()>; REFRESH_STRIPES],
}

impl ExecutionCredentialCache {
    pub fn new(assumer: Arc<dyn RoleAssumer>, capacity: usize) -> Self {
        Self {
            assumer,
            state: Mutex::new(CacheState {
                entries: ClockCache::new(capacity),
                generation: 0,
                access_count: 0,
            }),
            refresh: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
        }
    }

    pub async fn get(
        &self,
        namespace: &str,
        function_name: &str,
        role_arn: &str,
        session_name: &str,
        timeout_secs: u32,
    ) -> FunctionResult<Arc<TemporaryCredentials>> {
        let key = (
            namespace.to_owned(),
            function_name.to_owned(),
            role_arn.to_owned(),
        );
        let margin = (u64::from(timeout_secs) + REFRESH_SLACK_SECONDS)
            .clamp(MIN_REFRESH_MARGIN_SECONDS, MAX_REFRESH_MARGIN_SECONDS);
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let _refresh = self.refresh[(hasher.finish() % REFRESH_STRIPES as u64) as usize]
            .lock()
            .await;
        let (generation, replaced) = {
            let mut state = self.state.lock();
            state.access_count += 1;
            let last_used = state.access_count;
            if let Some(entry) = state.entries.get(&key)
                && entry.credentials.expiration.saturating_sub(now_secs()) > margin
            {
                entry.last_used.set(last_used);
                return Ok(entry.credentials.clone());
            }
            let replaced = state.entries.remove(&key);
            (state.generation, replaced)
        };
        self.revoke_idle(replaced).await;
        let assumed = self
            .assumer
            .assume_execution_role(role_arn, session_name)
            .await?;
        let creds = Arc::new(assumed.credentials);
        if creds.expiration.saturating_sub(now_secs()) <= u64::from(timeout_secs) {
            self.assumer.revoke_credentials(&creds.access_key_id).await;
            return Err(FunctionError::Service(
                "STS execution credentials expire before the invocation deadline".into(),
            ));
        }
        let evicted = {
            let mut state = self.state.lock();
            if generation != state.generation {
                return Ok(creds);
            }
            let mut count = 0;
            let mut oldest = None;
            let now = now_secs();
            state.entries.retain(|existing, entry| {
                if entry.credentials.expiration <= now {
                    return false;
                }
                if existing.0 == namespace {
                    count += 1;
                    if oldest
                        .as_ref()
                        .is_none_or(|(_, age)| entry.last_used.get() < *age)
                    {
                        oldest = Some((existing.clone(), entry.last_used.get()));
                    }
                }
                true
            });
            let evicted = if count >= MAX_ENTRIES_PER_NAMESPACE
                && let Some((oldest, _)) = oldest
            {
                state.entries.remove(&oldest)
            } else if state.entries.len() == state.entries.capacity() {
                state.entries.evict_one_entry().map(|(_, entry)| entry)
            } else {
                None
            };
            state.access_count += 1;
            let last_used = state.access_count;
            state.entries.insert(
                key,
                CacheEntry {
                    credentials: creds.clone(),
                    last_used: last_used.into(),
                },
            );
            evicted
        };
        self.revoke_idle(evicted).await;
        Ok(creds)
    }

    async fn revoke_idle(&self, entries: impl IntoIterator<Item = CacheEntry>) {
        let idle: Vec<_> = entries
            .into_iter()
            .filter_map(|entry| Arc::into_inner(entry.credentials))
            .collect();
        if idle.is_empty() {
            return;
        }
        let assumer = self.assumer.clone();
        // Finish revocation even if the invocation reaches its deadline while waiting.
        let _ = tokio::spawn(async move {
            for credentials in idle {
                assumer.revoke_credentials(&credentials.access_key_id).await;
            }
        })
        .await;
    }

    /// Evict all role associations for this function and fence in-flight cache fills.
    pub async fn invalidate(&self, namespace: &str, function_name: &str) {
        let removed = {
            let mut state = self.state.lock();
            state.generation = state.generation.wrapping_add(1);
            let mut keys = Vec::new();
            state.entries.retain(|key, _| {
                if key.0 == namespace && key.1 == function_name {
                    keys.push(key.clone());
                }
                true
            });
            keys.into_iter()
                .filter_map(|key| state.entries.remove(&key))
                .collect::<Vec<_>>()
        };
        self.revoke_idle(removed).await;
    }
}
