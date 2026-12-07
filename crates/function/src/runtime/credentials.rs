use crate::{LambdaError, LambdaResult};
use async_trait::async_trait;
use auth::{
    Authority, TemporaryCredentials,
    sts::assume::{AssumeRoleRequest, AssumedRoleCredentials},
};
use model::{cache::ClockCache, time::now_secs};
use parking_lot::Mutex;
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
};

const SESSION_SECONDS: u64 = 3600;
const REFRESH_MARGIN_SECONDS: u64 = 300;
const REFRESH_STRIPES: usize = 64;

#[async_trait]
pub trait RoleAssumer: Send + Sync + 'static {
    async fn assume_execution_role(
        &self,
        role_arn: &str,
        session_name: &str,
    ) -> LambdaResult<AssumedRoleCredentials>;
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
    async fn assume_execution_role(
        &self,
        role_arn: &str,
        session_name: &str,
    ) -> LambdaResult<AssumedRoleCredentials> {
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
            .map_err(LambdaError::from)
    }
}

type Key = (String, String);

struct CacheState {
    entries: ClockCache<Key, Arc<TemporaryCredentials>>,
    generation: u64,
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
            }),
            refresh: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
        }
    }

    pub async fn get(
        &self,
        function_arn: &str,
        role_arn: &str,
        session_name: &str,
    ) -> LambdaResult<Arc<TemporaryCredentials>> {
        let key = (function_arn.to_owned(), role_arn.to_owned());
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let _refresh = self.refresh[(hasher.finish() % REFRESH_STRIPES as u64) as usize]
            .lock()
            .await;
        let generation = {
            let mut state = self.state.lock();
            if let Some(value) = state.entries.get(&key)
                && value.expiration.saturating_sub(now_secs()) > REFRESH_MARGIN_SECONDS
            {
                return Ok(value.clone());
            }
            state.entries.remove(&key);
            state.generation
        };
        let assumed = self
            .assumer
            .assume_execution_role(role_arn, session_name)
            .await?;
        let creds = Arc::new(assumed.credentials);
        if creds.expiration <= now_secs() {
            return Err(LambdaError::Service(
                "STS returned expired execution credentials".into(),
            ));
        }
        let mut state = self.state.lock();
        if generation == state.generation {
            state.entries.insert(key, creds.clone());
        }
        Ok(creds)
    }

    /// Evict all role associations for this function and fence in-flight cache fills.
    pub fn invalidate(&self, function_arn: &str) {
        let mut state = self.state.lock();
        state.generation = state.generation.wrapping_add(1);
        state.entries.retain(|(arn, _), _| arn != function_arn);
    }
}
