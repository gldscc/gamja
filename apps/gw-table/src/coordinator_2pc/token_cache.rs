//! Sharded CLOCK-evicted idempotency token cache and payload digest verification for 2PC.

use crate::{
    error::{DynamoError, DynamoErrorCode},
    gateway::gateway_backend::ShardedClockCache,
};
use contracts::table::{TransactWriteReq, TransactWriteResp};
use sha2::{Digest, Sha256};

pub(super) const MAX_TOKEN_CACHE: usize = 4096;

#[derive(Clone)]
struct CachedTokenOutcome {
    digest: [u8; 32],
    resp: TransactWriteResp,
}

/// Sharded lock-partitioned cache mapping `ClientRequestToken` to its committed outcome and digest.
pub(super) struct IdempotencyTokenCache {
    cache: ShardedClockCache<String, CachedTokenOutcome>,
}

impl IdempotencyTokenCache {
    pub(super) fn new() -> Self {
        Self {
            cache: ShardedClockCache::new(MAX_TOKEN_CACHE),
        }
    }

    pub(super) fn lookup(
        &self,
        token: &str,
        req_digest: [u8; 32],
    ) -> std::result::Result<Option<TransactWriteResp>, DynamoError> {
        let Some(cached) = self.cache.get(token) else {
            return Ok(None);
        };
        if cached.digest != req_digest {
            return Err(DynamoError::new(
                DynamoErrorCode::IdempotentParameterMismatchException,
                "ClientRequestToken reused with different transaction payload",
            ));
        }
        Ok(Some(cached.resp))
    }

    pub(super) fn insert(&self, token: String, digest: [u8; 32], resp: TransactWriteResp) {
        self.cache
            .insert(token, CachedTokenOutcome { digest, resp });
    }

    #[cfg(test)]
    pub(super) fn total_capacity(&self) -> usize {
        self.cache.total_capacity()
    }
}

pub(super) fn request_digest(req: &TransactWriteReq) -> std::result::Result<[u8; 32], DynamoError> {
    let bytes = serde_json::to_vec(req)
        .map_err(|e| DynamoError::validation(format!("invalid transaction payload: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}
