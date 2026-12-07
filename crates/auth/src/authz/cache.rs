//! Bounded `ShardedWeightedClockCache` caches for compiled IAM policies and `EffectiveSet`s.

use contracts::authz::{CompiledPolicy, EffectiveSet, PolicyKind, compile_policy};
use model::{Result, cache::ShardedWeightedClockCache};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Cache key for pre-indexed [`EffectiveSet`] instances.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EffectiveCacheKey {
    pub principal_or_role_id: String,
    pub authz_epoch: u64,
    pub session_doc_digest: [u8; 32],
    pub resource_bucket: Option<String>,
}

/// Cached pre-indexed [`EffectiveSet`] and its constituent document IDs.
#[derive(Clone, Debug)]
pub struct CachedEffectiveSet {
    pub set: Arc<EffectiveSet>,
    pub doc_ids: Arc<Vec<String>>,
}

/// Bounded byte-budgeted cache of compiled IAM policies and role [`EffectiveSet`]s.
pub struct EffectiveSetCache {
    effective: ShardedWeightedClockCache<EffectiveCacheKey, CachedEffectiveSet>,
    policies: ShardedWeightedClockCache<[u8; 32], Arc<CompiledPolicy>>,
}

impl EffectiveSetCache {
    pub fn new(max_bytes: usize) -> Self {
        let policy_bytes = (max_bytes / 4).max(4096);
        let eff_bytes = max_bytes.saturating_sub(policy_bytes).max(4096);
        Self {
            effective: ShardedWeightedClockCache::with_shards_and_min(eff_bytes, 16, 4096),
            policies: ShardedWeightedClockCache::with_shards_and_min(policy_bytes, 16, 4096),
        }
    }

    pub fn get_effective(&self, key: &EffectiveCacheKey) -> Option<CachedEffectiveSet> {
        self.effective.get(key)
    }

    pub fn insert_effective(
        &self,
        key: EffectiveCacheKey,
        set: Arc<EffectiveSet>,
        doc_ids: Arc<Vec<String>>,
    ) {
        let weight = estimate_effective_set_bytes(&set);
        let _ = self
            .effective
            .insert(key, CachedEffectiveSet { set, doc_ids }, weight);
    }

    pub fn compile_cached(&self, json: &str, kind: PolicyKind) -> Result<Arc<CompiledPolicy>> {
        let key = policy_cache_digest(kind, json);
        if let Some(hit) = self.policies.get(&key) {
            return Ok(hit);
        }
        let compiled = Arc::new(compile_policy(json, kind)?);
        let weight = json.len().saturating_mul(2).max(256);
        let _ = self.policies.insert(key, Arc::clone(&compiled), weight);
        Ok(compiled)
    }

    pub fn clear(&self) {
        self.effective.clear();
        self.policies.clear();
    }

    pub fn effective_len(&self) -> usize {
        self.effective.len()
    }
}

pub(crate) fn policy_cache_digest(kind: PolicyKind, json: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    let tag = match kind {
        PolicyKind::Managed => 1u8,
        PolicyKind::Inline => 2u8,
        PolicyKind::Boundary => 3u8,
        PolicyKind::Resource => 4u8,
        PolicyKind::Session => 5u8,
        PolicyKind::RoleTrust => 6u8,
    };
    h.update([tag]);
    h.update(json.as_bytes());
    h.finalize().into()
}

pub(crate) fn session_digest(
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
    resource_policy_json: Option<&str>,
    resource_policy_namespace: Option<&str>,
) -> [u8; 32] {
    if inline_policy_json.is_none()
        && session_policy_json.is_none()
        && resource_policy_json.is_none()
        && resource_policy_namespace.is_none()
    {
        return [0u8; 32];
    }
    let mut h = Sha256::new();
    if let Some(inline) = inline_policy_json {
        h.update([PolicyKind::Inline as u8]);
        h.update((inline.len() as u64).to_be_bytes());
        h.update(inline.as_bytes());
    }
    if let Some(sess) = session_policy_json {
        h.update([0xff, PolicyKind::Session as u8]);
        h.update((sess.len() as u64).to_be_bytes());
        h.update(sess.as_bytes());
    }
    if let Some(res_pol) = resource_policy_json {
        h.update([0xfe, PolicyKind::Resource as u8]);
        let ns = resource_policy_namespace.unwrap_or("root");
        h.update((ns.len() as u64).to_be_bytes());
        h.update(ns.as_bytes());
        h.update((res_pol.len() as u64).to_be_bytes());
        h.update(res_pol.as_bytes());
    }
    h.finalize().into()
}

fn estimate_effective_set_bytes(set: &EffectiveSet) -> usize {
    set.total_statements()
        .saturating_mul(256)
        .saturating_add(set.total_docs().saturating_mul(128))
        .saturating_add(512)
}
