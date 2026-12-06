//! SaaS-scale indexed role-only `AuthzStore` backed by `StateStore` (`authz` & `authz-resource`).
//!
//! Enforces `AuthzQuotas` via atomic `u64` counters (`O(1)` — zero prefix scans), CAS-bumps
//! `authz/v1/epoch` atomically on every mutation, supports cursor-paginated listing (`<= 1000`),
//! enforces root-authored namespace boundaries & non-root delegation, and refuses startup if
//! legacy `auth/v1/rbac/policy` or `auth/v1/mapping/*` keys exist.

mod entities;
mod listing;

use super::types::{
    ActorAuthority, MAX_AUTHZ_RECORD_BYTES, NamespaceCounts, NamespaceRecord, UpsertNamespaceInput,
    validate_optional_text,
};
use crate::cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate};
use contracts::{
    StateCondition, StateMutation, StateStore, StateValue,
    authz::{
        AuthzQuotas, MAX_AUTHZ_LIST_PAGE_SIZE, PolicyKind, compile_policy, validate_namespace,
    },
};
use model::{ChunkId, Error, Result, time::now_secs};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;

/// Canonical `authz` state key storing the monotonic 8-byte big-endian `u64` authz epoch.
pub const AUTHZ_EPOCH_KEY: &str = "authz/v1/epoch";
/// Atomic `O(1)` cluster namespace count key (`u64` big-endian).
pub const AUTHZ_NS_COUNT_KEY: &str = "authz/v1/meta/ns_count";
pub(super) const NS_PREFIX: &str = "authz/v1/ns/";
pub(super) const RESOURCE_S3_PREFIX: &str = "authz-resource/v1/s3/";
const LEGACY_RBAC_POLICY_KEY: &str = "auth/v1/rbac/policy";
const LEGACY_MAPPING_PREFIX: &str = "auth/v1/mapping/";

/// Decode an 8-byte big-endian `u64` `authz/v1/epoch` record.
pub fn decode_authz_epoch(bytes: &[u8]) -> Result<u64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("authz epoch record must be exactly 8 bytes".into()))?;
    Ok(u64::from_be_bytes(arr))
}

pub(super) fn ns_key(ns: &str) -> String {
    format!("{NS_PREFIX}{ns}")
}

pub(super) fn ns_counts_key(ns: &str) -> String {
    format!("{NS_PREFIX}{ns}/meta/counts")
}

pub(super) fn policy_key(ns: &str, name: &str) -> String {
    format!("{NS_PREFIX}{ns}/policy/{name}")
}

pub(super) fn role_key(ns: &str, name: &str) -> String {
    format!("{NS_PREFIX}{ns}/role/{name}")
}

pub(super) fn resource_s3_key(bucket: &str) -> String {
    format!("{RESOURCE_S3_PREFIX}{bucket}")
}

pub(super) fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(Error::backend)?;
    if bytes.len() > MAX_AUTHZ_RECORD_BYTES {
        return Err(Error::InvalidArgument(
            "authz record exceeds 128 KiB limit".into(),
        ));
    }
    Ok(bytes)
}

pub(super) fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_AUTHZ_RECORD_BYTES {
        return Err(Error::Corruption("authz record exceeds 128 KiB".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("corrupt authz JSON record".into()))
}

pub(super) fn load_u64_counter(
    store: &dyn StateStore,
    key: &str,
) -> Result<(u64, Option<StateValue>)> {
    match store.load(key)? {
        Some(raw) => Ok((decode_authz_epoch(&raw)?, Some(raw))),
        None => Ok((0, None)),
    }
}

pub(super) fn condition_for(raw: Option<&StateValue>) -> StateCondition {
    match raw {
        Some(bytes) => StateCondition::Revision(ChunkId::from_bytes(bytes)),
        None => StateCondition::Missing,
    }
}

/// Fail-closed startup guard refusing legacy `auth/v1/rbac/policy` or `auth/v1/mapping/*` keys.
pub fn verify_no_legacy_rbac_keys(store: &dyn StateStore) -> Result<()> {
    if store.load(LEGACY_RBAC_POLICY_KEY)?.is_some() {
        return Err(Error::InvalidArgument(
            "legacy auth/v1/rbac/policy key detected; pure role-only authz refuses startup".into(),
        ));
    }
    if !store.list(LEGACY_MAPPING_PREFIX, None, 1)?.keys.is_empty() {
        return Err(Error::InvalidArgument(
            "legacy auth/v1/mapping/* key detected; pure role-only authz refuses startup".into(),
        ));
    }
    Ok(())
}

/// Indexed pure role-only authorization store backed by `StateStore`.
pub struct AuthzStore {
    pub(super) authz: Arc<dyn StateStore>,
    pub(super) resources: Arc<dyn StateStore>,
    pub(super) quotas: AuthzQuotas,
}

impl AuthzStore {
    pub fn new(
        authz: Arc<dyn StateStore>,
        resources: Arc<dyn StateStore>,
        quotas: AuthzQuotas,
    ) -> Result<Self> {
        quotas.validate()?;
        Ok(Self {
            authz,
            resources,
            quotas,
        })
    }

    pub fn quotas(&self) -> AuthzQuotas {
        self.quotas
    }

    pub fn verify_no_legacy_rbac_keys(&self) -> Result<()> {
        verify_no_legacy_rbac_keys(self.authz.as_ref())
    }

    pub fn epoch(&self) -> Result<u64> {
        Ok(load_u64_counter(self.authz.as_ref(), AUTHZ_EPOCH_KEY)?.0)
    }

    #[cfg(test)]
    pub fn namespace_count(&self) -> Result<u64> {
        Ok(load_u64_counter(self.authz.as_ref(), AUTHZ_NS_COUNT_KEY)?.0)
    }

    #[cfg(test)]
    pub fn namespace_counts(&self, ns: &str) -> Result<Option<NamespaceCounts>> {
        validate_namespace(ns)?;
        self.load_json(&ns_counts_key(ns))
    }

    pub(super) fn load_json<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        self.authz
            .load(key)?
            .map(|raw| decode_json(&raw))
            .transpose()
    }

    pub(super) fn load_json_with_raw<T: DeserializeOwned>(
        &self,
        store: &dyn StateStore,
        key: &str,
    ) -> Result<Option<(T, StateValue)>> {
        store
            .load(key)?
            .map(|raw| decode_json(&raw).map(|v| (v, raw)))
            .transpose()
    }

    pub(super) fn bump_epoch_mutation(&self) -> Result<(u64, StateMutation)> {
        let (cur, raw) = load_u64_counter(self.authz.as_ref(), AUTHZ_EPOCH_KEY)?;
        let next = cur.saturating_add(1);
        Ok((
            next,
            StateMutation {
                key: AUTHZ_EPOCH_KEY.to_owned(),
                condition: condition_for(raw.as_ref()),
                value: Some(next.to_be_bytes().to_vec()),
            },
        ))
    }

    pub(super) fn bump_epoch_alone(&self) -> Result<u64> {
        cas_mutate(
            self.authz.as_ref(),
            DEFAULT_CAS_RETRIES,
            "authz epoch CAS contention",
            || {
                let (next, mutn) = self.bump_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![mutn],
                    output: next,
                })
            },
        )
    }

    pub(super) fn effective_page_limit(&self, limit: usize) -> usize {
        limit
            .clamp(1, MAX_AUTHZ_LIST_PAGE_SIZE)
            .min(self.quotas.max_list_page_size.max(1))
    }

    /// Create or update a namespace with atomic `O(1)` `ns_count` quota enforcement and epoch bump.
    pub fn upsert_namespace(
        &self,
        actor: &ActorAuthority,
        input: UpsertNamespaceInput,
    ) -> Result<(NamespaceRecord, u64)> {
        validate_namespace(&input.namespace)?;
        if !actor.can_mutate_namespace(&input.namespace) {
            return Err(Error::Unauthorized);
        }
        validate_optional_text(input.display_name.as_deref(), 128, "invalid display_name")?;
        validate_optional_text(input.description.as_deref(), 512, "invalid description")?;
        if let Some(ref boundary) = input.boundary_policy_json {
            if !actor.is_root_admin {
                return Err(Error::Unauthorized);
            }
            compile_policy(boundary, PolicyKind::Boundary)?;
        }

        let nkey = ns_key(&input.namespace);
        let ckey = ns_counts_key(&input.namespace);
        let now = now_secs();

        cas_mutate(
            self.authz.as_ref(),
            DEFAULT_CAS_RETRIES,
            "authz namespace CAS contention",
            || {
                let existing =
                    self.load_json_with_raw::<NamespaceRecord>(self.authz.as_ref(), &nkey)?;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;

                if let Some((mut prev, prev_raw)) = existing {
                    if !actor.is_root_admin
                        && prev.boundary_policy_json != input.boundary_policy_json
                    {
                        return Err(Error::Unauthorized);
                    }
                    prev.display_name = input.display_name.clone();
                    prev.description = input.description.clone();
                    prev.boundary_policy_json = input.boundary_policy_json.clone();
                    prev.updated_at = now;
                    return Ok(CasStep::Apply {
                        changes: vec![
                            StateMutation {
                                key: nkey.clone(),
                                condition: StateCondition::Revision(ChunkId::from_bytes(&prev_raw)),
                                value: Some(encode_json(&prev)?),
                            },
                            epoch_mut,
                        ],
                        output: (prev, next_epoch),
                    });
                }

                let (ns_count, count_raw) =
                    load_u64_counter(self.authz.as_ref(), AUTHZ_NS_COUNT_KEY)?;
                if self.quotas.max_namespaces > 0 && ns_count >= self.quotas.max_namespaces {
                    return Err(Error::ResourceExhausted(
                        "authz namespace quota exceeded".into(),
                    ));
                }
                let next_count = ns_count
                    .checked_add(1)
                    .ok_or_else(|| Error::Corruption("namespace counter overflow".into()))?;
                let record = NamespaceRecord {
                    namespace: input.namespace.clone(),
                    display_name: input.display_name.clone(),
                    description: input.description.clone(),
                    boundary_policy_json: input.boundary_policy_json.clone(),
                    created_at: now,
                    updated_at: now,
                };
                Ok(CasStep::Apply {
                    changes: vec![
                        StateMutation {
                            key: AUTHZ_NS_COUNT_KEY.to_owned(),
                            condition: condition_for(count_raw.as_ref()),
                            value: Some(next_count.to_be_bytes().to_vec()),
                        },
                        StateMutation {
                            key: nkey.clone(),
                            condition: StateCondition::Missing,
                            value: Some(encode_json(&record)?),
                        },
                        StateMutation {
                            key: ckey.clone(),
                            condition: StateCondition::Missing,
                            value: Some(encode_json(&NamespaceCounts::default())?),
                        },
                        epoch_mut,
                    ],
                    output: (record, next_epoch),
                })
            },
        )
    }

    /// Root-only helper to set or clear a namespace boundary policy (`authz/v1/ns/<ns>`).
    pub fn set_namespace_boundary(
        &self,
        actor: &ActorAuthority,
        namespace: &str,
        boundary_policy_json: Option<String>,
    ) -> Result<(NamespaceRecord, u64)> {
        if !actor.is_root_admin {
            return Err(Error::Unauthorized);
        }
        validate_namespace(namespace)?;
        if let Some(ref json) = boundary_policy_json {
            compile_policy(json, PolicyKind::Boundary)?;
        }
        let nkey = ns_key(namespace);
        let now = now_secs();
        cas_mutate(
            self.authz.as_ref(),
            DEFAULT_CAS_RETRIES,
            "authz boundary CAS contention",
            || {
                let Some((mut record, raw)) =
                    self.load_json_with_raw::<NamespaceRecord>(self.authz.as_ref(), &nkey)?
                else {
                    return Err(Error::NotFound);
                };
                record.boundary_policy_json = boundary_policy_json.clone();
                record.updated_at = now;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![
                        StateMutation {
                            key: nkey.clone(),
                            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
                            value: Some(encode_json(&record)?),
                        },
                        epoch_mut,
                    ],
                    output: (record, next_epoch),
                })
            },
        )
    }

    pub fn get_namespace(&self, ns: &str) -> Result<Option<NamespaceRecord>> {
        validate_namespace(ns)?;
        self.load_json(&ns_key(ns))
    }

    /// Delete an empty non-root namespace, decrementing `ns_count` and bumping `epoch` atomically.
    pub fn delete_namespace(&self, actor: &ActorAuthority, ns: &str) -> Result<u64> {
        validate_namespace(ns)?;
        if !actor.is_root_admin {
            return Err(Error::Unauthorized);
        }
        if ns == "root" {
            return Err(Error::InvalidArgument(
                "cannot delete root namespace".into(),
            ));
        }
        let nkey = ns_key(ns);
        let ckey = ns_counts_key(ns);

        cas_mutate(
            self.authz.as_ref(),
            DEFAULT_CAS_RETRIES,
            "authz namespace delete contention",
            || {
                let Some((_, ns_raw)) =
                    self.load_json_with_raw::<NamespaceRecord>(self.authz.as_ref(), &nkey)?
                else {
                    return Err(Error::NotFound);
                };
                let (counts, counts_raw) = self
                    .load_json_with_raw::<NamespaceCounts>(self.authz.as_ref(), &ckey)?
                    .ok_or_else(|| Error::Corruption("missing namespace counts".into()))?;
                if counts.policies > 0 || counts.roles > 0 {
                    return Err(Error::Conflict(
                        "namespace still contains policies or roles".into(),
                    ));
                }
                let (ns_count, ns_count_raw) =
                    load_u64_counter(self.authz.as_ref(), AUTHZ_NS_COUNT_KEY)?;
                let next_count = ns_count
                    .checked_sub(1)
                    .ok_or_else(|| Error::Corruption("namespace counter underflow".into()))?;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![
                        StateMutation {
                            key: AUTHZ_NS_COUNT_KEY.to_owned(),
                            condition: condition_for(ns_count_raw.as_ref()),
                            value: Some(next_count.to_be_bytes().to_vec()),
                        },
                        StateMutation {
                            key: nkey.clone(),
                            condition: StateCondition::Revision(ChunkId::from_bytes(&ns_raw)),
                            value: None,
                        },
                        StateMutation {
                            key: ckey.clone(),
                            condition: StateCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                            value: None,
                        },
                        epoch_mut,
                    ],
                    output: next_epoch,
                })
            },
        )
    }
}
