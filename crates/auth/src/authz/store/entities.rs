//! Policy, Role, Bucket Resource Policy CRUD, bundle resolution, and cursor-paginated listing.

use super::{
    AuthzStore, bucket_owner_s3_key, condition_for, decode_json, encode_json, ns_counts_key,
    policy_key, resource_s3_key, role_key,
};
use crate::authz::types::{
    ActorAuthority, BucketOwnerRecord, MAX_ATTACHED_POLICIES, MAX_SESSION_SECS, MIN_SESSION_SECS,
    ManagedPolicyRecord, NamespaceCounts, NamespaceRecord, PolicyRef, ResolvedRoleBundle,
    ResourcePolicyRecord, RoleRecord, UpsertPolicyInput, UpsertResourcePolicyInput,
    UpsertRoleInput, validate_optional_text,
};
use crate::cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate};
use crate::table_store::{AuthRecordMutation, RecordCondition};
use contracts::{
    authz::{
        PolicyKind, canonical_role_key, compile_policy, validate_namespace, validate_policy_name,
        validate_role_name,
    },
    validation::validate_bucket_name,
};
use model::{ChunkId, Error, Result, time::now_secs};
use std::{collections::BTreeMap, sync::Arc};

impl AuthzStore {
    /// Create or update a managed IAM policy (`authz/v1/ns/<ns>/policy/<name>`).
    pub fn upsert_policy(
        &self,
        actor: &ActorAuthority,
        input: UpsertPolicyInput,
    ) -> Result<(ManagedPolicyRecord, u64)> {
        validate_namespace(&input.namespace)?;
        validate_policy_name(&input.name)?;
        if !actor.can_mutate_namespace(&input.namespace) {
            return Err(Error::Unauthorized);
        }
        validate_optional_text(input.description.as_deref(), 512, "invalid description")?;
        compile_policy(&input.policy_json, PolicyKind::Managed)?;

        let pkey = policy_key(&input.namespace, &input.name);
        let ckey = ns_counts_key(&input.namespace);
        let now = now_secs();

        cas_mutate(
            &self.authz,
            DEFAULT_CAS_RETRIES,
            "authz policy CAS contention",
            || {
                let existing =
                    self.load_json_with_raw::<ManagedPolicyRecord>(&self.authz, &pkey)?;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;

                if let Some((mut prev, prev_raw)) = existing {
                    prev.description = input.description.clone();
                    prev.policy_json = input.policy_json.clone();
                    prev.version = prev.version.saturating_add(1);
                    prev.updated_at = now;
                    return Ok(CasStep::Apply {
                        changes: vec![
                            AuthRecordMutation::put(
                                pkey.clone(),
                                RecordCondition::Revision(ChunkId::from_bytes(&prev_raw)),
                                encode_json(&prev)?,
                            )
                            .with_epoch(next_epoch),
                            epoch_mut,
                        ],
                        output: (prev, next_epoch),
                    });
                }

                let Some((mut counts, counts_raw)) =
                    self.load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                else {
                    return Err(Error::NotFound);
                };
                if self.quotas.max_policies_per_namespace > 0
                    && counts.policies >= self.quotas.max_policies_per_namespace
                {
                    return Err(Error::ResourceExhausted(
                        "authz policy quota exceeded for namespace".into(),
                    ));
                }
                counts.policies = counts
                    .policies
                    .checked_add(1)
                    .ok_or_else(|| Error::Corruption("policy counter overflow".into()))?;
                let record = ManagedPolicyRecord {
                    namespace: input.namespace.clone(),
                    name: input.name.clone(),
                    description: input.description.clone(),
                    policy_json: input.policy_json.clone(),
                    version: 1,
                    created_at: now,
                    updated_at: now,
                };
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            ckey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                            encode_json(&counts)?,
                        ),
                        AuthRecordMutation::put(
                            pkey.clone(),
                            RecordCondition::Missing,
                            encode_json(&record)?,
                        )
                        .with_epoch(next_epoch),
                        epoch_mut,
                    ],
                    output: (record, next_epoch),
                })
            },
        )
    }

    pub fn get_policy(&self, ns: &str, name: &str) -> Result<Option<ManagedPolicyRecord>> {
        validate_namespace(ns)?;
        validate_policy_name(name)?;
        self.load_json(&policy_key(ns, name))
    }

    pub fn delete_policy(&self, actor: &ActorAuthority, ns: &str, name: &str) -> Result<u64> {
        validate_namespace(ns)?;
        validate_policy_name(name)?;
        if !actor.can_mutate_namespace(ns) {
            return Err(Error::Unauthorized);
        }
        let pkey = policy_key(ns, name);
        let ckey = ns_counts_key(ns);

        cas_mutate(
            &self.authz,
            DEFAULT_CAS_RETRIES,
            "authz policy delete contention",
            || {
                let Some((_, raw)) =
                    self.load_json_with_raw::<ManagedPolicyRecord>(&self.authz, &pkey)?
                else {
                    return Err(Error::NotFound);
                };
                let (mut counts, counts_raw) = self
                    .load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                    .ok_or_else(|| Error::Corruption("missing namespace counts".into()))?;
                counts.policies = counts
                    .policies
                    .checked_sub(1)
                    .ok_or_else(|| Error::Corruption("policy counter underflow".into()))?;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            ckey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                            encode_json(&counts)?,
                        ),
                        AuthRecordMutation::delete(
                            pkey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        ),
                        epoch_mut,
                    ],
                    output: next_epoch,
                })
            },
        )
    }

    fn validate_and_normalize_role_refs(
        &self,
        actor: &ActorAuthority,
        input: &UpsertRoleInput,
    ) -> Result<(Vec<String>, Option<String>)> {
        if input.attached_policies.len() > MAX_ATTACHED_POLICIES {
            return Err(Error::InvalidArgument(
                "role attached_policies exceeds limit of 20".into(),
            ));
        }
        let mut attached = Vec::with_capacity(input.attached_policies.len());
        for raw_ref in &input.attached_policies {
            let pref = PolicyRef::parse(raw_ref, &input.namespace)?;
            if !actor.can_attach_policy(&input.namespace, &pref.namespace, &pref.name) {
                return Err(Error::Unauthorized);
            }
            if self
                .authz
                .load(&policy_key(&pref.namespace, &pref.name))?
                .is_none()
            {
                return Err(Error::InvalidArgument(
                    format!(
                        "referenced managed policy '{}' not found",
                        pref.canonical_string()
                    )
                    .into(),
                ));
            }
            let canon = pref.canonical_string();
            if !attached.contains(&canon) {
                attached.push(canon);
            }
        }
        let boundary = if let Some(ref raw_pb) = input.permission_boundary {
            let pref = PolicyRef::parse(raw_pb, &input.namespace)?;
            if !actor.can_attach_policy(&input.namespace, &pref.namespace, &pref.name) {
                return Err(Error::Unauthorized);
            }
            if self
                .authz
                .load(&policy_key(&pref.namespace, &pref.name))?
                .is_none()
            {
                return Err(Error::InvalidArgument(
                    format!(
                        "referenced permission_boundary '{}' not found",
                        pref.canonical_string()
                    )
                    .into(),
                ));
            }
            Some(pref.canonical_string())
        } else {
            None
        };
        Ok((attached, boundary))
    }

    /// Create or update an IAM Role (`authz/v1/ns/<ns>/role/<name>`).
    pub fn upsert_role(
        &self,
        actor: &ActorAuthority,
        input: UpsertRoleInput,
    ) -> Result<(RoleRecord, u64)> {
        validate_namespace(&input.namespace)?;
        validate_role_name(&input.name)?;
        if !actor.can_mutate_namespace(&input.namespace) {
            return Err(Error::Unauthorized);
        }
        validate_optional_text(input.description.as_deref(), 512, "invalid description")?;
        if !(MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&input.max_session_secs) {
            return Err(Error::InvalidArgument(
                "role max_session_secs must be within 300..=43200".into(),
            ));
        }
        compile_policy(&input.trust_policy_json, PolicyKind::RoleTrust)?;
        if let Some(ref inline_json) = input.inline_policy_json {
            compile_policy(inline_json, PolicyKind::Inline)?;
        }
        let (attached_policies, permission_boundary) =
            self.validate_and_normalize_role_refs(actor, &input)?;

        let rkey = role_key(&input.namespace, &input.name);
        let ckey = ns_counts_key(&input.namespace);
        let now = now_secs();

        cas_mutate(
            &self.authz,
            DEFAULT_CAS_RETRIES,
            "authz role CAS contention",
            || {
                let existing = self.load_json_with_raw::<RoleRecord>(&self.authz, &rkey)?;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;

                if let Some((mut prev, prev_raw)) = existing {
                    prev.description = input.description.clone();
                    prev.trust_policy_json = input.trust_policy_json.clone();
                    prev.attached_policies = attached_policies.clone();
                    prev.inline_policy_json = input.inline_policy_json.clone();
                    prev.permission_boundary = permission_boundary.clone();
                    prev.max_session_secs = input.max_session_secs;
                    prev.allow_console_admin = input.allow_console_admin;
                    prev.enabled = input.enabled;
                    prev.updated_at = now;
                    return Ok(CasStep::Apply {
                        changes: vec![
                            AuthRecordMutation::put(
                                rkey.clone(),
                                RecordCondition::Revision(ChunkId::from_bytes(&prev_raw)),
                                encode_json(&prev)?,
                            )
                            .with_epoch(next_epoch),
                            epoch_mut,
                        ],
                        output: (prev, next_epoch),
                    });
                }

                let Some((mut counts, counts_raw)) =
                    self.load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                else {
                    return Err(Error::NotFound);
                };
                if self.quotas.max_roles_per_namespace > 0
                    && counts.roles >= self.quotas.max_roles_per_namespace
                {
                    return Err(Error::ResourceExhausted(
                        "authz role quota exceeded for namespace".into(),
                    ));
                }
                counts.roles = counts
                    .roles
                    .checked_add(1)
                    .ok_or_else(|| Error::Corruption("role counter overflow".into()))?;
                let record = RoleRecord {
                    namespace: input.namespace.clone(),
                    name: input.name.clone(),
                    description: input.description.clone(),
                    trust_policy_json: input.trust_policy_json.clone(),
                    attached_policies: attached_policies.clone(),
                    inline_policy_json: input.inline_policy_json.clone(),
                    permission_boundary: permission_boundary.clone(),
                    max_session_secs: input.max_session_secs,
                    allow_console_admin: input.allow_console_admin,
                    enabled: input.enabled,
                    created_at: now,
                    updated_at: now,
                };
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            ckey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                            encode_json(&counts)?,
                        ),
                        AuthRecordMutation::put(
                            rkey.clone(),
                            RecordCondition::Missing,
                            encode_json(&record)?,
                        )
                        .with_epoch(next_epoch),
                        epoch_mut,
                    ],
                    output: (record, next_epoch),
                })
            },
        )
    }

    pub fn get_role(&self, ns: &str, name: &str) -> Result<Option<RoleRecord>> {
        validate_namespace(ns)?;
        validate_role_name(name)?;
        self.load_json(&role_key(ns, name))
    }

    /// O(1) role resolution accepting `arn:{aws,gamja}:iam::<ns|000000000000>:role/<name>`.
    pub fn resolve_role_by_arn(&self, role_arn: &str) -> Result<Option<RoleRecord>> {
        let (ns, name) = canonical_role_key(role_arn)?;
        self.get_role(&ns, &name)
    }

    pub fn delete_role(&self, actor: &ActorAuthority, ns: &str, name: &str) -> Result<u64> {
        validate_namespace(ns)?;
        validate_role_name(name)?;
        if !actor.can_mutate_namespace(ns) {
            return Err(Error::Unauthorized);
        }
        let rkey = role_key(ns, name);
        let ckey = ns_counts_key(ns);

        cas_mutate(
            &self.authz,
            DEFAULT_CAS_RETRIES,
            "authz role delete contention",
            || {
                let Some((_, raw)) = self.load_json_with_raw::<RoleRecord>(&self.authz, &rkey)?
                else {
                    return Err(Error::NotFound);
                };
                let (mut counts, counts_raw) = self
                    .load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                    .ok_or_else(|| Error::Corruption("missing namespace counts".into()))?;
                counts.roles = counts
                    .roles
                    .checked_sub(1)
                    .ok_or_else(|| Error::Corruption("role counter underflow".into()))?;
                let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            ckey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                            encode_json(&counts)?,
                        ),
                        AuthRecordMutation::delete(
                            rkey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        ),
                        epoch_mut,
                    ],
                    output: next_epoch,
                })
            },
        )
    }

    /// Create or update an S3 bucket resource policy (`authz-resource/v1/s3/<bucket>`).
    pub fn put_resource_policy(
        &self,
        actor: &ActorAuthority,
        input: UpsertResourcePolicyInput,
    ) -> Result<(ResourcePolicyRecord, u64)> {
        validate_bucket_name(&input.bucket)?;
        validate_namespace(&input.authoring_namespace)?;
        if !actor.can_mutate_namespace(&input.authoring_namespace) {
            return Err(Error::Unauthorized);
        }
        compile_policy(&input.policy_json, PolicyKind::Resource)?;
        let rkey = resource_s3_key(&input.bucket);
        let record = ResourcePolicyRecord {
            bucket: input.bucket,
            authoring_namespace: input.authoring_namespace,
            policy_json: input.policy_json,
            updated_at: now_secs(),
        };
        let encoded = encode_json(&record)?;
        let epoch = cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz resource policy CAS contention",
            || {
                let existing =
                    self.load_json_with_raw::<ResourcePolicyRecord>(&self.resources, &rkey)?;
                let condition = condition_for(existing.as_ref().map(|(_, r)| r));
                let (next_epoch, epoch_mut) = self.bump_resource_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(rkey.clone(), condition, encoded.clone())
                            .with_epoch(next_epoch),
                        epoch_mut,
                    ],
                    output: next_epoch,
                })
            },
        )?;
        Ok((record, epoch))
    }

    pub fn get_resource_policy(&self, bucket: &str) -> Result<Option<ResourcePolicyRecord>> {
        validate_bucket_name(bucket)?;
        self.resources
            .load(&resource_s3_key(bucket))?
            .map(|raw| decode_json(&raw))
            .transpose()
    }

    pub fn delete_resource_policy(&self, actor: &ActorAuthority, bucket: &str) -> Result<u64> {
        validate_bucket_name(bucket)?;
        let rkey = resource_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz resource policy delete contention",
            || {
                let Some((existing, raw)) =
                    self.load_json_with_raw::<ResourcePolicyRecord>(&self.resources, &rkey)?
                else {
                    return Err(Error::NotFound);
                };
                if !actor.can_mutate_namespace(&existing.authoring_namespace) {
                    return Err(Error::Unauthorized);
                }
                let (next_epoch, epoch_mut) = self.bump_resource_epoch_mutation()?;
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::delete(
                            rkey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        ),
                        epoch_mut,
                    ],
                    output: next_epoch,
                })
            },
        )
    }

    /// Persist immutable S3 bucket ownership (`authz-bucket-owner/v1/s3/<bucket>`) on bucket
    /// creation. Fails with `Error::Conflict` if an ownership record already exists for a
    /// different namespace.
    pub fn record_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
    ) -> Result<BucketOwnerRecord> {
        validate_bucket_name(bucket)?;
        validate_namespace(owner_namespace)?;
        let key = bucket_owner_s3_key(bucket);
        let record = BucketOwnerRecord {
            bucket: bucket.to_owned(),
            owner_namespace: owner_namespace.to_owned(),
            created_at: now_secs(),
        };
        let encoded = encode_json(&record)?;
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner CAS contention",
            || {
                if let Some((existing, _)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                {
                    if existing.owner_namespace == owner_namespace {
                        return Ok(CasStep::Done(existing));
                    }
                    return Err(Error::Conflict(
                        "bucket ownership is already bound to another namespace".into(),
                    ));
                }
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Missing,
                        encoded.clone(),
                    )],
                    output: record.clone(),
                })
            },
        )
    }

    /// Load persistent S3 bucket ownership (`None` when ownership has not been recorded).
    pub fn get_bucket_owner(&self, bucket: &str) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        self.resources
            .load(&bucket_owner_s3_key(bucket))?
            .map(|raw| decode_json(&raw))
            .transpose()
    }

    /// Remove persistent S3 bucket ownership when the bucket itself is deleted (idempotent).
    pub fn delete_bucket_owner(&self, bucket: &str) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner delete contention",
            || {
                let Some((_, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::delete(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    )],
                    output: (),
                })
            },
        )
    }

    /// Resolve a role and all attached policies, permission boundary, and authoring namespace boundaries.
    pub fn load_role_bundle(&self, ns: &str, name: &str) -> Result<Option<ResolvedRoleBundle>> {
        let Some(role) = self.get_role(ns, name)? else {
            return Ok(None);
        };
        let mut attached_policies = Vec::with_capacity(role.attached_policies.len());
        let mut boundaries: BTreeMap<String, Arc<NamespaceRecord>> = BTreeMap::new();
        self.load_ns_boundary_cached(&role.namespace, &mut boundaries)?;

        for raw_ref in &role.attached_policies {
            let pref = PolicyRef::parse(raw_ref, &role.namespace)?;
            if let Some(pol) = self.get_policy(&pref.namespace, &pref.name)? {
                self.load_ns_boundary_cached(&pol.namespace, &mut boundaries)?;
                attached_policies.push(pol);
            }
        }
        let permission_boundary = if let Some(ref pb_ref) = role.permission_boundary {
            let pref = PolicyRef::parse(pb_ref, &role.namespace)?;
            self.get_policy(&pref.namespace, &pref.name)?
        } else {
            None
        };
        Ok(Some(ResolvedRoleBundle {
            role,
            attached_policies,
            permission_boundary,
            namespace_boundaries: boundaries,
        }))
    }

    pub(crate) fn load_ns_boundary_cached(
        &self,
        ns: &str,
        out: &mut BTreeMap<String, Arc<NamespaceRecord>>,
    ) -> Result<()> {
        if out.contains_key(ns) {
            return Ok(());
        }
        if let Some(rec) = self.get_namespace(ns)? {
            out.insert(ns.to_owned(), Arc::new(rec));
        }
        Ok(())
    }
}
