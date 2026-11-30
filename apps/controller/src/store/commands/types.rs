use contracts::{
    agent::NodeState,
    controller::AuditEntry,
    events::{HookConfig, HookEventFilter, HookTargetPreset, HookUpsertRequest, mask_secret},
    ops::{
        ExternalAuthConfig, ExternalAuthUpsertReq, OidcExternalAuthConfig, OidcPreset,
        SamlExternalAuthConfig, ScimExternalAuthConfig, WorkloadOidcIssuerConfig,
    },
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

const fn default_cluster_epoch() -> u64 {
    1
}

const fn default_true() -> bool {
    true
}

/// Persisted webhook target configuration (`HOOK_CONFIGS` table); `Debug` redacts `secret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredHookConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preset: HookTargetPreset,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dedup_window_secs: u64,
    #[serde(default)]
    pub filter: HookEventFilter,
}

impl StoredHookConfig {
    pub fn from_upsert(req: &HookUpsertRequest) -> Self {
        Self {
            id: req.id.clone(),
            name: req.name.clone(),
            preset: req.preset,
            url: req.url.clone(),
            secret: req.secret.clone(),
            enabled: req.enabled,
            dedup_window_secs: req.dedup_window_secs,
            filter: req.filter.clone(),
        }
    }

    pub fn to_upsert_request(&self) -> HookUpsertRequest {
        HookUpsertRequest {
            id: self.id.clone(),
            name: self.name.clone(),
            preset: self.preset,
            url: self.url.clone(),
            secret: self.secret.clone(),
            enabled: self.enabled,
            dedup_window_secs: self.dedup_window_secs,
            filter: self.filter.clone(),
        }
    }

    pub fn to_masked_config(&self) -> HookConfig {
        HookConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            preset: self.preset,
            url: self.url.clone(),
            secret_masked: self.secret.as_deref().map(mask_secret),
            enabled: self.enabled,
            dedup_window_secs: self.dedup_window_secs,
            filter: self.filter.clone(),
        }
    }
}

impl fmt::Debug for StoredHookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredHookConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("preset", &self.preset)
            .field("url", &self.url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("enabled", &self.enabled)
            .field("dedup_window_secs", &self.dedup_window_secs)
            .field("filter", &self.filter)
            .finish()
    }
}

/// Persisted OIDC configuration with unmasked secret redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredOidcAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub preset: OidcPreset,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub admin_claim: String,
    #[serde(default)]
    pub admin_value: String,
}

impl fmt::Debug for StoredOidcAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredOidcAuthConfig")
            .field("enabled", &self.enabled)
            .field("preset", &self.preset)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("admin_claim", &self.admin_claim)
            .field("admin_value", &self.admin_value)
            .finish()
    }
}

/// Persisted SCIM 2.0 auth configuration holding only a BLAKE3 token hash + masked preview.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredScimAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_masked: Option<String>,
}

impl fmt::Debug for StoredScimAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredScimAuthConfig")
            .field("enabled", &self.enabled)
            .field("token_hash", &self.token_hash.as_ref().map(|_| "[HASH]"))
            .field("token_masked", &self.token_masked)
            .finish()
    }
}

/// Durable External Auth configuration (`OPS_STATE` table); secrets never appear in `Debug` or API getters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredExternalAuthConfig {
    #[serde(default)]
    pub oidc: StoredOidcAuthConfig,
    #[serde(default)]
    pub saml: SamlExternalAuthConfig,
    #[serde(default)]
    pub scim: StoredScimAuthConfig,
    #[serde(default)]
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl StoredExternalAuthConfig {
    pub fn from_upsert(req: &ExternalAuthUpsertReq, prev: &Self, now_ms: u64) -> Self {
        let secret = match &req.oidc.client_secret {
            Some(s) if !s.is_empty() => Some(s.clone()),
            _ => prev.oidc.client_secret.clone(),
        };
        Self {
            oidc: StoredOidcAuthConfig {
                enabled: req.oidc.enabled,
                preset: req.oidc.preset,
                issuer_url: req.oidc.issuer_url.trim().to_owned(),
                client_id: req.oidc.client_id.trim().to_owned(),
                client_secret: secret,
                admin_claim: req.oidc.admin_claim.trim().to_owned(),
                admin_value: req.oidc.admin_value.trim().to_owned(),
            },
            saml: SamlExternalAuthConfig {
                enabled: req.saml.enabled,
                idp_metadata_url: req
                    .saml
                    .idp_metadata_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                idp_metadata_xml: req
                    .saml
                    .idp_metadata_xml
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                sp_entity_id: req
                    .saml
                    .sp_entity_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                acs_url: None,
            },
            scim: StoredScimAuthConfig {
                enabled: req.scim.enabled,
                token_hash: prev.scim.token_hash.clone(),
                token_masked: prev.scim.token_masked.clone(),
            },
            workload_oidc_issuers: req
                .workload_oidc_issuers
                .iter()
                .map(WorkloadOidcIssuerConfig::normalized)
                .collect(),
            updated_at_ms: now_ms,
        }
    }

    pub fn to_masked_config(&self) -> ExternalAuthConfig {
        ExternalAuthConfig {
            oidc: OidcExternalAuthConfig {
                enabled: self.oidc.enabled,
                preset: self.oidc.preset,
                issuer_url: self.oidc.issuer_url.clone(),
                client_id: self.oidc.client_id.clone(),
                client_secret_masked: self.oidc.client_secret.as_deref().map(mask_secret),
                admin_claim: self.oidc.admin_claim.clone(),
                admin_value: self.oidc.admin_value.clone(),
            },
            saml: self.saml.clone(),
            scim: ScimExternalAuthConfig {
                enabled: self.scim.enabled,
                token_masked: self.scim.token_masked.clone(),
                scim_endpoint: None,
            },
            workload_oidc_issuers: self.workload_oidc_issuers.clone(),
            updated_at_ms: self.updated_at_ms,
        }
    }
}

/// Durable consensus, discovery revision, and audit-chain cursor persisted in `raft_meta`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftMeta {
    pub current_term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voted_for: Option<ReplicaId>,
    pub committed_order: u64,
    pub applied_order: u64,
    pub applied_term: u64,
    pub revision: u64,
    pub audit_head_seq: u64,
    pub audit_head_hash: [u8; 32],
    #[serde(default)]
    pub next_table_id: u64,
    #[serde(default)]
    pub next_partition_id: u64,
    #[serde(default = "default_cluster_epoch")]
    pub cluster_epoch: u64,
    #[serde(default)]
    pub outbox_head_seq: u64,
}

impl Default for RaftMeta {
    fn default() -> Self {
        Self {
            current_term: 0,
            voted_for: None,
            committed_order: 0,
            applied_order: 0,
            applied_term: 0,
            revision: 0,
            audit_head_seq: 0,
            audit_head_hash: [0; 32],
            next_table_id: 0,
            next_partition_id: 0,
            cluster_epoch: default_cluster_epoch(),
            outbox_head_seq: 0,
        }
    }
}

/// Atomic per-agent role/state update applied alongside a Tier 1 failover or recovery commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRoleUpdate {
    pub replica_id: ReplicaId,
    pub role: ReplicaRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_state: Option<NodeState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<AuthorityTerm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_order: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<u64>,
}

/// Result produced by deterministically applying one `ControllerCommand`.
#[derive(Clone, Debug)]
pub enum ApplyOutcome {
    Ok {
        revision: u64,
        audit: Option<Box<AuditEntry>>,
    },
    Rejected {
        kind: RejectedKind,
        message: String,
    },
    Batch(Vec<ApplyOutcome>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectedKind {
    NotFound,
    Unauthorized,
    Conflict,
    InvalidArgument,
    ResourceExhausted,
}

impl ApplyOutcome {
    pub fn into_result(self) -> Result<(u64, Option<AuditEntry>)> {
        match self {
            Self::Ok { revision, audit } => Ok((revision, audit.map(|b| *b))),
            Self::Rejected { kind, message } => Err(match kind {
                RejectedKind::NotFound => Error::NotFound,
                RejectedKind::Unauthorized => Error::Unauthorized,
                RejectedKind::Conflict => Error::Conflict(message),
                RejectedKind::InvalidArgument => {
                    Error::InvalidArgument("controller state transition rejected")
                }
                RejectedKind::ResourceExhausted => Error::ResourceExhausted(message),
            }),
            Self::Batch(items) => match items.into_iter().last() {
                Some(last) => last.into_result(),
                None => Ok((0, None)),
            },
        }
    }
}
