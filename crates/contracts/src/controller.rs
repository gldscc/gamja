//! Shared control-plane contracts for `gamja-controller:7443`, mTLS PKI enrollment,
//! dynamic agent discovery, join tokens, quorum consensus, guarded admin execution,
//! and the tamper-evident BLAKE3 hash-chained immutable audit log.
//!
//! Pure POD types and validation only: no sockets, filesystem paths, or storage handles.

use crate::{
    agent::{
        AgentStatus, DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest,
        PromoteTermRequest, SealSegmentRequest, StepDownRequest,
    },
    replication::{
        AuthorityTerm, ErasureScheme, MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId,
        ReplicaRole, decode_hex, encode_hex, valid_domain_id,
    },
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr, str::FromStr};

/// Canonical trust-domain prefix for Gamja SPIFFE workload identities.
pub const SPIFFE_TRUST_DOMAIN: &str = "spiffe://gamja.local";

/// Canonical URI prefix preceding `<role>/id/<node_id>`.
pub const SPIFFE_ROLE_PREFIX: &str = "spiffe://gamja.local/role/";

/// Maximum byte length accepted for a SPIFFE `node_id` segment.
pub const MAX_NODE_ID_BYTES: usize = 128;

/// Maximum DNS SAN entries accepted on an enrollment or renewal request.
pub const MAX_CERT_DNS_SANS: usize = 16;

/// Maximum IP SAN entries accepted on an enrollment or renewal request.
pub const MAX_CERT_IP_SANS: usize = 16;

/// Maximum `wait_timeout_ms` accepted for `/v1/ctrl/discover` long-polling (15 seconds).
pub const MAX_DISCOVER_WAIT_MS: u64 = 15_000;

/// Maximum join-token TTL (7 days).
pub const MAX_JOIN_TOKEN_TTL_SECS: u64 = 7 * 24 * 3600;

/// Maximum uses allowed per join token.
pub const MAX_JOIN_TOKEN_USES: u32 = 64;

/// Maximum audit entries returned in one `/v1/ctrl/audit` page.
pub const MAX_AUDIT_PAGE_LIMIT: usize = 256;

/// Bounded ring capacity of the immutable audit log table.
pub const MAX_AUDIT_LOG_RING: usize = 32_768;

/// Maximum length for audit actor/action/target/outcome text fields.
pub const MAX_AUDIT_FIELD_BYTES: usize = 256;

/// Maximum length for audit detail text.
pub const MAX_AUDIT_DETAIL_BYTES: usize = 1024;

/// Maximum length for an uncompressed SEC1 P-256 public key (`0x04 || X || Y`).
pub const P256_UNCOMPRESSED_PUBKEY_LEN: usize = 65;

/// Maximum DER-encoded ECDSA P-256 signature length.
pub const MAX_ECDSA_P256_SIG_LEN: usize = 80;

/// Authenticated cluster workload role encoded in a peer's SPIFFE URI SAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    Agent,
    Controller,
    Console,
    GatewayS3,
    GatewayNfs,
    GatewayRegistry,
    GatewayWebdav,
    CsiNode,
    CsiController,
    CliAdmin,
}

impl PeerRole {
    /// Canonical lowercase SPIFFE path token for this role.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Controller => "controller",
            Self::Console => "console",
            Self::GatewayS3 => "gateway-s3",
            Self::GatewayNfs => "gateway-nfs",
            Self::GatewayRegistry => "gateway-registry",
            Self::GatewayWebdav => "gateway-webdav",
            Self::CsiNode => "csi-node",
            Self::CsiController => "csi-controller",
            Self::CliAdmin => "cli-admin",
        }
    }

    /// Parse a SPIFFE role token (strict lowercase canonical kebab-case).
    pub fn parse(input: &str) -> Option<Self> {
        match input {
            "agent" => Some(Self::Agent),
            "controller" => Some(Self::Controller),
            "console" => Some(Self::Console),
            "gateway-s3" => Some(Self::GatewayS3),
            "gateway-nfs" => Some(Self::GatewayNfs),
            "gateway-registry" => Some(Self::GatewayRegistry),
            "gateway-webdav" => Some(Self::GatewayWebdav),
            "csi-node" => Some(Self::CsiNode),
            "csi-controller" => Some(Self::CsiController),
            "cli-admin" => Some(Self::CliAdmin),
            _ => None,
        }
    }

    /// Format the canonical SPIFFE URI SAN for this role and node identifier.
    pub fn spiffe_uri(self, node_id: &str) -> Result<String> {
        validate_node_id(node_id)?;
        Ok(format!(
            "{SPIFFE_ROLE_PREFIX}{}/id/{node_id}",
            self.as_str()
        ))
    }

    /// Whether certificates issued for this role include `serverAuth` EKU in addition to `clientAuth`.
    pub const fn needs_server_auth(self) -> bool {
        matches!(self, Self::Agent | Self::Controller)
    }
}

impl fmt::Display for PeerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerRole {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or(Error::InvalidArgument("unknown SPIFFE peer role"))
    }
}

/// Validate a SPIFFE workload node identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`).
pub fn validate_node_id(node_id: &str) -> Result<()> {
    if node_id.is_empty()
        || node_id.len() > MAX_NODE_ID_BYTES
        || !node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "SPIFFE node_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes",
        ));
    }
    Ok(())
}

fn validate_sans(dns_names: &[String], ip_addrs: &[String]) -> Result<()> {
    if dns_names.len() > MAX_CERT_DNS_SANS || ip_addrs.len() > MAX_CERT_IP_SANS {
        return Err(Error::InvalidArgument(
            "certificate SAN count exceeds allowed bound",
        ));
    }
    for dns in dns_names {
        if dns.is_empty()
            || dns.len() > 253
            || dns.starts_with('.')
            || dns.ends_with('.')
            || !dns
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid DNS SAN entry"));
        }
    }
    for ip in ip_addrs {
        ip.parse::<IpAddr>()
            .map_err(|_| Error::InvalidArgument("invalid IP SAN entry"))?;
    }
    Ok(())
}

fn validate_pubkey_and_pop(pubkey_sec1: &[u8], pop_signature: &[u8]) -> Result<()> {
    if pubkey_sec1.len() != P256_UNCOMPRESSED_PUBKEY_LEN || pubkey_sec1[0] != 0x04 {
        return Err(Error::InvalidArgument(
            "public key must be a 65-byte uncompressed P-256 SEC1 point",
        ));
    }
    if pop_signature.is_empty() || pop_signature.len() > MAX_ECDSA_P256_SIG_LEN {
        return Err(Error::InvalidArgument(
            "proof-of-possession signature length out of bounds",
        ));
    }
    Ok(())
}

/// First-boot certificate enrollment request submitted over pinned-CA TLS (`POST /v1/ctrl/enroll`).
///
/// The private key never leaves the enrolling node; only the 65-byte uncompressed P-256
/// public key and a proof-of-possession ECDSA signature are transmitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
    #[serde(with = "hex16_serde")]
    pub secret: [u8; 16],
    pub node_id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl EnrollRequest {
    pub fn validate(&self) -> Result<()> {
        if self.token_id == [0; 16] || self.secret == [0; 16] {
            return Err(Error::InvalidArgument(
                "join token ID and secret must be nonzero",
            ));
        }
        validate_node_id(&self.node_id)?;
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Issued certificate bundle returned by `POST /v1/ctrl/enroll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollReply {
    pub cluster_id: String,
    pub role: PeerRole,
    pub node_id: String,
    pub serial: u64,
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Live mTLS certificate renewal request (`POST /v1/ctrl/renew`).
///
/// The controller binds renewal strictly to the caller's already-authenticated mTLS
/// `(role, node_id)` principal while accepting a fresh locally generated P-256 keypair + PoP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl RenewRequest {
    pub fn validate(&self) -> Result<()> {
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Renewed certificate bundle returned by `POST /v1/ctrl/renew`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewReply {
    pub cluster_id: String,
    pub role: PeerRole,
    pub node_id: String,
    pub serial: u64,
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Registered `gamja-agent` node entry tracked in controller quorum state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub replica_id: ReplicaId,
    pub pool_id: String,
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    pub rpc_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<String>,
    pub role: ReplicaRole,
    pub node_state: NodeState,
    pub last_heartbeat_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<AgentStatus>,
}

impl AgentRecord {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()?;
        validate_node_id(&self.node_id)?;
        if self.pool_id.is_empty()
            || self.pool_id.len() > 128
            || self.rpc_addr.is_empty()
            || self.rpc_addr.len() > 256
            || self.rack.len() > 128
        {
            return Err(Error::InvalidArgument("invalid agent topology record"));
        }
        Ok(())
    }
}

/// Quorum-tracked Tier 1 replication group membership and leadership record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaGroupRecord {
    pub group_id: ReplicaGroupId,
    pub leader_replica: ReplicaId,
    pub term: AuthorityTerm,
    pub members: Vec<ReplicaId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure: Option<ErasureScheme>,
    pub last_promotion_ms: u64,
    #[serde(default)]
    pub sub_quorum_fail_closed: bool,
}

impl ReplicaGroupRecord {
    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.leader_replica.validate()?;
        self.term.validate()?;
        if self.members.is_empty() || self.members.len() > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "replica group member count out of bounds",
            ));
        }
        for member in &self.members {
            member.validate()?;
        }
        if !self.members.contains(&self.leader_replica) {
            return Err(Error::InvalidArgument(
                "replica group leader must be listed in members",
            ));
        }
        if let Some(erasure) = self.erasure {
            erasure.validate()?;
        }
        Ok(())
    }
}

/// Dynamic topology discovery request supporting bounded long-polling (`POST /v1/ctrl/discover`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    pub since_revision: u64,
    #[serde(default)]
    pub wait_timeout_ms: u64,
}

impl DiscoverRequest {
    pub fn validate(&self) -> Result<()> {
        if self.wait_timeout_ms > MAX_DISCOVER_WAIT_MS {
            return Err(Error::InvalidArgument(
                "discover wait_timeout_ms exceeds 15s bound",
            ));
        }
        Ok(())
    }
}

/// Current agent & controller topology returned by `POST /v1/ctrl/discover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverReply {
    pub revision: u64,
    pub leader_id: ReplicaId,
    pub leader_addr: String,
    #[serde(default)]
    pub controller_seeds: Vec<String>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default)]
    pub replica_groups: Vec<ReplicaGroupRecord>,
}

/// Periodic agent liveness & status report (`POST /v1/ctrl/heartbeat`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub status: AgentStatus,
}

impl HeartbeatRequest {
    pub fn validate(&self) -> Result<()> {
        self.status.replica_id.validate()?;
        validate_node_id(&self.status.node_id)?;
        if self.status.rpc_addr.is_empty() || self.status.rpc_addr.len() > 256 {
            return Err(Error::InvalidArgument("invalid agent heartbeat rpc_addr"));
        }
        Ok(())
    }
}

/// Controller acknowledgment returned to `POST /v1/ctrl/heartbeat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatReply {
    pub revision: u64,
    pub server_time_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_state: Option<NodeState>,
}

/// Specification for issuing a new one-time or bounded-use `GAMJA_JOIN_TOKEN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenSpec {
    pub role: PeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hint: Option<String>,
    #[serde(default = "default_join_token_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_join_token_max_uses")]
    pub max_uses: u32,
}

const fn default_join_token_ttl_secs() -> u64 {
    3_600
}

const fn default_join_token_max_uses() -> u32 {
    1
}

impl JoinTokenSpec {
    pub fn validate(&self) -> Result<()> {
        if self.ttl_secs == 0 || self.ttl_secs > MAX_JOIN_TOKEN_TTL_SECS {
            return Err(Error::InvalidArgument(
                "join token ttl_secs outside 1..=604800s bound",
            ));
        }
        if self.max_uses == 0 || self.max_uses > MAX_JOIN_TOKEN_USES {
            return Err(Error::InvalidArgument(
                "join token max_uses outside 1..=64 bound",
            ));
        }
        if let Some(hint) = &self.node_hint {
            validate_node_id(hint)?;
        }
        Ok(())
    }
}

/// Non-secret metadata for an issued join token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenSummary {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
    pub role: PeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hint: Option<String>,
    pub created_by: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_uses: u32,
    pub used_count: u32,
    pub revoked: bool,
}

/// Newly issued join token containing the one-time secret string (`gjt1.<id>.<secret>.<pin>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedJoinToken {
    pub token: String,
    pub summary: JoinTokenSummary,
}

/// Request to revoke an existing join token by ID (`POST /v1/ctrl/tokens/revoke`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeJoinTokenRequest {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
}

impl RevokeJoinTokenRequest {
    pub fn validate(&self) -> Result<()> {
        if self.token_id == [0; 16] {
            return Err(Error::InvalidArgument("join token ID must be nonzero"));
        }
        Ok(())
    }
}

/// Health and replication progress of one controller replica in the quorum ensemble.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerPeerStatus {
    pub replica_id: ReplicaId,
    pub node_id: String,
    pub addr: String,
    pub is_leader: bool,
    pub reachable: bool,
    pub durable_order: u64,
}

/// Full cluster-wide control-plane snapshot returned by `POST /v1/ctrl/cluster/snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSnapshot {
    pub cluster_id: String,
    pub revision: u64,
    pub term: AuthorityTerm,
    pub committed_order: u64,
    pub applied_order: u64,
    pub leader_id: ReplicaId,
    pub leader_addr: String,
    pub quorum_size: usize,
    #[serde(default)]
    pub controllers: Vec<ControllerPeerStatus>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default)]
    pub replica_groups: Vec<ReplicaGroupRecord>,
    #[serde(with = "hex32_serde")]
    pub ca_sha256_pin: [u8; 32],
    pub active_join_tokens: usize,
    pub issued_certs_count: usize,
    pub audit_head_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_head_hash: [u8; 32],
    pub captured_at_ms: u64,
}

/// One tamper-evident BLAKE3 hash-chained immutable audit log entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub actor_role: PeerRole,
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_digest: Option<String>,
    pub outcome: String,
    #[serde(default)]
    pub detail: String,
    #[serde(with = "hex32_serde")]
    pub prev_hash: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub entry_hash: [u8; 32],
}

impl AuditEntry {
    /// Compute the deterministic BLAKE3 chain hash for this entry.
    pub fn compute_hash(&self) -> [u8; 32] {
        fn push_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"gamja-audit-v1");
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        push_str(&mut buf, &self.actor);
        push_str(&mut buf, self.actor_role.as_str());
        push_str(&mut buf, &self.action);
        push_str(&mut buf, &self.target);
        match &self.confirmation_digest {
            Some(digest) => {
                buf.push(1);
                push_str(&mut buf, digest);
            }
            None => buf.push(0),
        }
        push_str(&mut buf, &self.outcome);
        push_str(&mut buf, &self.detail);
        buf.extend_from_slice(&self.prev_hash);
        ChunkId::from_bytes(&buf).0
    }

    pub fn verify_self(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(Error::Corruption(
                "audit entry sequence must be >= 1".into(),
            ));
        }
        if self.compute_hash() != self.entry_hash {
            return Err(Error::Corruption(format!(
                "audit entry {} failed BLAKE3 hash integrity check",
                self.seq
            )));
        }
        Ok(())
    }
}

/// Verify continuity and BLAKE3 integrity across a contiguous slice of audit entries.
pub fn verify_audit_chain(
    entries: &[AuditEntry],
    expected_prev_hash: Option<[u8; 32]>,
) -> Result<()> {
    let mut prev_seq: Option<u64> = None;
    let mut prev_hash = expected_prev_hash;
    for entry in entries {
        entry.verify_self()?;
        if let Some(expected_seq) = prev_seq.and_then(|s| s.checked_add(1))
            && entry.seq != expected_seq
        {
            return Err(Error::Corruption(format!(
                "audit log sequence gap: expected {expected_seq}, got {}",
                entry.seq
            )));
        }
        if let Some(expected) = prev_hash
            && entry.prev_hash != expected
        {
            return Err(Error::Corruption(format!(
                "audit log hash-chain broken at seq {}",
                entry.seq
            )));
        }
        prev_seq = Some(entry.seq);
        prev_hash = Some(entry.entry_hash);
    }
    Ok(())
}

/// Request for paginated read-only audit log inspection (`POST /v1/ctrl/audit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListRequest {
    #[serde(default)]
    pub after_seq: u64,
    #[serde(default = "default_audit_limit")]
    pub limit: usize,
}

const fn default_audit_limit() -> usize {
    64
}

impl Default for AuditListRequest {
    fn default() -> Self {
        Self {
            after_seq: 0,
            limit: default_audit_limit(),
        }
    }
}

impl AuditListRequest {
    pub fn validate(&self) -> Result<()> {
        if self.limit == 0 || self.limit > MAX_AUDIT_PAGE_LIMIT {
            return Err(Error::InvalidArgument(
                "audit list limit outside 1..=256 bound",
            ));
        }
        Ok(())
    }
}

/// Paginated audit log response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListReply {
    pub entries: Vec<AuditEntry>,
    pub head_seq: u64,
    #[serde(with = "hex32_serde")]
    pub head_hash: [u8; 32],
    pub has_more: bool,
}

/// Guarded operator administrative command executed and audited by `gamja-controller`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminOpKind {
    IssueJoinToken(JoinTokenSpec),
    RevokeJoinToken {
        #[serde(with = "hex16_serde")]
        token_id: [u8; 16],
    },
    SetNodeState {
        target_node_id: String,
        request: NodeStateRequest,
    },
    TriggerOnlineGc {
        target_node_id: String,
        request: OnlineGcRequest,
    },
    TriggerReconcile {
        target_node_id: String,
    },
    PlannedStepDown {
        target_node_id: String,
        request: StepDownRequest,
    },
    PromoteTerm {
        target_node_id: String,
        request: PromoteTermRequest,
    },
    SealSegment {
        target_node_id: String,
        request: SealSegmentRequest,
    },
    DeviceOp {
        target_node_id: String,
        request: DeviceOpRequest,
    },
}

impl AdminOpKind {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::IssueJoinToken(_) => "join_token_issue",
            Self::RevokeJoinToken { .. } => "join_token_revoke",
            Self::SetNodeState { .. } => "node_state_set",
            Self::TriggerOnlineGc { .. } => "gc_trigger",
            Self::TriggerReconcile { .. } => "repl_reconcile",
            Self::PlannedStepDown { .. } => "repl_step_down",
            Self::PromoteTerm { .. } => "repl_promote",
            Self::SealSegment { .. } => "segment_seal",
            Self::DeviceOp { .. } => "device_op",
        }
    }

    pub fn target_label(&self) -> String {
        match self {
            Self::IssueJoinToken(spec) => spec
                .node_hint
                .clone()
                .unwrap_or_else(|| format!("role:{}", spec.role.as_str())),
            Self::RevokeJoinToken { token_id } => encode_hex(token_id),
            Self::SetNodeState { target_node_id, .. }
            | Self::TriggerOnlineGc { target_node_id, .. }
            | Self::TriggerReconcile { target_node_id }
            | Self::PlannedStepDown { target_node_id, .. }
            | Self::PromoteTerm { target_node_id, .. }
            | Self::SealSegment { target_node_id, .. }
            | Self::DeviceOp { target_node_id, .. } => target_node_id.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::IssueJoinToken(spec) => spec.validate(),
            Self::RevokeJoinToken { token_id } => {
                if *token_id == [0; 16] {
                    return Err(Error::InvalidArgument("join token ID must be nonzero"));
                }
                Ok(())
            }
            Self::SetNodeState {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::TriggerOnlineGc {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::TriggerReconcile { target_node_id } => validate_node_id(target_node_id),
            Self::PlannedStepDown {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::PromoteTerm {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::SealSegment {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::DeviceOp { target_node_id, .. } => validate_node_id(target_node_id),
        }
    }
}

/// Audited administrative execution envelope (`POST /v1/ctrl/admin/execute`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpRequest {
    pub actor: String,
    pub confirmation_digest: String,
    pub op: AdminOpKind,
}

impl AdminOpRequest {
    pub fn validate(&self) -> Result<()> {
        if self.actor.is_empty() || self.actor.len() > MAX_AUDIT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid admin op actor"));
        }
        if self.confirmation_digest.is_empty()
            || self.confirmation_digest.len() > MAX_AUDIT_FIELD_BYTES
        {
            return Err(Error::InvalidArgument(
                "admin op requires a non-empty confirmation_digest",
            ));
        }
        self.op.validate()
    }
}

/// Outcome of an audited administrative operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpReply {
    pub ok: bool,
    pub audit_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_hash: [u8; 32],
    pub outcome: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<String>,
}

/// Emergency break-glass sub-quorum manual recovery request (`POST /v1/ctrl/admin/force-recover`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForceRecoverRequest {
    pub group_id: ReplicaGroupId,
    pub target_replica: ReplicaId,
    pub confirm_subquorum_recovery: bool,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub reason: String,
}

impl ForceRecoverRequest {
    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.target_replica.validate()?;
        if !self.confirm_subquorum_recovery {
            return Err(Error::InvalidArgument(
                "force-recover requires confirm_subquorum_recovery = true",
            ));
        }
        if self.actor.len() > MAX_AUDIT_FIELD_BYTES || self.reason.len() > MAX_AUDIT_DETAIL_BYTES {
            return Err(Error::InvalidArgument(
                "force-recover actor or reason exceeds allowed length",
            ));
        }
        Ok(())
    }
}

/// Outcome of an audited emergency break-glass sub-quorum recovery (`POST /v1/ctrl/admin/force-recover`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForceRecoverReply {
    pub ok: bool,
    pub group: ReplicaGroupRecord,
    pub durable_order: u64,
    pub audit_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_hash: [u8; 32],
    #[serde(default)]
    pub detail: String,
}

/// Raft-lite leader election vote request (`POST /v1/ctrl/consensus/vote`, `PeerRole::Controller` only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteRequest {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub candidate: ReplicaId,
    pub last_order: u64,
    pub last_term: AuthorityTerm,
}

impl VoteRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.candidate.validate()?;
        if (self.last_order == 0) != (self.last_term == AuthorityTerm::ZERO)
            || self.last_term > self.term
        {
            return Err(Error::InvalidArgument(
                "invalid consensus vote log cursor or term",
            ));
        }
        Ok(())
    }
}

/// Raft-lite leader election vote reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteReply {
    pub term: AuthorityTerm,
    pub granted: bool,
}

/// Leader heartbeat & commit notification (`POST /v1/ctrl/consensus/heartbeat`, `PeerRole::Controller` only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusHeartbeat {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    pub leader_commit: u64,
    pub leader_addr: String,
}

impl ConsensusHeartbeat {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.leader.validate()?;
        if self.leader_addr.is_empty() || self.leader_addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "invalid consensus heartbeat leader_addr",
            ));
        }
        Ok(())
    }
}

/// Follower acknowledgment to `ConsensusHeartbeat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusHeartbeatReply {
    pub term: AuthorityTerm,
    pub durable_order: u64,
}

/// Structured redirect / fail-closed payload returned by non-leader or quorum-less controllers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaderRedirect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_id: Option<ReplicaId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_addr: Option<String>,
    pub term: AuthorityTerm,
    pub message: String,
}

/// Validate a cluster identifier (`1..=128` domain characters).
pub fn validate_cluster_id(cluster_id: &str) -> Result<()> {
    if !valid_domain_id(cluster_id) {
        return Err(Error::InvalidArgument(
            "cluster_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes",
        ));
    }
    Ok(())
}

mod hex16_serde {
    use super::{decode_hex, encode_hex};
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &[u8; 16],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 16], D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_hex::<16>(&text, "expected 32 lowercase hex digits").map_err(de::Error::custom)
    }
}

mod hex32_serde {
    use super::{decode_hex, encode_hex};
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &[u8; 32],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_hex::<32>(&text, "expected 64 lowercase hex digits").map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_hash_chain_detects_tampering_and_gaps() -> Result<()> {
        let mut e1 = AuditEntry {
            seq: 1,
            timestamp_ms: 1_700_000_000_000,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: "join_token_issue".into(),
            target: "agent-1".into(),
            confirmation_digest: Some("abc123".into()),
            outcome: "ok".into(),
            detail: "issued".into(),
            prev_hash: [0; 32],
            entry_hash: [0; 32],
        };
        e1.entry_hash = e1.compute_hash();

        let mut e2 = AuditEntry {
            seq: 2,
            timestamp_ms: 1_700_000_001_000,
            actor: "console-1".into(),
            actor_role: PeerRole::Console,
            action: "gc_trigger".into(),
            target: "agent-1".into(),
            confirmation_digest: Some("def456".into()),
            outcome: "ok".into(),
            detail: "reclaimed 64MiB".into(),
            prev_hash: e1.entry_hash,
            entry_hash: [0; 32],
        };
        e2.entry_hash = e2.compute_hash();

        verify_audit_chain(&[e1.clone(), e2.clone()], Some([0; 32]))?;

        // Tamper detail byte -> Corruption.
        let mut tampered = e2.clone();
        tampered.detail = "reclaimed 0MiB".into();
        assert!(matches!(
            verify_audit_chain(&[e1.clone(), tampered], Some([0; 32])),
            Err(Error::Corruption(_))
        ));

        // Sequence gap -> Corruption.
        let mut gap = e2.clone();
        gap.seq = 3;
        gap.entry_hash = gap.compute_hash();
        assert!(matches!(
            verify_audit_chain(&[e1.clone(), gap], Some([0; 32])),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn controller_dto_validation_enforces_bounds() -> Result<()> {
        JoinTokenSpec {
            role: PeerRole::Agent,
            node_hint: Some("agent-1".into()),
            ttl_secs: 3600,
            max_uses: 1,
        }
        .validate()?;

        assert!(
            JoinTokenSpec {
                role: PeerRole::Agent,
                node_hint: None,
                ttl_secs: 0,
                max_uses: 1,
            }
            .validate()
            .is_err()
        );

        assert!(
            DiscoverRequest {
                since_revision: 0,
                wait_timeout_ms: MAX_DISCOVER_WAIT_MS + 1,
            }
            .validate()
            .is_err()
        );

        let mut pubkey = vec![0x04; P256_UNCOMPRESSED_PUBKEY_LEN];
        EnrollRequest {
            token_id: [1; 16],
            secret: [2; 16],
            node_id: "gw-s3-1".into(),
            dns_names: vec!["gw-s3-1.local".into()],
            ip_addrs: vec!["127.0.0.1".into()],
            pubkey_sec1: pubkey.clone(),
            pop_signature: vec![0x30; 70],
        }
        .validate()?;

        pubkey[0] = 0x02;
        assert!(
            EnrollRequest {
                token_id: [1; 16],
                secret: [2; 16],
                node_id: "gw-s3-1".into(),
                dns_names: vec![],
                ip_addrs: vec![],
                pubkey_sec1: pubkey,
                pop_signature: vec![0x30; 70],
            }
            .validate()
            .is_err()
        );

        let group_id = ReplicaGroupId([0xaa; 16]);
        let target_replica = ReplicaId([0xbb; 16]);
        assert!(
            ForceRecoverRequest {
                group_id,
                target_replica,
                confirm_subquorum_recovery: false,
                actor: "ops".into(),
                reason: "break glass".into(),
            }
            .validate()
            .is_err()
        );
        ForceRecoverRequest {
            group_id,
            target_replica,
            confirm_subquorum_recovery: true,
            actor: "ops".into(),
            reason: "break glass".into(),
        }
        .validate()?;

        let rec = ReplicaGroupRecord {
            group_id,
            leader_replica: target_replica,
            term: AuthorityTerm(2),
            members: vec![target_replica],
            erasure: None,
            last_promotion_ms: 1000,
            sub_quorum_fail_closed: false,
        };
        assert!(!rec.sub_quorum_fail_closed);
        rec.validate()?;
        Ok(())
    }
}
